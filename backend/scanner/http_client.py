"""HTTP client used to retrieve scanner targets."""

import errno
import ipaddress
import socket
from dataclasses import dataclass
from threading import Lock
from time import perf_counter
from typing import Any, Iterator
from urllib.parse import urljoin, urlsplit

import requests
from requests import PreparedRequest
from requests.adapters import HTTPAdapter
from requests.utils import select_proxy
from urllib3.connection import HTTPConnection as Urllib3HTTPConnection
from urllib3.connection import HTTPSConnection as Urllib3HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

from .validator import validate_and_resolve_url


_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


def classify_request_exception(error: requests.RequestException) -> str:
    """Return a stable category for a network exception without exposing details."""
    if isinstance(error, requests.exceptions.SSLError):
        return "tls_error"
    if isinstance(error, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(error, requests.exceptions.ConnectionError):
        pending: list[BaseException] = [error]
        inspected: set[int] = set()
        while pending:
            current = pending.pop()
            if id(current) in inspected:
                continue
            inspected.add(id(current))
            # ConnectionRefusedError is the refused-connection type
            # regardless of errno. On Windows the errno is 10061
            # (WSAECONNREFUSED), not Linux errno.ECONNREFUSED (111),
            # so checking errno alone misclassified Windows refusals
            # as a generic connection_error.
            if isinstance(current, ConnectionRefusedError):
                return "connection_refused"
            if isinstance(current, OSError) and current.errno in {
                errno.ECONNREFUSED,
                10061,  # WSAECONNREFUSED on Windows
            }:
                return "connection_refused"
            for attribute in ("__cause__", "__context__", "reason", "original_error"):
                nested = getattr(current, attribute, None)
                if isinstance(nested, BaseException):
                    pending.append(nested)
        return "connection_error"
    return "request_error"


class _ManualRedirectSession(requests.Session):
    """Leave redirect parsing to HttpClient instead of Requests internals."""

    def resolve_redirects(
        self,
        resp: requests.Response,
        req: PreparedRequest,
        **kwargs: Any,
    ) -> Iterator[Any]:
        if kwargs.get("yield_requests"):
            return
        yield from super().resolve_redirects(resp, req, **kwargs)


@dataclass
class HttpResponse:
    """Result of an HTTP request, including structured request failures."""

    final_url: str
    status_code: int | None
    headers: dict[str, str]
    body: str
    response_time_ms: float
    error: str | None = None
    error_type: str | None = None
    redirect_history: tuple[str, ...] = ()
    request_history: tuple[str, ...] = ()


class _PinnedAddressMixin:
    """Connect to a validated IP without resolving the hostname again."""

    def __init__(self, *args: Any, connect_ip: str, **kwargs: Any) -> None:
        self._connect_ip = connect_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self) -> socket.socket:
        address = ipaddress.ip_address(self._connect_ip)
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        connection: socket.socket | None = None
        try:
            connection = socket.socket(family, socket.SOCK_STREAM)
            if self.timeout is not None:
                connection.settimeout(self.timeout)
            if self.source_address is not None:
                connection.bind(self.source_address)

            socket_options = self.socket_options or self.default_socket_options
            if socket_options:
                for level, option, value in socket_options:
                    connection.setsockopt(level, option, value)

            sockaddr: tuple[Any, ...]
            if family == socket.AF_INET6:
                sockaddr = (self._connect_ip, self.port, 0, 0)
            else:
                sockaddr = (self._connect_ip, self.port)
            connection.connect(sockaddr)
            return connection
        except socket.timeout as exc:
            if connection is not None:
                connection.close()
            raise ConnectTimeoutError(
                self,
                f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
            ) from exc
        except OSError as exc:
            if connection is not None:
                connection.close()
            raise NewConnectionError(
                self, f"Failed to connect to approved address {self._connect_ip}: {exc}"
            ) from exc


class _PinnedHTTPConnection(_PinnedAddressMixin, Urllib3HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedAddressMixin, Urllib3HTTPSConnection):
    pass


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedHTTPAdapter(HTTPAdapter):
    """Requests adapter that preserves the URL hostname but pins its socket IP."""

    def __init__(self, hostname: str, port: int, connect_ip: str) -> None:
        super().__init__(max_retries=0)
        self.hostname = hostname
        self.port = port
        self.connect_ip = connect_ip

    def get_connection_with_tls_context(
        self,
        request: PreparedRequest,
        verify: bool | str,
        proxies: dict[str, str] | None = None,
        cert: Any = None,
    ) -> HTTPConnectionPool:
        """Build a pool for the original hostname and approved numeric address."""
        _ = verify, cert  # Requests applies certificate settings through cert_verify().
        parsed = urlsplit(request.url)
        if not parsed.hostname or parsed.hostname.lower() != self.hostname.lower():
            raise requests.exceptions.InvalidURL("Pinned adapter hostname mismatch.")
        if select_proxy(request.url, proxies):
            raise requests.exceptions.InvalidProxyURL(
                "Proxies are not supported for pinned scanner requests."
            )

        if parsed.scheme.lower() == "https":
            return _PinnedHTTPSConnectionPool(
                host=self.hostname,
                port=self.port,
                connect_ip=self.connect_ip,
            )
        return _PinnedHTTPConnectionPool(
            host=self.hostname,
            port=self.port,
            connect_ip=self.connect_ip,
        )


class HttpClient:
    """Requests-based client with validated redirects and pinned destinations."""

    def __init__(
        self,
        timeout: float = 10.0,
        user_agent: str = "FortifyScanner/0.1",
        allow_redirects: bool = True,
        verify_ssl: bool = True,
        max_redirects: int = 5,
    ) -> None:
        if max_redirects < 0:
            raise ValueError("Maximum redirects must not be negative.")
        self.timeout = timeout
        self.allow_redirects = allow_redirects
        self.verify_ssl = verify_ssl
        self.max_redirects = max_redirects
        self.session = _ManualRedirectSession()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": user_agent})
        self._request_lock = Lock()

    def get(self, url: str) -> HttpResponse:
        """Send a GET request, validating and pinning each redirect destination."""
        started_at = perf_counter()
        try:
            current_url, addresses = validate_and_resolve_url(url)
        except ValueError as exc:
            error_type = (
                "dns_error"
                if str(exc).startswith("Unable to resolve hostname")
                else "validation_error"
            )
            return self._error_response(url, started_at, str(exc), error_type)

        visited_urls = {current_url}
        responded_urls: list[str] = []
        attempted_urls: list[str] = []
        redirects_followed = 0

        while True:
            attempted_urls.append(current_url)
            response = self._request_once(current_url, addresses[0])
            if response.status_code is not None:
                responded_urls.append(current_url)
            response.redirect_history = tuple(responded_urls)
            response.request_history = tuple(attempted_urls)
            if response.error is not None or not self.allow_redirects:
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response

            if response.status_code not in _REDIRECT_STATUS_CODES:
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response

            location = response.headers.get("Location")
            if location is None:
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response
            if not location or any(character.isspace() for character in location):
                response.error = "Redirect destination is empty or contains whitespace."
                response.error_type = "redirect_error"
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response
            if redirects_followed >= self.max_redirects:
                response.error = f"Maximum redirects ({self.max_redirects}) exceeded."
                response.error_type = "redirect_error"
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response

            try:
                redirect_url = urljoin(current_url, location)
            except ValueError as exc:
                response.error = f"Invalid redirect destination: {exc}"
                response.error_type = "redirect_error"
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response
            try:
                redirect_url, redirect_addresses = validate_and_resolve_url(redirect_url)
            except ValueError as exc:
                response.error = f"Rejected redirect destination: {exc}"
                response.error_type = "redirect_error"
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response

            if redirect_url in visited_urls:
                response.error = f"Redirect loop detected at {redirect_url}."
                response.error_type = "redirect_error"
                response.response_time_ms = (perf_counter() - started_at) * 1000
                return response

            visited_urls.add(redirect_url)
            current_url = redirect_url
            addresses = redirect_addresses
            redirects_followed += 1

    def _request_once(
        self,
        url: str,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> HttpResponse:
        """Perform one request with a socket pinned to an approved IP."""
        started_at = perf_counter()
        parsed = urlsplit(url)
        if parsed.hostname is None:
            return self._error_response(url, started_at, "Target URL must include a hostname.")

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        adapter = _PinnedHTTPAdapter(parsed.hostname, port, str(address))
        scheme_prefix = f"{parsed.scheme.lower()}://"
        with self._request_lock:
            previous_adapter = self.session.get_adapter(url)
            self.session.mount(scheme_prefix, adapter)
            try:
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    allow_redirects=False,
                    verify=self.verify_ssl,
                    proxies={},
                )
                return HttpResponse(
                    final_url=response.url,
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    body=response.text,
                    response_time_ms=(perf_counter() - started_at) * 1000,
                )
            except requests.RequestException as exc:
                return self._error_response(
                    url,
                    started_at,
                    f"{type(exc).__name__}: {exc}",
                    classify_request_exception(exc),
                )
            finally:
                self.session.mount(scheme_prefix, previous_adapter)
                adapter.close()

    @staticmethod
    def _error_response(
        url: str,
        started_at: float,
        error: str,
        error_type: str = "request_error",
    ) -> HttpResponse:
        """Create a consistent structured result for validation/request errors."""
        return HttpResponse(
            final_url=url,
            status_code=None,
            headers={},
            body="",
            response_time_ms=(perf_counter() - started_at) * 1000,
            error=error,
            error_type=error_type,
        )

    def close(self) -> None:
        """Close the underlying requests session."""
        self.session.close()
