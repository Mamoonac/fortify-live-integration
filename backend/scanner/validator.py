"""Target URL normalization and validation."""

import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_EXPLICIT_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def _is_blocked_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return (
        not address.is_global
        or address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


def _resolve_addresses(hostname: str, port: int | None) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        results = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve hostname '{hostname}': {exc}") from exc

    addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for result in results:
        try:
            addresses.add(ipaddress.ip_address(result[4][0]))
        except ValueError as exc:
            raise ValueError(f"Hostname '{hostname}' resolved to an invalid IP address.") from exc

    if not addresses:
        raise ValueError(f"Hostname '{hostname}' did not resolve to any IP addresses.")
    return addresses


def validate_and_resolve_url(
    raw_url: str,
    allow_private: bool = False,
) -> tuple[str, tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]]:
    """Validate a URL and return its normalized form and approved IP addresses.

    URLs without a scheme default to HTTPS. Private and local destinations are
    rejected by default; set ``allow_private`` to permit them.
    """
    if not isinstance(raw_url, str):
        raise ValueError("Target URL must be a string.")

    value = raw_url.strip()
    if not value:
        raise ValueError("Target URL must not be empty.")
    if any(ord(character) < 32 for character in value):
        raise ValueError("Target URL must not contain control characters.")
    if any(character.isspace() for character in value):
        raise ValueError("Target URL must not contain whitespace.")

    if not _EXPLICIT_SCHEME.match(value):
        value = f"https://{value}"

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid target URL: {exc}") from exc

    if scheme not in {"http", "https"}:
        raise ValueError("Target URL scheme must be http or https.")
    if not hostname:
        raise ValueError("Target URL must include a valid hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URL must not include embedded credentials.")
    if port is not None and port == 0:
        raise ValueError("Target URL port must be between 1 and 65535.")

    try:
        address = ipaddress.ip_address(hostname)
        addresses = {address}
        normalized_hostname = address.compressed
    except ValueError:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Target URL contains an invalid hostname.") from exc

        normalized_hostname = ascii_hostname.lower()
        hostname_without_root_dot = (
            normalized_hostname[:-1] if normalized_hostname.endswith(".") else normalized_hostname
        )
        labels = hostname_without_root_dot.split(".")
        if (
            not hostname_without_root_dot
            or len(hostname_without_root_dot) > 253
            or not labels
            or any(not _HOST_LABEL.fullmatch(label) for label in labels)
        ):
            raise ValueError("Target URL contains an invalid hostname.")
        addresses = _resolve_addresses(ascii_hostname, port)

    if not allow_private and any(_is_blocked_address(item) for item in addresses):
        raise ValueError(
            "Target URL resolves to a loopback, private, link-local, reserved, "
            "multicast, or unspecified IP address."
        )

    if ":" in normalized_hostname:
        normalized_hostname = f"[{normalized_hostname}]"

    authority = normalized_hostname
    if port is not None:
        authority += f":{port}"

    normalized_url = urlunsplit((scheme, authority, parsed.path or "/", parsed.query, ""))
    ordered_addresses = tuple(sorted(addresses, key=lambda item: (item.version, int(item))))
    return normalized_url, ordered_addresses


def validate_and_normalize_url(raw_url: str, allow_private: bool = False) -> str:
    """Validate a target URL and return its normalized form."""
    normalized_url, _ = validate_and_resolve_url(raw_url, allow_private=allow_private)
    return normalized_url


def normalize_and_validate_url(raw_url: str, allow_private: bool = False) -> str:
    """Backward-compatible alias for :func:`validate_and_normalize_url`."""
    return validate_and_normalize_url(raw_url, allow_private=allow_private)
