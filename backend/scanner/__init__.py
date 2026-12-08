"""Core utilities for the Fortify web scanner."""

from dataclasses import dataclass, field
from time import perf_counter

import requests

from .http_client import (
    HttpClient,
    HttpResponse,
    classify_request_exception,
)
from .validator import validate_and_normalize_url


_SAFE_ERROR_MESSAGES = {
    "authorization_required": "Explicit authorization is required before scanning.",
    "dns_error": "The target hostname could not be resolved.",
    "validation_error": "The target URL failed validation.",
    "tls_verification_disabled": "TLS certificate verification must remain enabled.",
    "tls_error": "TLS negotiation or certificate verification failed.",
    "timeout": "The HTTP request timed out.",
    "connection_refused": "The target endpoint refused the connection.",
    "connection_error": "The HTTP connection failed.",
    "redirect_error": "A redirect could not be followed safely.",
    "invalid_response": "The HTTP client returned an invalid response.",
    "request_error": "The HTTP request failed.",
}


def _safe_error_message(error_type: str | None) -> str:
    return _SAFE_ERROR_MESSAGES[_safe_error_type(error_type)]


def _safe_error_type(error_type: str | None) -> str:
    if error_type is not None and error_type in _SAFE_ERROR_MESSAGES:
        return error_type
    return "request_error"


@dataclass
class ScanResult:
    """Structured, JSON-compatible outcome of a scanner run."""

    target_url: str
    normalized_url: str | None = None
    response: HttpResponse | None = None
    error: str | None = None
    checks: list[dict[str, object]] = field(default_factory=list)
    error_type: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return sanitized scan metadata and findings in a JSON-serializable shape."""
        response_data = None
        if self.response is not None:
            response_data = {
                "final_url": self.response.final_url,
                "status_code": self.response.status_code,
                "response_time_ms": self.response.response_time_ms,
                "error_type": _safe_error_type(self.response.error_type)
                if self.response.error is not None
                else None,
                "error": _safe_error_message(self.response.error_type)
                if self.response.error is not None
                else None,
            }
        return {
            "target_url": self.target_url,
            "normalized_url": self.normalized_url,
            "response": response_data,
            "error_type": _safe_error_type(self.error_type)
            if self.error is not None
            else None,
            "error": _safe_error_message(self.error_type)
            if self.error is not None
            else None,
            "checks": self.checks,
        }


class FortifyScanner:
    """Validate a target, request it, and run the implemented security checks."""

    def __init__(
        self,
        target_url: str,
        http_client: HttpClient | None = None,
        authorization_confirmed: bool = False,
    ) -> None:
        self.target_url = target_url
        self.http_client = http_client if http_client is not None else HttpClient()
        self.authorization_confirmed = authorization_confirmed

    def scan(self) -> ScanResult:
        """Validate the target, reuse its response, and return structured checks."""
        from backend.checks import check_https_availability, check_security_headers

        if self.authorization_confirmed is not True:
            error_type = "authorization_required"
            return ScanResult(
                target_url=self.target_url,
                error=_safe_error_message(error_type),
                error_type=error_type,
                checks=[
                    check_https_availability(
                        self.target_url,
                        None,
                        self.http_client,
                        assessment_error=error_type,
                    ),
                    check_security_headers(None, assessment_error=error_type),
                ],
            )

        if getattr(self.http_client, "verify_ssl", True) is not True:
            error_type = "tls_verification_disabled"
            return ScanResult(
                target_url=self.target_url,
                error=_safe_error_message(error_type),
                error_type=error_type,
                checks=[
                    check_https_availability(
                        self.target_url,
                        None,
                        self.http_client,
                        assessment_error=error_type,
                    ),
                    check_security_headers(None, assessment_error=error_type),
                ],
            )

        try:
            normalized_url = validate_and_normalize_url(self.target_url)
        except ValueError as exc:
            error_type = (
                "dns_error"
                if str(exc).startswith("Unable to resolve hostname")
                else "validation_error"
            )
            return ScanResult(
                target_url=self.target_url,
                error=_safe_error_message(error_type),
                error_type=error_type,
                checks=[
                    check_https_availability(
                        self.target_url,
                        None,
                        self.http_client,
                        assessment_error=error_type,
                    ),
                    check_security_headers(None, assessment_error=error_type),
                ],
            )

        started_at = perf_counter()
        try:
            response = self.http_client.get(normalized_url)
        except requests.RequestException as exc:
            response = HttpResponse(
                final_url=normalized_url,
                status_code=None,
                headers={},
                body="",
                response_time_ms=(perf_counter() - started_at) * 1000,
                error=type(exc).__name__,
                error_type=classify_request_exception(exc),
            )
        except ValueError:
            response = HttpResponse(
                final_url=normalized_url,
                status_code=None,
                headers={},
                body="",
                response_time_ms=(perf_counter() - started_at) * 1000,
                error="The HTTP client rejected the request.",
                error_type="validation_error",
            )

        if not isinstance(response, HttpResponse):
            response = HttpResponse(
                final_url=normalized_url,
                status_code=None,
                headers={},
                body="",
                response_time_ms=(perf_counter() - started_at) * 1000,
                error="The HTTP client returned an invalid response.",
                error_type="invalid_response",
            )

        checks = [
            check_https_availability(normalized_url, response, self.http_client),
            check_security_headers(response),
        ]
        return ScanResult(
            target_url=self.target_url,
            normalized_url=normalized_url,
            response=response,
            error=(
                _safe_error_message(response.error_type)
                if response.error is not None
                else None
            ),
            error_type=response.error_type,
            checks=checks,
        )

    def close(self) -> None:
        """Close the scanner's HTTP client."""
        self.http_client.close()
