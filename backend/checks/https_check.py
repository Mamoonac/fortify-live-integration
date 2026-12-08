"""HTTPS availability assessment for the original normalized target."""

from typing import cast
from urllib.parse import SplitResult, urlsplit, urlunsplit

import requests

from backend.scanner.http_client import classify_request_exception

from .protocols import HttpClientLike, HttpResponseLike
from .results import CheckResult, Finding, make_check_result, make_finding


_CHECK_NAME = "https_availability"
_HTTPS_NAME = "HTTPS"
_FALLBACK_ERROR = "request_error"
_KNOWN_ERROR_TYPES = {
    "authorization_required",
    "connection_error",
    "connection_refused",
    "dns_error",
    "invalid_http_client",
    "invalid_response",
    "redirect_error",
    "request_error",
    "timeout",
    "tls_error",
    "tls_verification_disabled",
    "validation_error",
}


def _safe_error_type(error_type: str) -> str:
    return error_type if error_type in _KNOWN_ERROR_TYPES else _FALLBACK_ERROR


def _not_assessed(evidence: str, description: str) -> CheckResult:
    finding = make_finding(
        _CHECK_NAME,
        _HTTPS_NAME,
        "not_assessed",
        "info",
        evidence,
        description,
        "Resolve the target or response issue, then retry the authorized scan.",
    )
    return make_check_result(
        _CHECK_NAME,
        "not_assessed",
        "HTTPS availability could not be assessed.",
        [finding],
    )


def _https_port(parsed: SplitResult) -> int | None:
    try:
        return parsed.port or 443
    except ValueError:
        return None


def _same_https_origin(target: SplitResult, final: SplitResult) -> bool:
    return (
        target.hostname is not None
        and final.hostname is not None
        and target.hostname.casefold() == final.hostname.casefold()
        and _https_port(target) == _https_port(final)
        and final.scheme.lower() == "https"
    )


def _validate_response(response: object) -> tuple[bool, HttpResponseLike | None]:
    if not isinstance(getattr(response, "final_url", None), str):
        return False, None
    try:
        final = urlsplit(response.final_url)
        _ = final.port
    except ValueError:
        return False, None
    if final.scheme.lower() not in {"http", "https"} or not final.hostname:
        return False, None
    if final.username is not None or final.password is not None:
        return False, None
    status_code = getattr(response, "status_code", None)
    if status_code is not None and (
        type(status_code) is not int or not 100 <= status_code <= 599
    ):
        return False, None
    if not isinstance(getattr(response, "headers", None), dict):
        return False, None
    if not all(
        isinstance(name, str) and isinstance(value, str)
        for name, value in response.headers.items()
    ):
        return False, None
    if getattr(response, "error", None) is not None and not isinstance(
        response.error, str
    ):
        return False, None
    if getattr(response, "error_type", None) is not None and not isinstance(
        response.error_type, str
    ):
        return False, None
    redirect_history = getattr(response, "redirect_history", ())
    if not isinstance(redirect_history, (tuple, list)) or not all(
        isinstance(url, str) for url in redirect_history
    ):
        return False, None
    request_history = getattr(response, "request_history", ())
    if not isinstance(request_history, (tuple, list)) or not all(
        isinstance(url, str) for url in request_history
    ):
        return False, None
    return True, cast(HttpResponseLike, response)


def _origin_evidence(parsed: SplitResult) -> str:
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


def _observed_https_origin(
    target: SplitResult,
    response: HttpResponseLike,
) -> SplitResult | None:
    observed_urls = list(getattr(response, "redirect_history", ()))
    if response.status_code is not None:
        observed_urls.append(response.final_url)
    for observed_url in observed_urls:
        try:
            observed = urlsplit(observed_url)
            _ = observed.port
        except ValueError:
            continue
        if (
            observed.username is None
            and observed.password is None
            and _same_https_origin(target, observed)
        ):
            return observed
    return None


def _attempted_https_origin(
    target: SplitResult,
    response: HttpResponseLike,
) -> SplitResult | None:
    for attempted_url in getattr(response, "request_history", ()):
        try:
            attempted = urlsplit(attempted_url)
            _ = attempted.port
        except ValueError:
            continue
        if (
            attempted.username is None
            and attempted.password is None
            and _same_https_origin(target, attempted)
        ):
            return attempted
    return None


def _error_outcome(error_type: str) -> CheckResult:
    error_type = _safe_error_type(error_type)
    if error_type in {"dns_error", "validation_error", "invalid_response"}:
        return _not_assessed(
            error_type,
            "The original target could not be safely resolved or its response was invalid.",
        )

    if error_type == "connection_refused":
        finding = make_finding(
            _CHECK_NAME,
            _HTTPS_NAME,
            "unavailable",
            "medium",
            error_type,
            "The original HTTPS endpoint refused the connection.",
            "Enable HTTPS on the original target host and selected port.",
        )
        return make_check_result(
            _CHECK_NAME,
            "completed",
            "HTTPS is unavailable at the original target endpoint.",
            [finding],
        )

    explanations = {
        "tls_error": (
            "TLS negotiation or certificate verification failed for the original target."
        ),
        "timeout": "The HTTPS request timed out before the original target could be assessed.",
        "connection_error": (
            "The HTTPS request failed before a response from the original target was received."
        ),
        "request_error": "The HTTPS request failed before a valid response was received.",
    }
    recommendation = (
        "Resolve the HTTPS request failure. Keep certificate verification enabled and "
        "retry the authorized scan."
    )
    finding = make_finding(
        _CHECK_NAME,
        _HTTPS_NAME,
        "request_failed",
        "medium",
        error_type,
        explanations.get(error_type, explanations[_FALLBACK_ERROR]),
        recommendation,
    )
    return make_check_result(
        _CHECK_NAME,
        "error",
        "The HTTPS request failed; availability could not be confirmed.",
        [finding],
    )


def _successful_https_result(
    evidence: str,
    note: str = "The original target completed an HTTPS request.",
) -> CheckResult:
    finding = make_finding(
        _CHECK_NAME,
        _HTTPS_NAME,
        "available",
        "info",
        evidence,
        note,
        "Continue serving the original target over HTTPS with certificate verification enabled.",
    )
    return make_check_result(
        _CHECK_NAME,
        "completed",
        "HTTPS is available at the original target endpoint.",
        [finding],
    )


def _https_counterpart(target: SplitResult) -> str:
    return urlunsplit(
        ("https", target.netloc, target.path or "/", target.query, "")
    )


def check_https_availability(
    target_url: str | None,
    response: HttpResponseLike | None,
    http_client: HttpClientLike,
    assessment_error: str | None = None,
) -> CheckResult:
    """Assess HTTPS on the original host, never infer it from another host's redirect."""
    if assessment_error is not None:
        return _not_assessed(
            _safe_error_type(assessment_error),
            "The target could not be requested because scanning stopped before a safe response was obtained.",
        )

    if not isinstance(target_url, str):
        return _not_assessed(
            "invalid_target",
            "The original target URL is unavailable or invalid.",
        )

    try:
        target = urlsplit(target_url)
        target_host = target.hostname
        _ = target.port
    except ValueError:
        return _not_assessed(
            "invalid_target",
            "The original target URL could not be parsed.",
        )

    if (
        target.scheme.lower() not in {"http", "https"}
        or not target_host
        or target.username is not None
        or target.password is not None
        or target_url != target_url.strip()
        or any(character.isspace() or ord(character) < 32 for character in target_url)
    ):
        return _not_assessed(
            "invalid_target",
            "The original target URL does not identify a valid HTTP or HTTPS host.",
        )

    if getattr(http_client, "verify_ssl", True) is not True:
        return _not_assessed(
            "certificate_verification_disabled",
            "HTTPS was not assessed because certificate verification is disabled on the supplied client.",
        )

    if response is None:
        return _not_assessed(
            "missing_response",
            "The original scan did not produce an HTTP response.",
        )

    valid_response, checked_response = _validate_response(response)
    if not valid_response or checked_response is None:
        return _not_assessed(
            "invalid_response",
            "The HTTP client returned an invalid response, so HTTPS availability cannot be determined.",
        )

    final = urlsplit(checked_response.final_url)
    status_code = checked_response.status_code
    response_error_type = getattr(checked_response, "error_type", None)

    observed_https = _observed_https_origin(target, checked_response)
    if observed_https is not None:
        if response_error_type == "redirect_error":
            note = (
                "The original HTTPS endpoint responded, but a redirect could not be followed."
            )
        elif target.scheme.lower() == "http" and _same_https_origin(target, final):
            note = "The original HTTP target redirected to HTTPS on the same host and port."
        else:
            note = "The original target host returned an HTTPS response."
        return _successful_https_result(
            _origin_evidence(observed_https),
            note,
        )

    if target.scheme.lower() == "https" and status_code is not None:
        note = (
            "The original HTTPS endpoint responded, but a redirect could not be followed."
            if response_error_type == "redirect_error"
            else "The original target completed an HTTPS request."
        )
        return _successful_https_result(_origin_evidence(target), note)

    if target.scheme.lower() == "https" and status_code is None:
        return _error_outcome(response_error_type or _FALLBACK_ERROR)

    attempted_https = _attempted_https_origin(target, checked_response)
    if attempted_https is not None:
        return _error_outcome(response_error_type or _FALLBACK_ERROR)

    if target.scheme.lower() == "http" and response_error_type in {
        "dns_error",
        "validation_error",
    }:
        return _error_outcome(response_error_type)

    https_url = _https_counterpart(target)
    if not callable(getattr(http_client, "get", None)):
        return _not_assessed(
            "invalid_http_client",
            "The configured HTTP client cannot perform the required HTTPS request.",
        )
    try:
        https_response = http_client.get(https_url)
    except requests.RequestException as exc:
        return _error_outcome(classify_request_exception(exc))
    except ValueError:
        return _error_outcome("validation_error")

    valid_https_response, checked_https_response = _validate_response(https_response)
    if not valid_https_response or checked_https_response is None:
        return _error_outcome("invalid_response")

    if checked_https_response.status_code is not None:
        note = (
            "The original HTTPS endpoint responded, but a redirect could not be followed."
            if getattr(checked_https_response, "error_type", None) == "redirect_error"
            else "The original target's HTTPS endpoint returned an HTTP response."
        )
        return _successful_https_result(_origin_evidence(urlsplit(https_url)), note)

    return _error_outcome(
        getattr(checked_https_response, "error_type", None) or _FALLBACK_ERROR
    )
