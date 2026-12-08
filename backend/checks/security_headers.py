"""Value-aware assessment of common security response headers."""

import re
from typing import Callable, Mapping
from urllib.parse import urlsplit

from .protocols import HttpResponseLike
from .results import (
    CheckResult,
    Finding,
    FindingStatus,
    Severity,
    make_check_result,
    make_finding,
)


_CHECK_NAME = "security_headers"
_HEADER_SPECS = (
    ("Strict-Transport-Security", "high"),
    ("Content-Security-Policy", "high"),
    ("X-Content-Type-Options", "medium"),
    ("X-Frame-Options", "medium"),
    ("Referrer-Policy", "low"),
    ("Permissions-Policy", "low"),
)
_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
_CSP_DIRECTIVE = re.compile(r"^[a-z][a-z0-9-]*$")
_TOKEN = re.compile(r"^[a-z][a-z0-9-]*$")
_KNOWN_ASSESSMENT_ERRORS = {
    "authorization_required",
    "connection_error",
    "connection_refused",
    "dns_error",
    "invalid_response",
    "redirect_error",
    "request_error",
    "timeout",
    "tls_error",
    "tls_verification_disabled",
    "validation_error",
}


def _finding(
    name: str,
    status: FindingStatus,
    severity: Severity,
    evidence: str | None,
    description: str,
    recommendation: str,
) -> Finding:
    return make_finding(
        _CHECK_NAME,
        name,
        status,
        severity,
        evidence,
        description,
        recommendation,
    )


def _not_assessed_findings(reason: str) -> list[Finding]:
    return [
        _finding(
            name,
            "not_assessed",
            "info",
            None,
            reason,
            "Resolve the response issue and retry the authorized scan.",
        )
        for name, _ in _HEADER_SPECS
    ]


def _unavailable_result(reason: str) -> CheckResult:
    return make_check_result(
        _CHECK_NAME,
        "not_assessed",
        "Security headers could not be assessed.",
        _not_assessed_findings(reason),
    )


def _missing_finding(name: str, severity: Severity) -> Finding:
    recommendations = {
        "Strict-Transport-Security": (
            "Serve the site over HTTPS and configure HSTS with an appropriate max-age."
        ),
        "Content-Security-Policy": (
            "Define a restrictive Content-Security-Policy appropriate for the application."
        ),
        "X-Content-Type-Options": "Set X-Content-Type-Options to nosniff.",
        "X-Frame-Options": (
            "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors."
        ),
        "Referrer-Policy": (
            "Configure a recognized Referrer-Policy that limits unnecessary referrer data."
        ),
        "Permissions-Policy": (
            "Configure a Permissions-Policy for browser features the application uses."
        ),
    }
    description = "The response does not include this security header."
    if name == "Content-Security-Policy":
        description += " This check does not perform a full CSP security audit."
    return _finding(
        name,
        "missing",
        severity,
        None,
        description,
        recommendations[name],
    )


def _hsts(value: str) -> tuple[FindingStatus, Severity, str, str]:
    directives: dict[str, str | None] = {}
    for part in value.split(";"):
        token = part.strip()
        if not token:
            continue
        name, separator, argument = token.partition("=")
        name = name.strip().casefold()
        if not _TOKEN.fullmatch(name) or name in directives:
            return (
                "invalid",
                "high",
                "The HSTS value contains a malformed or duplicate directive.",
                "Use one valid max-age directive and avoid duplicate directives.",
            )
        directives[name] = argument.strip() if separator else None

    max_age_value = directives.get("max-age")
    if max_age_value is None or re.fullmatch(r"[0-9]+", max_age_value) is None:
        return (
            "invalid",
            "high",
            "HSTS must contain a numeric max-age directive.",
            "Set max-age to a positive number of seconds.",
        )

    normalized_max_age = max_age_value.lstrip("0") or "0"
    if directives.get("includesubdomains") is not None:
        return (
            "invalid",
            "high",
            "The includeSubDomains directive must not have a value.",
            "Use includeSubDomains as a bare directive if subdomains are covered.",
        )
    if directives.get("preload") is not None:
        return (
            "invalid",
            "high",
            "The preload directive must not have a value.",
            "Use preload as a bare directive only when its deployment requirements are met.",
        )

    if normalized_max_age == "0":
        return (
            "weak",
            "high",
            "max-age=0 disables HSTS rather than enforcing HTTPS.",
            "Use a positive max-age and deploy HSTS deliberately.",
        )
    if len(normalized_max_age) < 8 or (
        len(normalized_max_age) == 8 and normalized_max_age < "31536000"
    ):
        return (
            "weak",
            "medium",
            "The HSTS max-age is shorter than one year; includeSubDomains and preload are optional policy choices.",
            "Consider a max-age of at least one year after validating deployment impact.",
        )

    if "preload" in directives and (
        "includesubdomains" not in directives
    ):
        return (
            "weak",
            "medium",
            "The preload directive is present without all commonly required HSTS preload conditions.",
            "Only advertise preload after meeting current preload requirements.",
        )

    applied_directives = []
    if "includesubdomains" in directives:
        applied_directives.append("includeSubDomains")
    if "preload" in directives:
        applied_directives.append("preload")
    directive_note = (
        f" Enabled directives: {', '.join(applied_directives)}."
        if applied_directives
        else " includeSubDomains and preload are not enabled."
    )
    return (
        "valid",
        "info",
        "HSTS has a positive max-age of at least one year." + directive_note,
        "No remediation required based on this check.",
    )


def _csp(value: str) -> tuple[FindingStatus, Severity, str, str]:
    segments = [segment.strip() for segment in value.split(";") if segment.strip()]
    if not segments:
        return (
            "invalid",
            "high",
            "The Content-Security-Policy value is empty; this check is not a full CSP security audit.",
            "Define at least one meaningful CSP directive.",
        )

    directives: dict[str, list[str]] = {}
    for segment in segments:
        parts = segment.split()
        name = parts[0].casefold()
        if not _CSP_DIRECTIVE.fullmatch(name) or name in directives:
            return (
                "invalid",
                "high",
                "The CSP contains a malformed or duplicate directive; this check is not a full CSP security audit.",
                "Use syntactically valid, non-duplicated CSP directives.",
            )
        directives[name] = [part.casefold() for part in parts[1:]]
        if not parts[1:] and name not in {
            "upgrade-insecure-requests",
            "block-all-mixed-content",
            "sandbox",
        }:
            return (
                "invalid",
                "high",
                f"The CSP {name} directive has no value; this check is not a full CSP security audit.",
                f"Provide valid source or directive values for {name}.",
            )

    source_directives = {
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "connect-src",
        "font-src",
        "object-src",
        "media-src",
        "frame-src",
        "child-src",
        "worker-src",
        "manifest-src",
    }
    unsafe_sources = {"*", "'unsafe-inline'", "'unsafe-eval'", "data:", "javascript:"}
    for name in source_directives.intersection(directives):
        if unsafe_sources.intersection(directives[name]):
            return (
                "weak",
                "high",
                f"The CSP {name} directive contains a broad or unsafe source expression; this check is not a full CSP security audit.",
                "Replace wildcard and unsafe source expressions with narrowly scoped sources or nonces/hashes.",
            )

    if not source_directives.intersection(directives):
        return (
            "weak",
            "medium",
            "The policy has no source-list directive that this basic check can use to assess resource restrictions.",
            "Review whether source-list directives such as default-src are appropriate; this heuristic is not a full CSP audit.",
        )

    return (
        "valid",
        "info",
        "The CSP is non-empty and passed basic syntax and unsafe-source checks; this is not a full CSP security audit.",
        "Review the policy against application behavior and avoid broad sources.",
    )


def _content_type_options(value: str) -> tuple[FindingStatus, Severity, str, str]:
    if value.strip().casefold() == "nosniff":
        return (
            "valid",
            "info",
            "The value is nosniff.",
            "No remediation required based on this check.",
        )
    return (
        "invalid",
        "medium",
        "The value is not nosniff.",
        "Set X-Content-Type-Options to nosniff.",
    )


def _x_frame_options(value: str) -> tuple[FindingStatus, Severity, str, str]:
    if value.strip().casefold() in {"deny", "sameorigin"}:
        return (
            "valid",
            "info",
            "The value is DENY or SAMEORIGIN.",
            "No remediation required based on this check.",
        )
    return (
        "invalid",
        "medium",
        "The value is not a recognized DENY or SAMEORIGIN directive.",
        "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    )


def _referrer_policy(value: str) -> tuple[FindingStatus, Severity, str, str]:
    policies = [item.strip().casefold() for item in value.split(",")]
    if not policies or any(item not in _REFERRER_POLICIES for item in policies):
        return (
            "invalid",
            "medium",
            "The value contains an unrecognized Referrer-Policy directive.",
            "Use one or more recognized Referrer-Policy directives.",
        )
    if "unsafe-url" in policies:
        return (
            "weak",
            "medium",
            "unsafe-url may disclose the full referrer URL to destinations.",
            "Prefer a stricter policy such as strict-origin-when-cross-origin or no-referrer.",
        )
    return (
        "valid",
        "info",
        "The value contains recognized Referrer-Policy directives.",
        "No remediation required based on this check.",
    )


def _split_permissions_directives(value: str) -> list[str] | None:
    directives: list[str] = []
    start = 0
    depth = 0
    quoted = False
    for index, character in enumerate(value):
        if character == '"' and (index == 0 or value[index - 1] != "\\"):
            quoted = not quoted
        elif not quoted and character == "(":
            depth += 1
        elif not quoted and character == ")":
            depth -= 1
            if depth < 0:
                return None
        elif not quoted and depth == 0 and character == ",":
            directives.append(value[start:index].strip())
            start = index + 1
    if quoted or depth != 0:
        return None
    directives.append(value[start:].strip())
    if any(not directive for directive in directives):
        return None
    return directives


def _permissions_policy(value: str) -> tuple[FindingStatus, Severity, str, str]:
    directives = _split_permissions_directives(value)
    if not directives:
        return (
            "invalid",
            "medium",
            "The Permissions-Policy is empty or has malformed directive boundaries.",
            "Use feature directives in the form feature=(allowlist), such as camera=().",
        )

    seen_features: set[str] = set()
    uses_wildcard = False
    for directive in directives:
        match = re.fullmatch(r"\s*([a-z][a-z0-9-]*)\s*=\s*\(([^()]*)\)\s*", directive)
        if match is None:
            return (
                "invalid",
                "medium",
                "A Permissions-Policy directive is malformed.",
                "Use feature directives in the form feature=(allowlist).",
            )
        feature, allowlist = match.groups()
        if feature in seen_features:
            return (
                "invalid",
                "medium",
                "The Permissions-Policy contains a duplicate feature directive.",
                "Keep one directive per feature.",
            )
        seen_features.add(feature)
        members = re.findall(r'"[^"]*"|\S+', allowlist)
        if "".join(members).replace('"', "") != "".join(allowlist.split()).replace('"', ""):
            return (
                "invalid",
                "medium",
                "The Permissions-Policy allowlist contains malformed tokens.",
                "Use valid allowlist tokens such as *, self, src, or quoted origins.",
            )
        for member in members:
            if member == "*":
                uses_wildcard = True
            elif member in {"self", "src"}:
                continue
            elif not re.fullmatch(r'"https?://[^"\s]+"', member):
                return (
                    "invalid",
                    "medium",
                    "The Permissions-Policy contains an unrecognized allowlist token.",
                    "Use *, self, src, or quoted origins in feature allowlists.",
                )

    if uses_wildcard:
        return (
            "weak",
            "low",
            "A wildcard allowlist grants a browser feature to all origins.",
            "Replace wildcard feature allowlists with the specific origins that need access.",
        )
    return (
        "valid",
        "info",
        "The policy contains syntactically valid feature allowlists.",
        "No remediation required based on this check.",
    )


_VALIDATORS: dict[
    str, Callable[[str], tuple[FindingStatus, Severity, str, str]]
] = {
    "Strict-Transport-Security": _hsts,
    "Content-Security-Policy": _csp,
    "X-Content-Type-Options": _content_type_options,
    "X-Frame-Options": _x_frame_options,
    "Referrer-Policy": _referrer_policy,
    "Permissions-Policy": _permissions_policy,
}


def check_security_headers(
    response: HttpResponseLike | None,
    assessment_error: str | None = None,
) -> CheckResult:
    """Assess header presence and selected value properties, not full policy quality."""
    if assessment_error is not None:
        reason = (
            assessment_error
            if assessment_error in _KNOWN_ASSESSMENT_ERRORS
            else "request_error"
        )
        return _unavailable_result(
            f"Header assessment did not run because scanning stopped ({reason})."
        )
    if response is None:
        return _unavailable_result("No HTTP response was available for header assessment.")
    if (
        not isinstance(getattr(response, "final_url", None), str)
        or not isinstance(getattr(response, "headers", None), Mapping)
    ):
        return _unavailable_result("The HTTP response is invalid.")
    if response.status_code is None or response.error is not None:
        return _unavailable_result(
            "The HTTP request did not complete successfully, so response headers were not assessed."
        )
    if type(response.status_code) is not int or not 100 <= response.status_code <= 599:
        return _unavailable_result("The HTTP response status code is invalid.")
    if any(
        not isinstance(name, str) or not isinstance(value, str)
        for name, value in response.headers.items()
    ):
        return _unavailable_result("The HTTP response contains invalid header data.")

    try:
        parsed_url = urlsplit(response.final_url)
        _ = parsed_url.port
    except ValueError:
        return _unavailable_result("The HTTP response URL is invalid.")
    if (
        parsed_url.scheme.casefold() not in {"http", "https"}
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        return _unavailable_result("The HTTP response URL is invalid.")
    is_https = parsed_url.scheme.casefold() == "https"

    header_values = {
        name.casefold(): value for name, value in response.headers.items()
    }
    findings: list[Finding] = []
    for name, missing_severity in _HEADER_SPECS:
        if name == "Strict-Transport-Security" and not is_https:
            findings.append(
                _finding(
                    name,
                    "not_assessed",
                    "info",
                    None,
                    "HSTS is only assessed on an HTTPS response.",
                    "Serve the site over HTTPS before configuring HSTS.",
                )
            )
            continue

        value = header_values.get(name.casefold())
        if value is None:
            findings.append(_missing_finding(name, missing_severity))
            continue
        if not value.strip():
            findings.append(
                _finding(
                    name,
                    "invalid",
                    "high" if name in {"Strict-Transport-Security", "Content-Security-Policy"} else "medium",
                    value,
                    "The header is present but its value is empty.",
                    f"Configure a non-empty, valid {name} value.",
                )
            )
            continue

        status, severity, description, recommendation = _VALIDATORS[name](value)
        findings.append(
            _finding(name, status, severity, value, description, recommendation)
        )

    return make_check_result(
        _CHECK_NAME,
        "completed",
        "Security headers were checked for presence and selected value properties.",
        findings,
    )
