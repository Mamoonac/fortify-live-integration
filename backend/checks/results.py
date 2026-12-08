"""Shared JSON-compatible result types for scanner checks."""

from typing import Literal, TypedDict


FindingStatus = Literal[
    "available",
    "unavailable",
    "request_failed",
    "missing",
    "valid",
    "weak",
    "invalid",
    "not_assessed",
]
CheckStatus = Literal["completed", "error", "not_assessed"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class Finding(TypedDict):
    check_name: str
    name: str
    status: FindingStatus
    severity: Severity
    evidence: str | None
    description: str
    recommendation: str


class CheckResult(TypedDict):
    check_name: str
    status: CheckStatus
    summary: str
    findings: list[Finding]


def make_finding(
    check_name: str,
    name: str,
    status: FindingStatus,
    severity: Severity,
    evidence: str | None,
    description: str,
    recommendation: str,
) -> Finding:
    return {
        "check_name": check_name,
        "name": name,
        "status": status,
        "severity": severity,
        "evidence": evidence,
        "description": description,
        "recommendation": recommendation,
    }


def make_check_result(
    check_name: str,
    status: CheckStatus,
    summary: str,
    findings: list[Finding],
) -> CheckResult:
    return {
        "check_name": check_name,
        "status": status,
        "summary": summary,
        "findings": findings,
    }
