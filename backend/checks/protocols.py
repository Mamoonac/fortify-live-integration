"""Structural interfaces used by checks without importing scanner modules."""

from typing import Protocol


class HttpResponseLike(Protocol):
    final_url: str
    status_code: int | None
    headers: dict[str, str]
    error: str | None
    error_type: str | None
    redirect_history: tuple[str, ...]
    request_history: tuple[str, ...]


class HttpClientLike(Protocol):
    verify_ssl: bool

    def get(self, url: str) -> HttpResponseLike:
        """Perform a validated HTTP request."""
