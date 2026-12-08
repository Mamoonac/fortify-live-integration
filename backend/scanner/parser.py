"""HTML extraction helpers for scanner responses."""

from typing import TypedDict
from urllib.parse import urljoin

from bs4 import BeautifulSoup


class FormInput(TypedDict):
    name: str | None
    type: str
    value: str | None


class FormDetails(TypedDict):
    action: str
    method: str
    inputs: list[FormInput]


def extract_page_title(html: str) -> str | None:
    """Return the document title, or None when the page has no title."""
    soup = BeautifulSoup(html, "html.parser")
    title = soup.find("title")
    return title.get_text(" ", strip=True) if title else None


def extract_links(html: str, base_url: str) -> list[str]:
    """Return absolute URLs from non-empty anchor href attributes."""
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    for anchor in soup.find_all("a", href=True):
        href = anchor.get("href")
        if isinstance(href, str) and href.strip():
            links.append(urljoin(base_url, href.strip()))
    return links


def extract_forms(html: str, base_url: str) -> list[FormDetails]:
    """Return forms with resolved actions, methods, and input attributes."""
    soup = BeautifulSoup(html, "html.parser")
    forms: list[FormDetails] = []

    for form in soup.find_all("form"):
        action = form.get("action")
        method = form.get("method")
        fields: list[FormInput] = []

        for field in form.find_all("input"):
            name = field.get("name")
            field_type = field.get("type")
            value = field.get("value")
            fields.append(
                {
                    "name": name if isinstance(name, str) else None,
                    "type": field_type if isinstance(field_type, str) else "text",
                    "value": value if isinstance(value, str) else None,
                }
            )

        forms.append(
            {
                "action": urljoin(base_url, action.strip() if isinstance(action, str) else ""),
                "method": method.lower() if isinstance(method, str) else "get",
                "inputs": fields,
            }
        )

    return forms
