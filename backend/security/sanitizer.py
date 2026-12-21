"""Turn untrusted source text into bounded plain text.

We never keep "sanitised HTML". Everything normalised is plain text, and the
dashboard inserts it with ``textContent`` only.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

_DROP_TAGS = (
    "script",
    "style",
    "noscript",
    "template",
    "iframe",
    "frame",
    "object",
    "embed",
    "applet",
    "svg",
    "math",
    "form",
    "input",
    "button",
    "select",
    "textarea",
    "head",
    "meta",
    "link",
    "base",
    "audio",
    "video",
    "canvas",
)
# Control characters, zero-width characters and bidirectional overrides.
_UNSAFE_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
MAX_HTML_CHARS = 2_000_000


def clean_text(value: object, max_length: int | None = None, *, single_line: bool = False) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    text = _UNSAFE_CHARS.sub("", unicodedata.normalize("NFC", text))
    if single_line:
        text = " ".join(text.split())
    else:
        text = "\n".join(" ".join(line.split()) for line in text.split("\n"))
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text[:max_length] if max_length else text


def html_to_text(markup: str) -> str:
    """Extract visible text. Parsing only: nothing is fetched or executed."""
    if not markup:
        return ""
    markup = markup[:MAX_HTML_CHARS]
    if "<" not in markup and "&" not in markup:
        return clean_text(markup)
    soup = BeautifulSoup(markup, "html.parser")
    for tag in soup(list(_DROP_TAGS)):
        tag.decompose()
    for tag in soup(["p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"]):
        tag.append("\n")
    return clean_text(soup.get_text(" "))


def html_title(markup: str) -> str:
    soup = BeautifulSoup(markup[:MAX_HTML_CHARS], "html.parser")
    node = soup.find("title") or soup.find("h1")
    return clean_text(node.get_text(" "), 500, single_line=True) if node else ""


def safe_http_url(value: object) -> str | None:
    """Return a URL safe to *store and display* (not necessarily to fetch)."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if (
        not value
        or len(value) > 2048
        or _UNSAFE_CHARS.search(value)
        or any(c.isspace() for c in value)
    ):
        return None
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    return value


def defang(indicator: str) -> str:
    """Make a malicious URL or host non-clickable: hxxp://evil[.]example."""
    text = clean_text(indicator, 2048, single_line=True)
    text = re.sub(r"^http", "hxxp", text, flags=re.IGNORECASE)
    text = re.sub(r"^ftp", "fxp", text, flags=re.IGNORECASE)
    scheme, sep, rest = text.partition("://")
    if not sep:
        return text.replace(".", "[.]")
    host, slash, path = rest.partition("/")
    return f"{scheme}://{host.replace('.', '[.]')}{slash}{path}"


def redact(message: str, secrets: list[str] | None = None) -> str:
    """Strip credentials from anything that might be logged or stored."""
    text = str(message)
    for secret in secrets or []:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"/bot\d+:[A-Za-z0-9_-]+", "/bot[REDACTED]", text)
    text = re.sub(
        r"(?i)([?&](?:api_?key|auth[-_]?key|token|key|password)=)[^&\s]+", r"\1[REDACTED]", text
    )
    text = re.sub(r"(://)[^/\s:@]+:[^/\s@]+@", r"\1[REDACTED]@", text)
    return clean_text(text, 1000, single_line=True)
