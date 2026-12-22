"""The one function behind my public site: GET /api/live returns fresh data from public feeds.

Vercel keeps the answer for an hour, so the feeds see about one visit an hour from here, no matter
how many people open the site. It takes no input, uses no keys and stores nothing.
"""

import logging
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def build() -> bytes:
    # Imported here so that a broken install gives a clean 503 and a log line, not a crash page.
    from backend import public_site

    return public_site.to_json(public_site.build())


FRESH_SECONDS = 3600
RETRY_SECONDS = 300
_lock = threading.Lock()
_saved: tuple[float, bytes | None] = (0.0, None)


def current() -> bytes | None:
    """The saved answer, rebuilt after an hour, or None if the feeds failed in the last 5 min."""
    global _saved
    with _lock:
        until, body = _saved
        if time.monotonic() >= until:
            try:
                body, keep = build(), FRESH_SECONDS
            except Exception as error:
                handler.reason = f"{type(error).__name__} {getattr(error, 'name', '')}"
                logging.getLogger("beacon-tower").exception("could not build the public data")
                body, keep = None, RETRY_SECONDS
            _saved = (time.monotonic() + keep, body)
        return body


class handler(BaseHTTPRequestHandler):  # noqa: N801  (Vercel looks for this name)
    reason = ""

    def do_GET(self) -> None:
        # A made-up query string would skip Vercel's cache, so it isn't allowed.
        if "?" in self.path:
            self._answer(400, b'{"detail":"this takes no parameters"}', "no-store")
            return
        body = current()
        if body is None:
            self._answer(503, b'{"detail":"the feeds are not answering"}', "no-store")
        else:
            self._answer(
                200, body, f"public, s-maxage={FRESH_SECONDS}, stale-while-revalidate=86400"
            )

    def _answer(self, status: int, body: bytes, cache: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Length", str(len(body)))
        if self.reason:
            self.send_header("X-Reason", self.reason)
        self.end_headers()
        self.wfile.write(body)
