"""GET /api/cve?id=CVE-2021-44228 returns the details of one CVE for my public site.

The CVE number is the only input, and it can only ever become part of three fixed addresses.
Vercel keeps each answer for an hour. No keys, nothing stored.
"""

import json
import logging
import re
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# One exact form only, so a made-up query can't slip past Vercel's cache.
ADDRESS = re.compile(r"/api/cve(?:\.py)?\?id=(CVE-\d{4}-\d{4,9})", re.ASCII)


def lookup(cve: str) -> dict | None:
    from backend import cve_details

    return cve_details.lookup(cve)


class handler(BaseHTTPRequestHandler):  # noqa: N801  (Vercel looks for this name)
    def do_GET(self) -> None:
        asked = ADDRESS.fullmatch(self.path)
        if not asked:
            self._answer(400, {"detail": "ask for one CVE, like ?id=CVE-2021-44228"}, "no-store")
            return
        try:
            found = lookup(asked.group(1))
        except Exception:
            logging.getLogger("beacon-tower").exception("could not look up a CVE")
            self._answer(503, {"detail": "the CVE sources are not answering"}, "no-store")
            return
        if found is None:
            self._answer(404, {"detail": "no such CVE"}, "public, s-maxage=600")
            return
        # A gap is worth asking about again soon. A full answer can stay for an hour.
        keep = 300 if found["kev"] is None or found["epss"] is None else 3600
        self._answer(200, found, f"public, s-maxage={keep}, stale-while-revalidate=86400")

    def _answer(self, status: int, data: dict, cache: str) -> None:
        body = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
