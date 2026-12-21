"""Fakes shared by the tests. All data here is synthetic."""

from __future__ import annotations

import json

import httpx

PUBLIC_IP = "93.184.215.14"


async def public_resolver(host: str, port: int) -> list[str]:
    return [PUBLIC_IP]


class Stream(httpx.AsyncByteStream):
    def __init__(self, body: bytes):
        self.body = body

    async def __aiter__(self):
        for start in range(0, len(self.body), 4096):
            yield self.body[start : start + 4096]


def reply(
    status: int = 200,
    body: bytes | str | dict | list = b"",
    content_type: str = "application/json",
    headers: dict | None = None,
) -> httpx.Response:
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    if isinstance(body, str):
        body = body.encode()
    return httpx.Response(
        status, headers={"content-type": content_type, **(headers or {})}, stream=Stream(body)
    )


class Router:
    """Mock transport. Routes map a URL substring to a response, list or callable."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        for fragment, answer in self.routes.items():
            if fragment in str(request.url):
                if isinstance(answer, list):
                    answer = answer.pop(0) if len(answer) > 1 else answer[0]
                if isinstance(answer, Exception):
                    raise answer
                if callable(answer):
                    return answer(request)
                return reply(**answer)
        return reply(404, b"not found", "text/plain")


def kev(*cves: str, description: str = "Synthetic flaw for testing.") -> dict:
    return {
        "catalogVersion": "test",
        "vulnerabilities": [
            {
                "cveID": cve,
                "vendorProject": "ExampleVendor",
                "product": "ExampleProduct",
                "vulnerabilityName": f"Synthetic vulnerability {cve}",
                "dateAdded": "2026-01-15",
                "shortDescription": description,
                "requiredAction": "Patch.",
                "dueDate": "2026-02-05",
                "knownRansomwareCampaignUse": "Unknown",
                "cwes": ["CWE-79"],
                "notes": "",
            }
            for cve in cves
        ],
    }


def rss(*items: tuple[str, str, str]) -> str:
    entries = "".join(
        f"<item><guid>{guid}</guid><title>{title}</title>"
        f"<link>https://feeds.example.org/{guid}</link><description>{body}</description>"
        "<pubDate>Mon, 05 Jan 2026 10:00:00 GMT</pubDate></item>"
        for guid, title, body in items
    )
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>{entries}</channel></rss>'
