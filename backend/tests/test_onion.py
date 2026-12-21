"""Onion path: worker -> gateway -> SOCKS5 (fake Tor) -> page. No real Tor traffic."""

import asyncio
import socket
import socketserver
import threading

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.collectors.base import SourceConfig
from backend.collectors.onion_collector import OnionCollector
from backend.collectors.onion_gateway import create_app, fetch_onion
from backend.config import Settings
from backend.errors import AccessRestrictedError, BlockedURLError, TemporaryError
from backend.security.http_client import SafeHttpClient
from backend.security.url_guard import UrlPolicy
from backend.tests.test_security import onion_for

HOST = onion_for(b"\x01" * 32)
URL = f"http://{HOST}/page"


class FakeSocks(socketserver.BaseRequestHandler):
    """Speaks just enough SOCKS5 + HTTP, and records the requested host name."""

    requested: list = []
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 38\r\nConnection: close\r\n\r\n<title>Onion</title><p>Synthetic</p>  "

    def read(self, count):
        data = b""
        while len(data) < count:
            chunk = self.request.recv(count - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    def handle(self):
        _, methods = self.read(2)
        self.read(methods)
        self.request.sendall(b"\x05\x00")
        *_, address_type = self.read(4)
        assert address_type == 3, "the name must be resolved by the proxy, not locally"
        name = self.read(self.read(1)[0]).decode()
        self.read(2)
        self.requested.append(name)
        self.request.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
        self.request.recv(4096)
        self.request.sendall(self.response)


@pytest.fixture
def socks():
    FakeSocks.requested = []
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeSocks)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"socks5h://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def gateway_settings(socks_url="socks5h://tor:9050"):
    return Settings(
        _env_file=None,
        onion_allowlist=HOST,
        onion_gateway_token="synthetic-token",
        tor_socks_url=socks_url,
    )


def test_fetch_goes_through_socks_with_remote_dns(socks):
    result = asyncio.run(fetch_onion(URL, gateway_settings(socks)))
    assert "Synthetic" in result["text"] and FakeSocks.requested == [HOST]


def test_non_socks5h_proxy_refused():
    with pytest.raises(BlockedURLError):
        asyncio.run(fetch_onion(URL, gateway_settings("socks5://tor:9050")))


@pytest.mark.parametrize(
    "response,error",
    [
        (httpx.Response(403), AccessRestrictedError),
        (
            httpx.Response(
                200, headers={"content-type": "text/html"}, content=b"Please complete the CAPTCHA"
            ),
            AccessRestrictedError,
        ),
    ],
)
def test_gateway_never_bypasses(response, error):
    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield response.content

    transport = httpx.MockTransport(
        lambda r: httpx.Response(response.status_code, headers=response.headers, stream=Stream())
    )
    with pytest.raises(error):
        asyncio.run(fetch_onion(URL, gateway_settings(), transport))


def test_gateway_auth_and_allowlist():
    client = TestClient(create_app(gateway_settings()))
    assert client.post("/fetch", json={"url": URL}).status_code == 401
    other = f"http://{onion_for(b'2' * 32)}/"
    denied = client.post(
        "/fetch", json={"url": other}, headers={"X-Gateway-Token": "synthetic-token"}
    )
    assert denied.json()["error_type"] == "blocked_url"


def collector(settings, transport):
    source = SourceConfig(
        1, "onion", "onion", URL, options={"terms_reviewed": True, "authorization_ref": "TEST-1"}
    )
    client = SafeHttpClient(settings, UrlPolicy(frozenset()))
    instance = OnionCollector(source, client, settings)
    instance.gateway_transport = transport
    return instance


def test_worker_to_gateway_to_socks(socks):
    settings = gateway_settings(socks)
    app = create_app(settings)
    result = asyncio.run(collector(settings, httpx.ASGITransport(app=app)).collect())
    assert result.items[0].title == "Onion" and result.items[0].content_type == "html"


def test_gateway_down_is_temporary():
    def down(_request):
        raise httpx.ConnectError("down")

    with pytest.raises(TemporaryError):
        asyncio.run(collector(gateway_settings(), httpx.MockTransport(down)).collect())
