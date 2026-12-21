import asyncio

import pytest

from backend.errors import BlockedURLError
from backend.security.sanitizer import clean_text, defang, html_to_text, redact, safe_http_url
from backend.security.url_guard import (
    UrlPolicy,
    check_address,
    is_valid_onion_v3,
    resolve_and_check,
    validate_onion_url,
    validate_url,
)

POLICY = UrlPolicy(frozenset({"feeds.example.org"}))
# A syntactically valid v3 address generated from an all-zero test key.
import base64
import hashlib


def onion_for(key: bytes) -> str:
    checksum = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    return base64.b32encode(key + checksum + b"\x03").decode().lower() + ".onion"


def test_allowed_url_passes():
    target = validate_url("https://feeds.example.org/a?b=1", POLICY)
    assert (target.host, target.port) == ("feeds.example.org", 443)


@pytest.mark.parametrize(
    "url",
    [
        "http://feeds.example.org/",
        "ftp://feeds.example.org/",
        "file:///etc/passwd",
        "gopher://feeds.example.org/",
        "https://evil.example.com/",
        "https://sub.feeds.example.org/",
        "https://feeds.example.org.evil.com/",
        "https://feeds.example.org@evil.com/",
        "https://user:pw@feeds.example.org/",
        "https://evil.com\\@feeds.example.org/",
        "https://feeds.example.org:8443/",
        "https://feeds.example.org./",
        "https://127.0.0.1/",
        "https://2130706433/",
        "https://[::1]/",
        "https://feeds.example.org/a b",
        "https://feeds.example.org/\r\nHost: x",
        "https://fееds.example.org/",  # Cyrillic homoglyphs
        "",
    ],
)
def test_dangerous_urls_are_blocked(url):
    with pytest.raises(BlockedURLError):
        validate_url(url, POLICY)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.5",
        "172.16.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "fd00:ec2::254",
        "224.0.0.1",
    ],
)
def test_internal_addresses_are_blocked(address):
    with pytest.raises(BlockedURLError):
        check_address(address, "feeds.example.org", POLICY)


def test_private_host_exception_never_covers_metadata():
    policy = UrlPolicy(frozenset({"misp.local"}), private_hosts=frozenset({"misp.local"}))
    check_address("10.0.0.5", "misp.local", policy)
    for address in ("169.254.169.254", "fd00:ec2::254", "127.0.0.1"):
        with pytest.raises(BlockedURLError):
            check_address(address, "misp.local", policy)


def test_one_private_dns_answer_blocks_the_host():
    async def resolver(host, port):
        return ["93.184.215.14", "10.0.0.1"]

    target = validate_url("https://feeds.example.org/", POLICY)
    with pytest.raises(BlockedURLError):
        asyncio.run(resolve_and_check(target, POLICY, resolver))


def test_onion_validation():
    good = onion_for(bytes(range(32)))
    assert is_valid_onion_v3(good)
    assert validate_onion_url(f"http://{good}/page", frozenset({good})) == good
    broken = ("b" if good[0] != "b" else "c") + good[1:]
    assert not is_valid_onion_v3(broken)
    for url, allow in [
        (f"http://{good}/", frozenset()),
        (f"http://{good}:22/", frozenset({good})),
        (f"http://u@{good}/", frozenset({good})),
        ("http://example.com/", frozenset({"example.com"})),
    ]:
        with pytest.raises(BlockedURLError):
            validate_onion_url(url, allow)


def test_clearnet_client_refuses_onion():
    host = onion_for(bytes(32))
    with pytest.raises(BlockedURLError):
        validate_url(f"https://{host}/", UrlPolicy(frozenset({host})))


def test_html_is_reduced_to_text():
    text = html_to_text(
        "<h1>Alert</h1><script>steal()</script><style>x{}</style><iframe src=//evil></iframe>"
        '<p onclick="x()">Body <a href="javascript:alert(1)">link</a></p><svg onload=x></svg>'
    )
    assert "Alert" in text and "Body" in text and "link" in text
    for banned in ("steal", "<", "javascript", "onclick", "iframe"):
        assert banned not in text


def test_control_and_bidi_characters_removed():
    assert clean_text("a\x00b\u202ec\u200bd\x1b[31m") == "abcd[31m"


@pytest.mark.parametrize(
    "value", ["javascript:alert(1)", "data:text/html,x", "//x.com", "https://u:p@x.com", "a b", 5]
)
def test_unsafe_display_urls_rejected(value):
    assert safe_http_url(value) is None


def test_defang():
    assert defang("http://bad.example.com/a.exe") == "hxxp://bad[.]example[.]com/a.exe"
    assert defang("10.0.0.1") == "10[.]0[.]0[.]1"


def test_redaction():
    message = (
        "GET https://api.telegram.org/bot123456:AAE_x-y/getUpdates?api_key=abc123 "
        "via http://user:hunter2@proxy secret=topsecret"
    )
    cleaned = redact(message, ["topsecret"])
    for secret in ("AAE_x-y", "abc123", "hunter2", "topsecret"):
        assert secret not in cleaned
