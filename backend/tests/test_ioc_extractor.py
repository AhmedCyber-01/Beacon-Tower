"""IOC extraction: every type, defanging, false positives and hostile input."""

import time

import pytest

from backend.processors.ioc_extractor import (
    IocType,
    extract_iocs,
    refang,
    refanged_text,
    valid_base58check_btc,
    valid_bech32_btc,
)


def found(text):
    return {(i.type.value, i.value) for i in extract_iocs(text)}


def test_refang_handles_common_defanging():
    assert refang("hxxps://evil[.]example[.]com/x") == "https://evil.example.com/x"
    assert refang("hxxp[:]//a(.)b{.}c") == "http://a.b.c"
    assert (
        refang("bob[at]example[.]org and bob(@)example.org")
        == "bob@example.org and bob@example.org"
    )
    assert refang("fxp://files[dot]example") == "ftp://files.example"


def test_defanged_iocs_are_extracted_and_flagged():
    iocs = extract_iocs("C2 at hxxps://bad-host[.]ru/gate.php and 203[.]0[.]114[.]9")
    by_type = {i.type: i for i in iocs}
    assert by_type[IocType.URL].value == "https://bad-host.ru/gate.php"
    assert by_type[IocType.URL].defanged
    assert by_type[IocType.DOMAIN].value == "bad-host.ru"
    assert by_type[IocType.IPV4].value == "203.0.114.9"
    assert by_type[IocType.IPV4].defanged


def test_offsets_point_into_the_refanged_text():
    text = "see hxxp://bad[.]example[.]net/p now"
    plain = refanged_text(text)
    url = next(i for i in extract_iocs(text) if i.type is IocType.URL)
    assert plain[url.start : url.end] == "http://bad.example.net/p"


def test_every_ioc_type():
    text = (
        "ip 198.51.100.7 v6 2001:db8:85a3::8a2e:370:7334 domain mal-site.xyz "
        "url https://mal-site.xyz/a?b=1#frag mail admin@mal-site.xyz "
        "md5 5d41402abc4b2a76b9719d911017c592 "
        "sha1 aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d "
        "sha256 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824 "
        "cve cve-2021-44228 btc 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 "
        "bech32 bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
    )
    result = found(text)
    assert ("ipv4", "198.51.100.7") in result
    assert ("ipv6", "2001:db8:85a3::8a2e:370:7334") in result
    assert ("domain", "mal-site.xyz") in result
    assert ("url", "https://mal-site.xyz/a?b=1") in result  # fragment dropped
    assert ("email", "admin@mal-site.xyz") in result
    assert ("md5", "5d41402abc4b2a76b9719d911017c592") in result
    assert ("sha1", "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d") in result
    assert ("sha256", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") in result
    assert ("cve", "CVE-2021-44228") in result
    assert ("btc", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2") in result
    assert ("btc", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq") in result


@pytest.mark.parametrize(
    "text",
    [
        "999.1.1.1 and 1.2.3 and 256.256.256.256",
        "version 1.2.3.4.5 released",
        "run install.sh then edit README.md and main.py",
        "a time of 12:30:45 today",
        "hash-like 12345678901234567890123456789012 numeric id",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "CVE-1850-1234 is not real",
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3",  # checksum broken
        "notanemail@ and @nodomain.com and a@b",
        "file.nottld and foo.bar.invalidtld",
    ],
)
def test_false_positives_are_not_extracted(text):
    assert extract_iocs(text) == []


def test_file_like_tld_is_kept_when_defanged_or_inside_a_url():
    assert ("domain", "payload.sh") in found("payload[.]sh")
    assert ("url", "http://payload.sh/x") in found("http://payload.sh/x")


def test_btc_validators():
    assert valid_base58check_btc("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
    assert valid_base58check_btc("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert not valid_base58check_btc("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz")
    assert not valid_base58check_btc("0BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
    assert valid_bech32_btc("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
    assert valid_bech32_btc("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ")
    assert not valid_bech32_btc("Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")  # mixed case
    assert not valid_bech32_btc("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr")


def test_duplicates_are_reported_once_and_ipv4_mapped_ipv6_is_normalised():
    iocs = extract_iocs("8.8.4.4 8.8.4.4 ::ffff:8.8.4.4 EXAMPLE-bad.COM example-bad.com")
    assert sorted((i.type.value, i.value) for i in iocs) == [
        ("domain", "example-bad.com"),
        ("ipv4", "8.8.4.4"),
    ]


def test_url_edge_cases():
    got = found(
        "(see https://bad.example.net/a.) and https://203.0.113.5:8443/x and hxxp://user:pw@bad.io/"
    )
    assert ("url", "https://bad.example.net/a") in got
    assert ("url", "https://203.0.113.5:8443/x") in got
    assert ("ipv4", "203.0.113.5") in got
    assert ("url", "http://user:pw@bad.io/") in got


def test_hostile_input_is_fast_and_bounded():
    start = time.perf_counter()
    extract_iocs("a" * 400_000)
    extract_iocs("a." * 100_000)
    extract_iocs("@" * 100_000)
    extract_iocs("1." * 100_000)
    extract_iocs("http://" + "a" * 100_000)
    many = " ".join(f"10.{i // 250}.{i % 250}.1 h{i}.example-x.com" for i in range(20_000))
    assert len(extract_iocs(many, max_iocs=100)) == 100
    assert time.perf_counter() - start < 15


def test_empty_and_none_like_input():
    assert extract_iocs("") == []
    assert extract_iocs("no indicators here at all") == []
