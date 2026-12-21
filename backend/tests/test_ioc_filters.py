import pytest

from backend.processors.ioc_extractor import extract_iocs
from backend.processors.ioc_filters import apply_filters, load_lists


def kept(text, lists=None):
    result, dropped = apply_filters(extract_iocs(text), lists or load_lists())
    return {(i.type.value, i.value) for i in result}, dropped


@pytest.mark.parametrize(
    "text,reason",
    [
        ("10.1.2.3", "private or reserved address"),
        ("192.168.0.10", "private or reserved address"),
        ("127.0.0.1", "private or reserved address"),
        ("169.254.169.254", "private or reserved address"),
        ("100.64.0.1", "private or reserved address"),
        ("fd12:3456::1", "private or reserved address"),
        ("8.8.8.8", "well-known benign service"),
        ("2001:4860:4860::8888", "well-known benign service"),
        ("www.google.com", "top site"),
        ("evil.example.org", "reserved or internal name"),
        ("noreply@example.com", "reserved or internal name"),
        ("https://www.microsoft.com/", "top site"),
        ("d41d8cd98f00b204e9800998ecf8427e", "known benign hash"),
    ],
)
def test_false_positives_dropped_with_reason(text, reason):
    result, dropped = kept(text)
    assert dropped.get(reason, 0) >= 1, (text, dropped)
    assert not any(t in ("ipv4", "ipv6", "hash") for t, _ in result if t == "ipv4")


def test_real_indicators_survive():
    result, dropped = kept(
        "45.77.10.20 is not listed but 91.214.124.9 bad-domain.xyz CVE-2024-3400"
    )
    assert ("domain", "bad-domain.xyz") in result and ("cve", "CVE-2024-3400") in result
    assert ("ipv4", "91.214.124.9") in result


def test_full_url_on_a_top_site_is_kept_but_the_bare_site_is_not():
    result, _ = kept(
        "https://github.com/user/repo/releases/download/v1/payload.exe and https://github.com/"
    )
    assert ("url", "https://github.com/user/repo/releases/download/v1/payload.exe") in result
    assert ("url", "https://github.com/") not in result


def test_custom_sinkhole_list(tmp_path):
    sink = tmp_path / "sinks.txt"
    sink.write_text("# comment\nsinkhole.test-lab.net\n198.51.100.0/24\n")
    lists = load_lists("", str(sink), "")
    result, dropped = kept("c2.sinkhole.test-lab.net 198.51.100.77 other-bad.net", lists)
    assert result == {("domain", "other-bad.net")}
    assert dropped == {"known sinkhole": 2}


def test_missing_list_files_are_ignored(tmp_path):
    lists = load_lists("", "", str(tmp_path))
    assert lists.top_sites == frozenset()


def test_documentation_addresses_and_example_names_pass_for_demo_data_only():
    text = "198.51.100.23 c2.example.net"
    live, dropped = kept(text)
    assert live == set() and sum(dropped.values()) == 2
    result, dropped = apply_filters(extract_iocs(text), load_lists(), demo=True)
    assert {(i.type.value, i.value) for i in result} == {
        ("ipv4", "198.51.100.23"),
        ("domain", "c2.example.net"),
    }
    # Private ranges stay out even for demo data.
    assert apply_filters(extract_iocs("10.0.0.1"), load_lists(), demo=True)[0] == []


def test_reserved_suffixes_are_refused_directly():
    from backend.processors.ioc_extractor import ExtractedIoc, IocType
    from backend.processors.ioc_filters import filter_reason

    ioc = ExtractedIoc(IocType.DOMAIN, "printer.corp", 0, 12)
    assert filter_reason(ioc, load_lists()) == "reserved or internal name"
