"""Unit tests for Google Safe Browsing v5 URL canonicalization, expressions, and hashing."""

from __future__ import annotations

import base64
import hashlib

import pytest

from app.utils.safebrowsing_url import (
    canonicalize_url,
    compute_expression_hashes,
    encode_hash_prefixes_b64,
    extract_unique_hash_prefixes,
    generate_suffix_prefix_expressions,
    prepare_url_hashes,
)


@pytest.mark.parametrize(
    ("raw_url", "expected"),
    [
        ("http://host/%25%32%35", "http://host/%25"),
        ("http://host/%25%32%35%25%32%35", "http://host/%25%25"),
        ("http://host/%252525", "http://host/%25"),
        ("http://host/asdf%25%32%35asd", "http://host/asdf%25asd"),
        ("http://host/%%%25%32%35asd%%", "http://host/%25%25%25asd%25%25"),
        ("http://www.google.com/", "http://www.google.com/"),
        (
            "http://%31%36%38%2e%31%38%38%2e%39%39%2e%32%36/%2E%73%65%63%75%72%65/%77%77%77%2E%65%62%61%79%2E%63%6F%6D/",
            "http://168.188.99.26/.secure/www.ebay.com/",
        ),
        (
            "http://195.127.0.11/uploads/%20%20%20%20/.verify/.eBaysecure=updateuserdataxplimnbqmn-xplmvalidateinfoswqpcgdx/",
            "http://195.127.0.11/uploads/%20%20%20%20/.verify/.eBaysecure=updateuserdataxplimnbqmn-xplmvalidateinfoswqpcgdx/",
        ),
        (
            "http://host%23.com/%257Ea%2521b%2540c%2523d%2524e%25f%255E00%252611%252A22%252833%252944_55%252B66",
            "http://host%23.com/~a!b@c%23d$e%25f^00&11*22(33)44_55+66",
        ),
        ("http://3279880203/blah", "http://195.127.0.11/blah"),
        ("http://0177.0.0.1/admin", "http://127.0.0.1/admin"),
        ("http://0x7f.0x0.0x0.0x1/login", "http://127.0.0.1/login"),
        ("http://127.1/login", "http://127.0.0.1/login"),
        ("http://127.0.257/login", "http://127.0.1.1/login"),
        ("http://0x7f.1/", "http://127.0.0.1/"),
        ("http://[2001:0db8:0000::1]/path", "http://[2001:db8::1]/path"),
        ("http://[::ffff:1.2.3.4]/phish", "http://1.2.3.4/phish"),
        ("http://[0:0:0:0:0:ffff:c000:0280]/", "http://192.0.2.128/"),
        ("http://[64:ff9b::1.2.3.4]/test", "http://1.2.3.4/test"),
        ("http://[64:ff9b::0102:0304]/test", "http://1.2.3.4/test"),
        ("http://www.google.com/blah/..", "http://www.google.com/"),
        ("http://www.google.com/blah/.", "http://www.google.com/blah/"),
        ("http://www.google.com/a/b/./../c", "http://www.google.com/a/c"),
        ("http://www.google.com/../../a", "http://www.google.com/a"),
        ("http://www.google.com//a///b//c", "http://www.google.com/a/b/c"),
        ("http://www.google.com/a?x=1//2&next=/p/../q", "http://www.google.com/a?x=1//2&next=/p/../q"),
        ("http://www.google.com/foo\tbar\r\nbaz", "http://www.google.com/foobarbaz"),
        ("http://www.google.com/foo%0abar", "http://www.google.com/foo%0Abar"),
        ("http://www.google.com/#evil=1", "http://www.google.com/"),
        ("http://www.google.com/path?a=1#frag", "http://www.google.com/path?a=1"),
        ("http://...www..example.com../path", "http://www.example.com/path"),
        ("https://user:pass@Example.COM:8443/login", "https://example.com/login"),
        ("example.com", "http://example.com/"),
        ("https://münchen.de/pfad", "https://xn--mnchen-3ya.de/pfad"),
        ("http://www.google.com/foo bar\x7f", "http://www.google.com/foo%20bar%7F"),
    ],
)
def test_canonicalize_url_vectors(raw_url: str, expected: str) -> None:
    """Canonicalization matches Google Safe Browsing URLs and Hashing rules."""
    assert canonicalize_url(raw_url) == expected


@pytest.mark.parametrize("bad_url", ["", "   ", "\t\r\n", "http://", "http:///path", "http://[bad"])
def test_canonicalize_url_rejects_invalid_inputs(bad_url: str) -> None:
    """Malformed or empty URLs fail closed with ValueError."""
    with pytest.raises(ValueError):
        canonicalize_url(bad_url)


def test_suffix_prefix_expressions_basic_and_query_handling() -> None:
    """Expression builder emits expected host-suffix and path-prefix combinations."""
    exprs = generate_suffix_prefix_expressions("http://a.b.c/1/2.html?param=1")
    assert exprs == [
        "a.b.c/1/2.html?param=1",
        "a.b.c/1/2.html",
        "a.b.c/",
        "a.b.c/1/",
        "b.c/1/2.html?param=1",
        "b.c/1/2.html",
        "b.c/",
        "b.c/1/",
    ]


def test_suffix_prefix_expressions_respects_psl_and_caps() -> None:
    """PSL prevents stripping down to public suffixes, caps at 5 hosts x 6 paths <= 30."""
    uk_exprs = generate_suffix_prefix_expressions(
        "https://x.y.z.example.co.uk/a/b/c/d/e/file.html?q=1"
    )
    hosts_seen = {expr.split("/", 1)[0] for expr in uk_exprs}
    assert hosts_seen == {
        "x.y.z.example.co.uk",
        "y.z.example.co.uk",
        "z.example.co.uk",
        "example.co.uk",
    }
    assert "co.uk" not in hosts_seen
    assert "uk" not in hosts_seen
    assert len(uk_exprs) <= 30

    private_psl_exprs = generate_suffix_prefix_expressions("https://sub.app.github.io/login")
    private_hosts = {expr.split("/", 1)[0] for expr in private_psl_exprs}
    assert private_hosts == {"sub.app.github.io", "app.github.io"}
    assert "github.io" not in private_hosts

    deep_exprs = generate_suffix_prefix_expressions(
        "https://h1.h2.h3.h4.h5.h6.example.com/p1/p2/p3/p4/p5/index.html?k=v"
    )
    deep_hosts = {expr.split("/", 1)[0] for expr in deep_exprs}
    assert len(deep_hosts) == 5
    assert "h1.h2.h3.h4.h5.h6.example.com" in deep_hosts
    assert "example.com" in deep_hosts
    assert len(deep_exprs) == 30


def test_suffix_prefix_expressions_do_not_split_ip_addresses() -> None:
    """IPv4 and IPv6 hosts produce only the single exact IP host candidate."""
    ipv4_exprs = generate_suffix_prefix_expressions("http://1.2.3.4/1/2/index.html")
    assert ipv4_exprs == [
        "1.2.3.4/1/2/index.html",
        "1.2.3.4/",
        "1.2.3.4/1/",
        "1.2.3.4/1/2/",
    ]

    ipv6_exprs = generate_suffix_prefix_expressions("http://[2001:db8::1]/a/b")
    assert ipv6_exprs == [
        "[2001:db8::1]/a/b",
        "[2001:db8::1]/",
        "[2001:db8::1]/a/",
    ]


def test_hashing_and_unique_prefix_extraction() -> None:
    """SHA-256 digests, 4-byte prefix extraction, deduplication, and base64 match spec."""
    exprs = generate_suffix_prefix_expressions("https://phish.example.com/login")
    digests = compute_expression_hashes(exprs)
    expected_digest = hashlib.sha256(b"phish.example.com/login").digest()
    assert len(expected_digest) == 32
    assert digests["phish.example.com/login"] == expected_digest

    # Verify deduplication of identical 4-byte prefixes preserves order.
    dup_hashes = [
        b"\x01\x02\x03\x04" + b"\xaa" * 28,
        b"\x05\x06\x07\x08" + b"\xbb" * 28,
        b"\x01\x02\x03\x04" + b"\xcc" * 28,
    ]
    unique = extract_unique_hash_prefixes(dup_hashes)
    assert unique == [b"\x01\x02\x03\x04", b"\x05\x06\x07\x08"]
    b64 = encode_hash_prefixes_b64(unique)
    assert b64 == [
        base64.b64encode(b"\x01\x02\x03\x04").decode("ascii"),
        base64.b64encode(b"\x05\x06\x07\x08").decode("ascii"),
    ]

    prepared = prepare_url_hashes("https://sub.example.com/path?a=1")
    assert prepared.canonical_url == "https://sub.example.com/path?a=1"
    assert len(prepared.full_hashes) == len(prepared.expressions)
    assert all(len(prefix) == 4 for prefix in prepared.unique_prefixes)
    assert len(prepared.unique_prefixes_b64) == len(prepared.unique_prefixes)


# What we have coded so far: Added Safe Browsing URL canonicalization and hashing tests.
