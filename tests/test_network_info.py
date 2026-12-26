"""Focused unit tests for core.network_info Public IP validation and HTTPS safeguards.

All tests are strictly offline using mocked urllib openers (no real network calls).
"""

from __future__ import annotations

import io
import json
import math
import ssl
import urllib.error
import urllib.request
from typing import Any

import pytest

from core import network_info as ni


@pytest.mark.parametrize(
    ("raw_ip", "expected_canonical", "expected_family"),
    [
        ("1.1.1.1", "1.1.1.1", "IPv4"),
        ("8.8.8.8", "8.8.8.8", "IPv4"),
        ("9.9.9.9", "9.9.9.9", "IPv4"),
        ("2606:4700:4700::1111", "2606:4700:4700::1111", "IPv6"),
        (
            "2001:4860:4860:0000:0000:0000:0000:8888",
            "2001:4860:4860::8888",
            "IPv6",
        ),
    ],
)
def test_validate_global_public_ip_accepts_global_ipv4_and_ipv6(
    raw_ip: str,
    expected_canonical: str,
    expected_family: str,
) -> None:
    canonical, family = ni.validate_global_public_ip(raw_ip)
    assert canonical == expected_canonical
    assert family == expected_family


@pytest.mark.parametrize(
    ("category", "bad_ip"),
    [
        # Private (RFC 1918 / ULA)
        ("private-v4-10", "10.0.0.1"),
        ("private-v4-172", "172.16.0.1"),
        ("private-v4-192", "192.168.1.1"),
        ("private-v6-fc", "fc00::1"),
        ("private-v6-fd", "fd12:3456:789a::1"),
        # Reserved / protocol / benchmarking / broadcast
        ("reserved-v4", "240.0.0.1"),
        ("broadcast-v4", "255.255.255.255"),
        ("ietf-protocol-v4", "192.0.0.1"),
        ("benchmark-v4", "198.18.0.1"),
        # Loopback
        ("loopback-v4", "127.0.0.1"),
        ("loopback-v4-high", "127.255.255.254"),
        ("loopback-v6", "::1"),
        # Link-local
        ("link-local-v4", "169.254.1.1"),
        ("link-local-v6", "fe80::1"),
        # Multicast
        ("multicast-v4", "224.0.0.1"),
        ("multicast-v4-ssdp", "239.255.255.250"),
        ("multicast-v6-link", "ff02::1"),
        ("multicast-v6-global", "ff0e::1"),
        # Unspecified
        ("unspecified-v4", "0.0.0.0"),
        ("unspecified-v6", "::"),
        # Documentation (RFC 5737 / RFC 3849)
        ("doc-v4-test-net-1", "192.0.2.1"),
        ("doc-v4-test-net-2", "198.51.100.1"),
        ("doc-v4-test-net-3", "203.0.113.1"),
        ("doc-v6-doc", "2001:db8::1"),
        # CGNAT (RFC 6598)
        ("cgnat-low", "100.64.0.1"),
        ("cgnat-high", "100.127.255.254"),
        # Scoped IPv6
        ("scoped-v6-link-local", "fe80::1%eth0"),
        ("scoped-v6-numeric-zone", "fe80::1%12"),
        ("scoped-v6-multicast", "ff02::1%lo0"),
        ("scoped-v6-global", "2606:4700:4700::1111%eth0"),
        # IPv4-mapped IPv6 literals (including mapped globally routable IPv4)
        ("mapped-private-10", "::ffff:10.0.0.1"),
        ("mapped-private-192", "::ffff:192.168.1.1"),
        ("mapped-loopback", "::ffff:127.0.0.1"),
        ("mapped-link-local", "::ffff:169.254.1.1"),
        ("mapped-multicast", "::ffff:224.0.0.1"),
        ("mapped-unspecified", "::ffff:0.0.0.0"),
        ("mapped-reserved", "::ffff:240.0.0.1"),
        ("mapped-doc", "::ffff:192.0.2.1"),
        ("mapped-cgnat", "::ffff:100.64.0.1"),
        ("mapped-global-v4", "::ffff:1.1.1.1"),
        # NAT64 prefixes wrapping non-global IPv4 (plus reserved well-known prefix)
        ("nat64-wkp-private", "64:ff9b::10.0.0.1"),
        ("nat64-wkp-loopback", "64:ff9b::127.0.0.1"),
        ("nat64-wkp-doc", "64:ff9b::192.0.2.1"),
        ("nat64-wkp-multicast", "64:ff9b::224.0.0.1"),
        ("nat64-wkp-cgnat", "64:ff9b::100.64.0.1"),
        ("nat64-local-private", "64:ff9b:1::10.0.0.1"),
        ("nat64-wkp-global-reserved", "64:ff9b::1.1.1.1"),
    ],
)
def test_validate_global_public_ip_rejects_non_global_addresses_without_echoing(
    category: str,
    bad_ip: str,
) -> None:
    with pytest.raises(ni.NetworkLookupError) as exc_info:
        ni.validate_global_public_ip(bad_ip)
    assert bad_ip not in str(exc_info.value), f"Rejected address echoed for {category}"


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        " 1.1.1.1",
        "1.1.1.1\n",
        "not-an-ip",
        "1.1.1.999",
        "1" * 46,
        None,
        12345,
        ["1.1.1.1"],
    ],
)
def test_validate_global_public_ip_rejects_malformed_or_non_string_values(
    bad_value: object,
) -> None:
    with pytest.raises(ni.NetworkLookupError):
        ni.validate_global_public_ip(bad_value)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api64.ipify.org?format=json",
        "https://user:pass@api64.ipify.org?format=json",
        "https://api64.ipify.org:8443?format=json",
        "https://api64.ipify.org?format=json#frag",
        "https:///no-host",
    ],
)
def test_network_info_service_rejects_unsafe_endpoints(bad_url: str) -> None:
    with pytest.raises(ValueError):
        ni.NetworkInfoService(endpoint_url=bad_url)


@pytest.mark.parametrize("bad_timeout", [0, -1.0, math.nan, math.inf, -math.inf, True, "5"])
def test_network_info_service_rejects_invalid_timeouts(bad_timeout: Any) -> None:
    svc = ni.NetworkInfoService()
    with pytest.raises(ValueError):
        svc.fetch_public_ip(timeout_seconds=bad_timeout)


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status
        self.read_sizes: list[int | None] = []

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        return self._body[:size] if size >= 0 else self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


def test_fetch_public_ip_enforces_strict_tls_no_redirect_and_size_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    fake_resp = _FakeHTTPResponse(json.dumps({"ip": "2606:4700:4700::1111"}).encode("utf-8"))

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float) -> _FakeHTTPResponse:
            captured["url"] = req.full_url
            captured["timeout"] = timeout
            return fake_resp

    def _fake_build_opener(*handlers: object) -> _FakeOpener:
        captured["handlers"] = handlers
        return _FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", _fake_build_opener)

    svc = ni.NetworkInfoService()
    info = svc.fetch_public_ip(timeout_seconds=99.0)

    assert info.ip_address == "2606:4700:4700::1111"
    assert info.is_sample is False
    assert "IPv6" in info.isp_or_org
    assert svc.service_name in info.isp_or_org
    assert captured["url"] == ni.DEFAULT_PUBLIC_IP_ENDPOINT
    assert captured["timeout"] == ni.MAX_TIMEOUT_SECONDS
    assert fake_resp.read_sizes == [ni.MAX_RESPONSE_BYTES + 1]

    https_handlers = [h for h in captured["handlers"] if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https_handlers) == 1
    ctx = https_handlers[0]._context  # noqa: SLF001
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert any(isinstance(h, ni._NoRedirectHandler) for h in captured["handlers"])  # noqa: SLF001


@pytest.mark.parametrize(
    ("body", "expected_fragment"),
    [
        (b"", "empty response"),
        (b"{" + b"a" * (ni.MAX_RESPONSE_BYTES + 5), "size limit"),
        (b"\xff\xfe", "UTF-8"),
        (b"{not-json", "JSON"),
        (b'{"address":"1.1.1.1"}', "'ip' field"),
        (b'{"ip":"10.0.0.1"}', "non-globally-routable"),
        (b'{"ip":"fe80::1%eth0"}', "scoped IPv6"),
    ],
)
def test_fetch_public_ip_rejects_bad_payloads_without_echoing_ip(
    monkeypatch: pytest.MonkeyPatch,
    body: bytes,
    expected_fragment: str,
) -> None:
    fake_resp = _FakeHTTPResponse(body)

    class _FakeOpener:
        def open(self, _req: urllib.request.Request, timeout: float) -> _FakeHTTPResponse:
            assert timeout > 0
            return fake_resp

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_h: _FakeOpener())

    svc = ni.NetworkInfoService()
    with pytest.raises(ni.NetworkLookupError) as exc_info:
        svc.fetch_public_ip()
    msg = str(exc_info.value)
    assert expected_fragment in msg
    assert "10.0.0.1" not in msg
    assert "fe80::1%eth0" not in msg


def test_fetch_public_ip_maps_redirect_http_timeout_and_tls_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    svc = ni.NetworkInfoService()

    # Redirect handler refuses redirects directly.
    handler = ni._NoRedirectHandler()  # noqa: SLF001
    with pytest.raises(ni.NetworkLookupError, match="redirect"):
        handler.redirect_request(
            urllib.request.Request(ni.DEFAULT_PUBLIC_IP_ENDPOINT),
            io.BytesIO(),
            302,
            "Found",
            {},
            "http://example.invalid/",
        )

    errors_and_fragments = [
        (urllib.error.HTTPError(ni.DEFAULT_PUBLIC_IP_ENDPOINT, 503, "Unavailable", {}, None), "HTTP 503"),  # type: ignore[arg-type]
        (TimeoutError("timed out"), "timed out"),
        (urllib.error.URLError(TimeoutError("slow")), "timed out"),
        (ssl.SSLCertVerificationError("bad cert"), "TLS certificate validation failed"),
        (urllib.error.URLError(ssl.SSLCertVerificationError("bad cert")), "TLS certificate validation failed"),
    ]
    for err, fragment in errors_and_fragments:

        class _RaisingOpener:
            def __init__(self, exc: Exception) -> None:
                self._exc = exc

            def open(self, _req: urllib.request.Request, timeout: float) -> object:
                raise self._exc

        monkeypatch.setattr(urllib.request, "build_opener", lambda *_h, exc=err: _RaisingOpener(exc))
        with pytest.raises(ni.NetworkLookupError, match=fragment):
            svc.fetch_public_ip()
