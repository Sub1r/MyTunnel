"""On-demand HTTPS Public IP lookup service for MyTunnel.

Security & privacy design:
- Strictly on-demand: never called automatically on startup or in the background.
- Uses a single explicit HTTPS endpoint (`https://api64.ipify.org?format=json`)
  with standard TLS certificate verification (TLS 1.2+, hostname checking enabled)
  and redirects disabled to avoid silent downgrade or rerouting to another host.
- Enforces bounded timeout and bounded response size (1 KiB).
- Strictly validates the returned string with `ipaddress.ip_address()`.
- Never logs, prints, caches to disk, or persists the returned IP address.
- Performs ONE lookup only; this is NOT a complete DNS or dual-stack IPv4/IPv6
  leak check.
"""

from __future__ import annotations

import ipaddress
import json
import math
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from core.elevated_helper import sanitize_detail
from models.connection import PublicIPInfo

DEFAULT_PUBLIC_IP_SERVICE_NAME = "api64.ipify.org (ipify)"
DEFAULT_PUBLIC_IP_ENDPOINT = "https://api64.ipify.org?format=json"
DEFAULT_TIMEOUT_SECONDS = 5.0
MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 1024
MAX_IP_STRING_LENGTH = 45  # Max canonical IPv6 textual length (incl. IPv4-mapped)
_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


class NetworkLookupError(RuntimeError):
    """Sanitized failure raised when an on-demand public IP lookup cannot complete."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects so lookups cannot downgrade or hit undisclosed hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise NetworkLookupError(
            f"Public IP service returned an unexpected redirect (HTTP {int(code)}); refused."
        )


def _validate_https_endpoint(endpoint_url: str) -> str:
    """Validate that the configured lookup URL is strictly HTTPS without userinfo or odd ports."""
    if not isinstance(endpoint_url, str) or not endpoint_url.strip():
        raise ValueError("Public IP endpoint URL must be a non-empty HTTPS URL.")
    parsed = urllib.parse.urlsplit(endpoint_url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("Public IP endpoint must use HTTPS.")
    if not parsed.hostname:
        raise ValueError("Public IP endpoint must include a valid hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Public IP endpoint must not include embedded credentials.")
    if parsed.fragment:
        raise ValueError("Public IP endpoint must not include a URL fragment.")
    if parsed.port not in (None, 443):
        raise ValueError("Public IP endpoint must use standard HTTPS port 443.")
    return endpoint_url.strip()


def _validate_timeout(timeout_seconds: float) -> float:
    """Require a finite positive timeout bounded to a safe ceiling."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError("Timeout must be a positive number of seconds.")
    val = float(timeout_seconds)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("Timeout must be a finite positive number of seconds.")
    return max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, val))


def _create_tls_context() -> ssl.SSLContext:
    """Create a strict default TLS context with certificate and hostname verification."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _is_public_global_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True only when an address is globally routable and not in excluded classes."""
    return (
        addr.is_global
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_unspecified
    )


def validate_global_public_ip(raw_ip: object) -> tuple[str, str]:
    """Validate that `raw_ip` is an unscoped, globally routable IPv4 or IPv6 literal.

    Never echoes the rejected address in exception messages.
    """
    if (
        not isinstance(raw_ip, str)
        or not raw_ip
        or len(raw_ip) > MAX_IP_STRING_LENGTH
        or raw_ip != raw_ip.strip()
        or any(ord(ch) < 33 or ord(ch) > 126 for ch in raw_ip)
    ):
        raise NetworkLookupError("Public IP service returned an invalid IP value.")

    if "%" in raw_ip:
        raise NetworkLookupError("Public IP service returned a scoped IPv6 address.")

    try:
        parsed_ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise NetworkLookupError("Public IP service returned a malformed IP address.") from exc

    if getattr(parsed_ip, "scope_id", None) is not None:
        raise NetworkLookupError("Public IP service returned a scoped IPv6 address.")

    if isinstance(parsed_ip, ipaddress.IPv6Address):
        if parsed_ip.ipv4_mapped is not None:
            raise NetworkLookupError(
                "Public IP service returned an IPv4-mapped IPv6 address."
            )
        if parsed_ip in _NAT64_WELL_KNOWN_PREFIX:
            embedded_v4 = ipaddress.IPv4Address(int(parsed_ip) & 0xFFFFFFFF)
            if not _is_public_global_address(embedded_v4):
                raise NetworkLookupError(
                    "Public IP service returned a non-globally-routable NAT64 IPv6 address."
                )

    if not _is_public_global_address(parsed_ip):
        raise NetworkLookupError("Public IP service returned a non-globally-routable IP address.")

    ip_family = "IPv4" if parsed_ip.version == 4 else "IPv6"
    return str(parsed_ip), ip_family


def _parse_public_ip_json(raw_bytes: bytes) -> tuple[str, str]:
    """Strictly parse `{"ip": "<global-ip>"}` and return `(canonical_ip, ip_family)`."""
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise NetworkLookupError("Public IP service response was not valid UTF-8.") from exc

    try:
        data = json.loads(text)
    except ValueError as exc:
        raise NetworkLookupError("Public IP service response was not valid JSON.") from exc

    if not isinstance(data, dict) or "ip" not in data:
        raise NetworkLookupError("Public IP service response did not contain an 'ip' field.")

    return validate_global_public_ip(data.get("ip"))


class NetworkInfoService:
    """Checks the machine's visible public IP address via a single on-demand HTTPS request."""

    def __init__(
        self,
        *,
        endpoint_url: str = DEFAULT_PUBLIC_IP_ENDPOINT,
        service_name: str = DEFAULT_PUBLIC_IP_SERVICE_NAME,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._endpoint_url = _validate_https_endpoint(endpoint_url)
        clean_name = sanitize_detail(service_name).strip()
        if not clean_name:
            raise ValueError("service_name must be non-empty.")
        self._service_name = clean_name
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not (16 <= max_response_bytes <= MAX_RESPONSE_BYTES):
            raise ValueError(f"max_response_bytes must be between 16 and {MAX_RESPONSE_BYTES}.")
        self._max_response_bytes = max_response_bytes

    @property
    def endpoint_url(self) -> str:
        return self._endpoint_url

    @property
    def service_name(self) -> str:
        return self._service_name

    def fetch_public_ip(self, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS) -> PublicIPInfo:
        """Perform one on-demand HTTPS public IP lookup and return sanitized display metadata.

        Never logs or persists the returned IP address.
        """
        timeout = _validate_timeout(timeout_seconds)
        ctx = _create_tls_context()
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            _NoRedirectHandler(),
        )
        request = urllib.request.Request(
            self._endpoint_url,
            method="GET",
            headers={
                "Accept": "application/json",
                "User-Agent": "MyTunnel-PublicIPCheck",
            },
        )

        try:
            with opener.open(request, timeout=timeout) as response:
                status = getattr(response, "status", None)
                if status is not None and int(status) != 200:
                    raise NetworkLookupError(f"Public IP service returned HTTP {int(status)}.")
                raw = response.read(self._max_response_bytes + 1)
        except NetworkLookupError:
            raise
        except urllib.error.HTTPError as exc:
            raise NetworkLookupError(f"Public IP service returned HTTP {int(exc.code)}.") from exc
        except TimeoutError as exc:
            raise NetworkLookupError("Public IP check timed out.") from exc
        except ssl.SSLError as exc:
            raise NetworkLookupError(
                sanitize_detail(f"TLS certificate validation failed ({type(exc).__name__}).")
            ) from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, TimeoutError):
                raise NetworkLookupError("Public IP check timed out.") from exc
            if isinstance(reason, ssl.SSLError):
                raise NetworkLookupError(
                    sanitize_detail(f"TLS certificate validation failed ({type(reason).__name__}).")
                ) from exc
            raise NetworkLookupError(
                sanitize_detail(f"Could not reach {self._service_name} ({type(reason).__name__}).")
            ) from exc
        except OSError as exc:
            raise NetworkLookupError(
                sanitize_detail(f"Network error during public IP check ({type(exc).__name__}).")
            ) from exc

        if not raw:
            raise NetworkLookupError("Public IP service returned an empty response.")
        if len(raw) > self._max_response_bytes:
            raise NetworkLookupError("Public IP service response exceeded the size limit.")

        canonical_ip, ip_family = _parse_public_ip_json(raw)
        checked_at = datetime.now(UTC).strftime("%H:%M:%S UTC")

        return PublicIPInfo(
            ip_address=canonical_ip,
            isp_or_org=sanitize_detail(f"Via {self._service_name} ({ip_family})"),
            location=sanitize_detail(f"Single lookup at {checked_at}"),
            checked_at=checked_at,
            is_sample=False,
        )
