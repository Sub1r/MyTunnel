"""Typed data models representing VPN state, profiles, telemetry, and diagnostics.

Separating pure data models from PySide6 widgets keeps the UI decoupled from
Windows/WireGuard subprocess logic and makes automated unit testing straightforward.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class ConnectionState(str, Enum):
    """Explicit lifecycle states of the WireGuard tunnel."""

    DISCONNECTED = "Disconnected"
    CONNECTING = "Connecting"
    TUNNEL_ACTIVE = "Tunnel Active"
    HANDSHAKE_ESTABLISHED = "Handshake Established"
    CONNECTION_FAILED = "Connection Failed"
    WIREGUARD_MISSING = "WireGuard Missing"

    # Legacy Milestone 1–2 compatibility members kept until Step 4 updates ui/dashboard.py
    CONNECTED = "Connected"
    DISCONNECTING = "Disconnecting"
    ERROR = "Error"


class HelperOutcome(str, Enum):
    """Structured outcome codes returned by elevated Connect/Disconnect operations."""

    CONNECT_OK = "connect_ok"
    SERVICE_INSTALL_FAILED = "service_install_failed"
    ADAPTER_DETECTION_FAILED = "adapter_detection_failed"
    UAC_CANCELLED = "uac_cancelled"
    DISCONNECT_OK = "disconnect_ok"
    CLEANUP_FAILED = "cleanup_failed"
    SERVICE_REMOVE_FAILED = "service_remove_failed"
    NOT_OWNED = "not_owned"
    RUNTIME_DIR_UNSAFE = "runtime_dir_unsafe"
    HELPER_INVALID = "helper_invalid"


@dataclass(frozen=True)
class HelperOperationResult:
    """Sanitized structured result from an elevated tunnel control operation.

    Security note: Must never carry private keys, preshared keys, or raw config text.
    """

    outcome: HelperOutcome
    success: bool
    tunnel_name: str = ""
    service_state: str = "Unknown"
    adapter_present: bool = False
    runtime_file_retained: bool = False
    retained_path: str = ""
    exit_code: int = 0
    detail: str = ""


@dataclass(frozen=True)
class TunnelProfile:
    """Non-sensitive metadata for an imported WireGuard profile.

    Security note: Client private keys and preshared keys are intentionally excluded
    from this UI model so they are never logged, rendered, or leaked in error output.
    """

    name: str
    endpoint: str = "Not specified"
    interface_address: str = "Not specified"
    dns_servers: tuple[str, ...] = ()
    allowed_ips: tuple[str, ...] = ()
    peer_public_key: str = ""
    peer_public_key_preview: str = "Unavailable"
    persistent_keepalive: int | None = None
    dpapi_protected: bool = False
    storage_label: str = "Not imported"
    imported_at: str = ""


@dataclass(frozen=True)
class TransferStats:
    """Live WireGuard interface byte counters and throughput rates."""

    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_rate_bps: float = 0.0
    tx_rate_bps: float = 0.0
    latest_handshake: str = "Not connected"


@dataclass(frozen=True)
class PublicIPInfo:
    """Public IP lookup result displayed in the dashboard."""

    ip_address: str = "Not checked"
    isp_or_org: str = "--"
    location: str = "--"
    checked_at: str = "--"
    is_sample: bool = False


@dataclass(frozen=True)
class DiagnosticCheck:
    """Single health-check row displayed in the Diagnostics panel."""

    name: str
    status: str  # "PASS", "WARN", "FAIL", or "PENDING"
    detail: str


@dataclass
class AppSettings:
    """User-configurable application settings (no telemetry, local only)."""

    auto_refresh_ms: int = 2000
    confirm_before_disconnect: bool = True
    prefer_dpapi_storage: bool = True
    development_preview_mode: bool = False


@dataclass
class DashboardSnapshot:
    """Complete state snapshot rendered by the dashboard."""

    state: ConnectionState = ConnectionState.DISCONNECTED
    status_detail: str = "Ready."
    wireguard_installed: bool = False
    wireguard_version: str = "Not installed"
    wireguard_install_dir: str = "Not detected"
    wireguard_exe_path: str = "Not found"
    is_admin: bool = False
    permission_status: str = "Not checked"
    active_profile: TunnelProfile | None = None
    active_tunnel_name: str | None = None
    adapter_present: bool = False
    external_tunnels: tuple[str, ...] = ()
    cleanup_warning: str | None = None
    profiles: list[TunnelProfile] = field(default_factory=list)
    transfer: TransferStats = field(default_factory=TransferStats)
    connected_seconds: int = 0
    public_ip: PublicIPInfo = field(default_factory=PublicIPInfo)
    diagnostics: list[DiagnosticCheck] = field(default_factory=list)
    is_dev_preview: bool = False


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into human-readable units (B, KB, MB, GB)."""
    if num_bytes <= 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    value = float(num_bytes)
    idx = 0
    while value >= 1024.0 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1
    if idx == 0:
        return f"{int(value)} B"
    return f"{value:.2f} {units[idx]}"


def format_rate(bytes_per_sec: float) -> str:
    """Format transfer throughput in B/s, KB/s, or MB/s."""
    if bytes_per_sec <= 0:
        return "0 B/s"
    units = ("B/s", "KB/s", "MB/s", "GB/s")
    value = float(bytes_per_sec)
    idx = 0
    while value >= 1024.0 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1
    if idx == 0:
        return f"{int(value)} B/s"
    return f"{value:.1f} {units[idx]}"


def format_duration(total_seconds: int) -> str:
    """Format elapsed connection seconds as HH:MM:SS."""
    seconds = max(0, int(total_seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"
