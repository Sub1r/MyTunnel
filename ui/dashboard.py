"""Dashboard pages and visual state rendering for MyTunnel.

Milestone 3, Step 4 integrates `WireGuardManager` and `WireGuardWorker` into the
PySide6 desktop views via managed background `QThread` instances while preserving
the dark cybersecurity theme, strict private-key redaction, and safe shutdown
semantics.
"""

from __future__ import annotations

import ctypes
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.config_manager import (
    ConfigManager,
    ConfigValidationError,
    ProfileExistsError,
    ProfileStorageError,
    sanitize_profile_name,
)
from core.elevated_helper import (
    AF_UNSPEC,
    ERROR_BUFFER_OVERFLOW,
    GAA_FLAG_INCLUDE_ALL_INTERFACES,
    _SERVICE_STATE_NAMES,
    _SERVICE_STATUS_PROCESS,
    sanitize_detail,
)
from core.elevation_bridge import TelemetryBridgeSession
from core.network_info import NetworkInfoService, NetworkLookupError, validate_global_public_ip
from core.wireguard_manager import (
    TunnelStatusSnapshot,
    WireGuardInstallation,
    WireGuardManager,
    WireGuardWorker,
)
from models.connection import (
    AppSettings,
    ConnectionState,
    DashboardSnapshot,
    DiagnosticCheck,
    HelperOperationResult,
    HelperOutcome,
    PublicIPInfo,
    TransferStats,
    TunnelProfile,
    format_bytes,
    format_duration,
    format_rate,
)
from ui.components import KeyValueRow, MetricCard, SectionCard, StatusBadge, load_icon
from ui.telemetry_worker import (
    HANDSHAKE_FRESHNESS_SECONDS,
    MonitoringState,
    TelemetryDisplayMetrics,
    TelemetrySessionWorker,
    TelemetrySignalDispatcher,
    TelemetryStopSummary,
)


SC_MANAGER_CONNECT = 0x0001
SC_MANAGER_ENUMERATE_SERVICE = 0x0004
SC_ENUM_PROCESS_INFO = 0
SERVICE_WIN32 = 0x00000030
SERVICE_STATE_ALL = 0x00000003
ERROR_MORE_DATA = 234
_WIREGUARD_SVC_PREFIX = "WireGuardTunnel$"
_MAX_GLOBAL_ENUM_BYTES = 4 * 1024 * 1024
_MAX_GLOBAL_ENUM_PASSES = 16
_MAX_GLOBAL_ADAPTERS = 2048


class _ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    """Raw-pointer layout preventing ctypes from dereferencing unvalidated `c_wchar_p`."""

    _fields_ = [
        ("lpServiceName", ctypes.c_void_p),
        ("lpDisplayName", ctypes.c_void_p),
        ("ServiceStatusProcess", _SERVICE_STATUS_PROCESS),
    ]


class _IP_ADAPTER_ADDRESSES_RAW_HDR(ctypes.Structure):
    """Raw-pointer mirror of `IP_ADAPTER_ADDRESSES_LH` prefix (no auto-deref strings)."""

    _fields_ = [
        ("Length", ctypes.c_uint32),
        ("IfIndex", ctypes.c_uint32),
        ("Next", ctypes.c_void_p),
        ("AdapterName", ctypes.c_void_p),
        ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_void_p),
        ("Description", ctypes.c_void_p),
        ("FriendlyName", ctypes.c_void_p),
    ]


class _UnsafeNativeStringError(ValueError):
    """Raised when a native UTF-16LE string pointer is out of bounds or unterminated."""


def _read_bounded_utf16le(
    raw_ptr: int | None,
    buf_view: memoryview,
    buf_start: int,
    buf_end: int,
    *,
    label: str,
    allow_null: bool,
) -> str:
    """Read a null-terminated UTF-16LE string strictly within `[buf_start, buf_end)`."""
    if not raw_ptr:
        if allow_null:
            return ""
        raise _UnsafeNativeStringError(f"{label} pointer is null.")
    addr = int(raw_ptr)
    if addr < buf_start or addr >= buf_end:
        raise _UnsafeNativeStringError(f"{label} pointer fell outside allocated buffer.")
    rel = addr - buf_start
    if rel % 2 != 0:
        raise _UnsafeNativeStringError(f"{label} pointer is not 2-byte aligned for UTF-16LE.")
    remaining = buf_end - addr
    if remaining < 2:
        raise _UnsafeNativeStringError(f"{label} has insufficient space for null terminator.")
    usable_len = (remaining // 2) * 2
    term_rel = -1
    for offset in range(rel, rel + usable_len, 2):
        if buf_view[offset] == 0 and buf_view[offset + 1] == 0:
            term_rel = offset
            break
    if term_rel < 0:
        raise _UnsafeNativeStringError(f"{label} is not null-terminated within allocated buffer.")
    try:
        return bytes(buf_view[rel:term_rel]).decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise _UnsafeNativeStringError(f"{label} contains invalid UTF-16LE data.") from exc


@dataclass(frozen=True)
class GlobalTunnelInspection:
    """Authoritative read-only snapshot of all WireGuard tunnel services and adapters."""

    checked: bool
    services: tuple[tuple[str, str], ...] = ()
    adapters: tuple[str, ...] = ()
    detail: str = ""


def inspect_all_wireguard_tunnels(
    *,
    advapi32: object | None = None,
    iphlpapi: object | None = None,
    get_last_error_fn: Callable[[], int] | None = None,
) -> GlobalTunnelInspection:
    """Enumerate all `WireGuardTunnel$*` services and WireGuard adapters without UAC.

    Fails closed (`checked=False`) on non-Windows hosts, Win32 errors, safety-cap
    truncation, or invalid buffer/pointer bounds.
    """
    if advapi32 is None and iphlpapi is None and sys.platform != "win32":
        return GlobalTunnelInspection(
            checked=False,
            detail="Authoritative global WireGuard tunnel inspection requires Windows.",
        )

    err_fn = get_last_error_fn if get_last_error_fn is not None else ctypes.get_last_error
    services: dict[str, str] = {}
    adapters: list[str] = []
    try:
        adv = advapi32 if advapi32 is not None else ctypes.WinDLL("advapi32", use_last_error=True)
        if isinstance(adv, ctypes.WinDLL):
            adv.OpenSCManagerW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
            adv.OpenSCManagerW.restype = ctypes.c_void_p
            adv.EnumServicesStatusExW.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_wchar_p,
            ]
            adv.EnumServicesStatusExW.restype = ctypes.c_int
            adv.CloseServiceHandle.argtypes = [ctypes.c_void_p]
            adv.CloseServiceHandle.restype = ctypes.c_int

        scm = adv.OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)  # type: ignore[attr-defined]
        if not scm:
            err = int(err_fn())
            return GlobalTunnelInspection(
                checked=False,
                detail=f"SCM enumeration unavailable (Win32 error {err}).",
            )
        try:
            resume = ctypes.c_uint32(0)
            needed = ctypes.c_uint32(0)
            returned = ctypes.c_uint32(0)
            buf_size = 65536
            entry_size = ctypes.sizeof(_ENUM_SERVICE_STATUS_PROCESSW)
            prefix_lower = _WIREGUARD_SVC_PREFIX.lower()
            completed = False
            for _ in range(_MAX_GLOBAL_ENUM_PASSES):
                if buf_size > _MAX_GLOBAL_ENUM_BYTES:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="SCM enumeration exceeded safety buffer cap.",
                    )
                buf = (ctypes.c_ubyte * buf_size)()
                ok = int(
                    adv.EnumServicesStatusExW(  # type: ignore[attr-defined]
                        scm,
                        SC_ENUM_PROCESS_INFO,
                        SERVICE_WIN32,
                        SERVICE_STATE_ALL,
                        buf,
                        buf_size,
                        ctypes.byref(needed),
                        ctypes.byref(returned),
                        ctypes.byref(resume),
                        None,
                    )
                )
                err = int(err_fn()) if not ok else 0
                if not ok and err != ERROR_MORE_DATA:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail=f"EnumServicesStatusExW failed (Win32 error {err}).",
                    )

                max_entries = buf_size // entry_size
                ret_count = int(returned.value)
                if ret_count > max_entries:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="SCM enumeration returned more entries than buffer capacity.",
                    )
                if ret_count > 0:
                    scm_buf_start = ctypes.addressof(buf)
                    scm_buf_end = scm_buf_start + buf_size
                    scm_view = memoryview(buf).cast("B")
                    entries = ctypes.cast(buf, ctypes.POINTER(_ENUM_SERVICE_STATUS_PROCESSW))
                    for i in range(ret_count):
                        entry = entries[i]
                        svc_name = _read_bounded_utf16le(
                            entry.lpServiceName,
                            scm_view,
                            scm_buf_start,
                            scm_buf_end,
                            label="SCM lpServiceName",
                            allow_null=False,
                        )
                        if svc_name.lower().startswith(prefix_lower):
                            tun = svc_name[len(_WIREGUARD_SVC_PREFIX) :]
                            state_code = int(entry.ServiceStatusProcess.dwCurrentState)
                            services[tun] = _SERVICE_STATE_NAMES.get(state_code, f"STATE_{state_code}")

                if ok:
                    completed = True
                    break
                if ret_count == 0 and int(needed.value) <= buf_size:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="SCM enumeration made no forward progress.",
                    )
                if int(needed.value) > buf_size:
                    buf_size = int(needed.value)
            if not completed:
                return GlobalTunnelInspection(
                    checked=False,
                    detail="SCM enumeration did not complete within safety pass limit.",
                )
        finally:
            adv.CloseServiceHandle(scm)  # type: ignore[attr-defined]

        iph = iphlpapi if iphlpapi is not None else ctypes.WinDLL("iphlpapi", use_last_error=True)
        if isinstance(iph, ctypes.WinDLL):
            iph.GetAdaptersAddresses.argtypes = [
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            iph.GetAdaptersAddresses.restype = ctypes.c_uint32

        size = ctypes.c_uint32(0)
        rc = int(iph.GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES, None, None, ctypes.byref(size)))  # type: ignore[attr-defined]
        if rc == 0 and size.value == 0:
            pass
        elif rc != ERROR_BUFFER_OVERFLOW or size.value == 0:
            return GlobalTunnelInspection(
                checked=False,
                detail=f"GetAdaptersAddresses size probe failed (Win32 error {rc}).",
            )
        else:
            buf = None
            buf_capacity = 0
            read_ok = False
            for _ in range(3):
                alloc_size = int(size.value)
                if alloc_size == 0 or alloc_size > _MAX_GLOBAL_ENUM_BYTES:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="Adapter enumeration exceeded safety buffer cap.",
                    )
                buf = (ctypes.c_ubyte * alloc_size)()
                buf_capacity = alloc_size
                rc2 = int(
                    iph.GetAdaptersAddresses(  # type: ignore[attr-defined]
                        AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES, None, buf, ctypes.byref(size)
                    )
                )
                if rc2 == 0:
                    read_ok = True
                    break
                if rc2 != ERROR_BUFFER_OVERFLOW:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail=f"GetAdaptersAddresses read failed (Win32 error {rc2}).",
                    )
            if not read_ok or buf is None:
                return GlobalTunnelInspection(
                    checked=False,
                    detail="Adapter enumeration did not stabilize within retry limit.",
                )
            buf_start = ctypes.addressof(buf)
            buf_end = buf_start + buf_capacity
            buf_view = memoryview(buf).cast("B")
            hdr_size = ctypes.sizeof(_IP_ADAPTER_ADDRESSES_RAW_HDR)
            ptr = buf_start
            seen_ptrs: set[int] = set()
            seen_names: set[str] = set()
            while ptr:
                if ptr < buf_start or ptr + hdr_size > buf_end:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="Adapter list pointer or structure fell outside allocated buffer.",
                    )
                if ptr in seen_ptrs:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="Adapter list traversal detected invalid cycle.",
                    )
                if len(seen_ptrs) >= _MAX_GLOBAL_ADAPTERS:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="Adapter enumeration exceeded safety entry limit (truncated).",
                    )
                seen_ptrs.add(ptr)
                hdr = ctypes.cast(ptr, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_RAW_HDR)).contents
                struct_len = int(hdr.Length)
                if struct_len < hdr_size or ptr + struct_len > buf_end:
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="Adapter structure length is invalid or outside allocated buffer.",
                    )
                desc_text = _read_bounded_utf16le(
                    hdr.Description,
                    buf_view,
                    buf_start,
                    buf_end,
                    label="Adapter Description",
                    allow_null=True,
                )
                fname_text = _read_bounded_utf16le(
                    hdr.FriendlyName,
                    buf_view,
                    buf_start,
                    buf_end,
                    label="Adapter FriendlyName",
                    allow_null=True,
                )
                if "wireguard" in desc_text.lower():
                    fname = fname_text.strip() or "(unnamed WireGuard adapter)"
                    key = fname.lower()
                    if key not in seen_names:
                        seen_names.add(key)
                        adapters.append(fname)
                next_ptr = int(hdr.Next) if hdr.Next else 0
                if next_ptr and (next_ptr < buf_start or next_ptr + hdr_size > buf_end):
                    return GlobalTunnelInspection(
                        checked=False,
                        detail="Adapter Next pointer fell outside allocated buffer.",
                    )
                ptr = next_ptr
    except _UnsafeNativeStringError as exc:
        return GlobalTunnelInspection(
            checked=False,
            detail=sanitize_detail(str(exc)),
        )
    except Exception as exc:
        return GlobalTunnelInspection(
            checked=False,
            detail=sanitize_detail(f"Global WireGuard tunnel inspection failed ({type(exc).__name__})."),
        )

    return GlobalTunnelInspection(
        checked=True,
        services=tuple(sorted(services.items(), key=lambda item: item[0].lower())),
        adapters=tuple(sorted(adapters, key=str.lower)),
        detail="Authoritative global WireGuard service and adapter inspection completed.",
    )


class _WorkerSignalDispatcher(QObject):
    """GUI-thread receiver forwarding worker-thread signals by explicit job ID.

    Always stays owned by the GUI thread so `Qt.ConnectionType.QueuedConnection`
    delivers every worker signal on the GUI event loop even if the worker QObject
    is deleted on its owning thread before queued events drain.

    Do not subclass and override these `@Slot` methods: PySide6 can degrade
    overridden Python `@Slot` targets to `DirectConnection`.
    """

    def __init__(self, dashboard: DashboardPages, job_id: int) -> None:
        super().__init__(dashboard)
        self._dashboard = dashboard
        self._job_id = job_id

    @Slot(object)
    def on_state_updated(self, state: object) -> None:
        self._dashboard._handle_worker_state_updated(self._job_id, state)

    @Slot(object)
    def on_operation_finished(self, result: object) -> None:
        self._dashboard._handle_worker_operation_finished(self._job_id, result)

    @Slot(str)
    def on_operation_failed(self, error_text: str) -> None:
        self._dashboard._handle_worker_operation_failed(self._job_id, error_text)


class _PublicIpSignalDispatcher(QObject):
    """GUI-thread receiver forwarding background Public IP Check results cleanly."""

    def __init__(self, dashboard: DashboardPages, job_id: int) -> None:
        super().__init__(dashboard)
        self._dashboard = dashboard
        self._job_id = job_id

    @Slot(object)
    def on_lookup_finished(self, info: object) -> None:
        self._dashboard._handle_ip_check_finished(self._job_id, info)

    @Slot(str)
    def on_lookup_failed(self, error_text: str) -> None:
        self._dashboard._handle_ip_check_failed(self._job_id, error_text)


class _PublicIpWorker(QObject):
    """Runs one bounded on-demand HTTPS Public IP lookup inside a worker QThread."""

    lookup_finished = Signal(object)
    lookup_failed = Signal(str)

    def __init__(self, service: NetworkInfoService, timeout_seconds: float = 5.0) -> None:
        super().__init__()
        self._service = service
        self._timeout_seconds = timeout_seconds

    @Slot()
    def run(self) -> None:
        try:
            info = self._service.fetch_public_ip(timeout_seconds=self._timeout_seconds)
        except NetworkLookupError as exc:
            self.lookup_failed.emit(sanitize_detail(str(exc)))
        except Exception as exc:
            self.lookup_failed.emit(
                sanitize_detail(f"Public IP check failed ({type(exc).__name__}).")
            )
        else:
            self.lookup_finished.emit(info)


class _WorkerTaskRelay(QObject):
    """Executes a worker operation inside the destination `QThread` event loop."""

    completed = Signal()

    def __init__(self, task_fn: Callable[[], None]) -> None:
        super().__init__()
        self._task_fn = task_fn

    @Slot()
    def execute(self) -> None:
        fn = self._task_fn
        self._task_fn = lambda: None
        try:
            fn()
        finally:
            self.completed.emit()


def build_dev_preview_snapshot() -> DashboardSnapshot:
    """Create clearly labelled sample data ONLY for Development Preview Mode."""
    sample_profile = TunnelProfile(
        name="ubuntu-home-vpn (SAMPLE)",
        endpoint="203.0.113.42:51820",
        interface_address="10.8.0.2/32",
        dns_servers=("10.8.0.1",),
        allowed_ips=("0.0.0.0/0", "::/0"),
        peer_public_key="xT9kR3mPSAMPLEKEYPREVIEW0000000000000000q8L2=",
        peer_public_key_preview="xT9kR3mP...SAMPLE...q8L2=",
        persistent_keepalive=25,
        dpapi_protected=True,
        storage_label="Sample DPAPI Vault Entry",
        imported_at="Sample Preview",
    )
    return DashboardSnapshot(
        state=ConnectionState.TUNNEL_ACTIVE,
        status_detail="DEVELOPMENT PREVIEW ONLY — No real WireGuard tunnel is running.",
        wireguard_installed=True,
        wireguard_version="Sample Preview",
        wireguard_install_dir=r"C:\Program Files\WireGuard (SAMPLE)",
        wireguard_exe_path=r"C:\Program Files\WireGuard\wireguard.exe (SAMPLE)",
        is_admin=False,
        permission_status="Sample Preview Mode",
        active_profile=sample_profile,
        active_tunnel_name="ubuntu-home-vpn (SAMPLE)",
        adapter_present=True,
        profiles=[sample_profile],
        transfer=TransferStats(
            rx_bytes=18_420_112,
            tx_bytes=4_128_504,
            rx_rate_bps=245_760.0,
            tx_rate_bps=48_128.0,
            latest_handshake="Sample: 14s ago",
        ),
        connected_seconds=742,
        public_ip=PublicIPInfo(
            ip_address="203.0.113.42 (SAMPLE)",
            isp_or_org="Sample Cloud VPS (Preview)",
            location="Frankfurt, DE (Sample)",
            checked_at="Sample Preview",
            is_sample=True,
        ),
        diagnostics=[
            DiagnosticCheck("WireGuard Installation", "PENDING", "Development Preview — disable preview in Settings to inspect real host."),
            DiagnosticCheck("Windows Tunnel Service", "PENDING", "Development Preview — sample placeholder service."),
            DiagnosticCheck("Latest Handshake", "PENDING", "Development Preview — real wg.exe polling arrives in Milestone 4."),
            DiagnosticCheck("Public IP Check", "PENDING", "Development Preview — on-demand check disabled in preview mode."),
        ],
        is_dev_preview=True,
    )


def build_live_snapshot(
    installation: WireGuardInstallation,
    profiles: list[TunnelProfile],
    selected_profile_name: str | None,
    vault_dir: Path,
    *,
    connection_state: ConnectionState | None = None,
    status_detail: str | None = None,
    active_tunnel_name: str | None = None,
    service_state: str = "Not checked",
    adapter_checked: bool | None = None,
    adapter_present: bool = False,
    external_tunnels: tuple[str, ...] = (),
    cleanup_warning: str | None = None,
    handshake_verified: bool = False,
    transfer_stats: TransferStats | None = None,
    monitoring_state: MonitoringState = MonitoringState.MONITORING_STOPPED,
    monitoring_detail: str = "",
    monitoring_warning: str | None = None,
    monitoring_refreshed_at: str = "--",
    connected_seconds: int = 0,
    public_ip: PublicIPInfo | None = None,
    public_ip_diag_status: str = "PENDING",
    public_ip_diag_detail: str | None = None,
) -> DashboardSnapshot:
    """Build an authentic host snapshot from WireGuard detection, DPAPI vault, and tunnel state."""
    active_profile: TunnelProfile | None = None
    if profiles:
        if selected_profile_name:
            active_profile = next((p for p in profiles if p.name == selected_profile_name), None)
        if active_profile is None:
            active_profile = profiles[0]

    if not installation.installed and connection_state not in (
        ConnectionState.CONNECTING,
        ConnectionState.DISCONNECTING,
    ):
        state = ConnectionState.WIREGUARD_MISSING
        detail = status_detail or (
            "WireGuard for Windows was not detected. Install WireGuard before connecting."
        )
    elif connection_state is not None:
        can_claim_handshake = (
            handshake_verified
            and service_state == "RUNNING"
            and adapter_checked is True
            and adapter_present is True
        )
        if connection_state in (ConnectionState.TUNNEL_ACTIVE, ConnectionState.HANDSHAKE_ESTABLISHED):
            state = ConnectionState.HANDSHAKE_ESTABLISHED if can_claim_handshake else ConnectionState.TUNNEL_ACTIVE
        else:
            state = connection_state
        if status_detail:
            detail = sanitize_detail(status_detail)
        elif state == ConnectionState.HANDSHAKE_ESTABLISHED:
            detail = (
                f"Handshake Established — Recent WireGuard handshake within {HANDSHAKE_FRESHNESS_SECONDS}s "
                f"for '{active_tunnel_name or ''}' (freshness heuristic, not proof of Internet reachability)."
            )
        elif state == ConnectionState.TUNNEL_ACTIVE:
            detail = (
                f"Tunnel Active — Service RUNNING and Wintun adapter present for '{active_tunnel_name or ''}' "
                "(no recent verified handshake)."
            )
        elif state == ConnectionState.CONNECTING:
            detail = f"Connecting tunnel '{active_tunnel_name or (active_profile.name if active_profile else '')}'…"
        elif state == ConnectionState.DISCONNECTING:
            detail = f"Disconnecting tunnel '{active_tunnel_name or ''}' and verifying cleanup…"
        elif state == ConnectionState.CONNECTION_FAILED:
            detail = "Tunnel operation or inspection failed. See Diagnostics for details."
        elif active_profile is not None:
            detail = (
                f"Disconnected — Profile '{active_profile.name}' selected (imported in DPAPI vault; "
                "tunnel service and adapter absent)."
            )
        else:
            detail = (
                f"Disconnected — WireGuard {installation.version} detected. "
                "Import a .conf profile under Profiles."
            )
    else:
        state = ConnectionState.DISCONNECTED
        if active_profile is not None:
            detail = (
                f"Disconnected — Profile '{active_profile.name}' selected (imported in DPAPI vault; "
                "click Connect to start tunnel)."
            )
        else:
            detail = (
                f"Disconnected — WireGuard {installation.version} detected. "
                "Import a .conf profile under Profiles."
            )

    if (cleanup_warning or external_tunnels) and state == ConnectionState.DISCONNECTED:
        # Never present a retained cleanup warning or detected external tunnel as cleanly Disconnected
        state = ConnectionState.CONNECTION_FAILED

    if adapter_checked is False:
        adapter_diag_status = "FAIL"
        adapter_diag_detail = "Inconclusive — Wintun adapter inspection failed or returned unverified result."
    elif adapter_checked is True:
        if external_tunnels and adapter_present:
            adapter_diag_status = "WARN"
            adapter_diag_detail = sanitize_detail(
                f"External WireGuard adapter(s) present: {', '.join(external_tunnels)}."
            )
        else:
            adapter_diag_status = "PASS"
            adapter_diag_detail = (
                f"Adapter present for '{active_tunnel_name or (active_profile.name if active_profile else '')}'."
                if adapter_present
                else "Confirmed absent via Windows adapter inspection."
            )
    else:
        adapter_diag_status = "PENDING"
        adapter_diag_detail = "Not yet inspected."

    if state == ConnectionState.HANDSHAKE_ESTABLISHED and service_state == "RUNNING":
        svc_diag_status = "PASS"
        svc_diag_detail = (
            f"WireGuardTunnel${active_tunnel_name or ''} is RUNNING "
            f"(recent handshake within {HANDSHAKE_FRESHNESS_SECONDS}s heuristic)."
        )
    elif state == ConnectionState.TUNNEL_ACTIVE and service_state == "RUNNING":
        svc_diag_status = "PASS"
        svc_diag_detail = f"WireGuardTunnel${active_tunnel_name or ''} is RUNNING (no recent verified handshake)."
    elif state in (ConnectionState.CONNECTING, ConnectionState.DISCONNECTING):
        svc_diag_status = "PENDING"
        svc_diag_detail = f"Operation in progress ({state.value}; service state: {service_state})."
    elif state == ConnectionState.CONNECTION_FAILED:
        svc_diag_status = "FAIL"
        svc_diag_detail = sanitize_detail(detail)
    elif service_state == "ABSENT":
        svc_diag_status = "PASS"
        svc_diag_detail = "No active MyTunnel WireGuard service (ABSENT)."
    else:
        svc_diag_status = "WARN"
        svc_diag_detail = f"Service state: {service_state}."

    if monitoring_state == MonitoringState.MONITORING_ACTIVE:
        tel_diag_status = "WARN" if monitoring_warning else "PASS"
        tel_diag_detail = sanitize_detail(
            monitoring_detail
            or f"Active (last refresh: {monitoring_refreshed_at})."
        )
    elif monitoring_state == MonitoringState.MONITORING_STARTING:
        tel_diag_status = "PENDING"
        tel_diag_detail = sanitize_detail(monitoring_detail or "Authorizing read-only telemetry session…")
    elif monitoring_state == MonitoringState.MONITORING_FAILED:
        tel_diag_status = "FAIL"
        tel_diag_detail = sanitize_detail(monitoring_detail or "Live telemetry monitoring failed (tunnel untouched).")
    else:
        tel_diag_status = "PENDING"
        tel_diag_detail = sanitize_detail(
            monitoring_detail or "Stopped (click 'Start Live Monitoring' while tunnel is active)."
        )

    diagnostics = [
        DiagnosticCheck(
            "WireGuard Installation",
            "PASS" if installation.installed else "FAIL",
            installation.detail,
        ),
        DiagnosticCheck(
            "WireGuard CLI (wg.exe)",
            "PASS" if installation.wg_exe is not None else "WARN",
            f"Located at {installation.wg_exe}"
            if installation.wg_exe is not None
            else "wg.exe CLI tool not found (required for live telemetry).",
        ),
        DiagnosticCheck(
            "Windows Permissions",
            "PASS" if installation.is_admin else "WARN",
            installation.permission_status,
        ),
        DiagnosticCheck(
            "Profile Vault (DPAPI)",
            "PASS" if profiles else "WARN",
            f"{len(profiles)} protected profile(s) in {vault_dir}"
            if profiles
            else f"No profiles imported yet (vault: {vault_dir}).",
        ),
        DiagnosticCheck(
            "Tunnel Service State",
            svc_diag_status,
            svc_diag_detail,
        ),
        DiagnosticCheck(
            "Adapter Inspection",
            adapter_diag_status,
            adapter_diag_detail,
        ),
        DiagnosticCheck(
            "Runtime Cleanup",
            "FAIL" if cleanup_warning else "PASS",
            sanitize_detail(cleanup_warning)
            if cleanup_warning
            else "No unresolved runtime configuration cleanup warnings.",
        ),
        DiagnosticCheck(
            "Live Handshake & Transfer",
            tel_diag_status,
            tel_diag_detail,
        ),
        DiagnosticCheck(
            "Telemetry Helper Cleanup",
            "WARN" if monitoring_warning else "PASS",
            sanitize_detail(monitoring_warning)
            if monitoring_warning
            else "No unconfirmed telemetry helper shutdown warnings.",
        ),
        DiagnosticCheck(
            "Public IP Check",
            public_ip_diag_status,
            sanitize_detail(public_ip_diag_detail)
            if public_ip_diag_detail
            else "On-demand only (single HTTPS lookup; not a complete DNS or IPv4/IPv6 leak check).",
        ),
    ]

    effective_transfer = (
        transfer_stats
        if transfer_stats is not None
        else TransferStats(
            latest_handshake=(
                "Not checked (Start Live Monitoring)"
                if state in (ConnectionState.TUNNEL_ACTIVE, ConnectionState.HANDSHAKE_ESTABLISHED)
                else "Not connected"
            )
        )
    )

    return DashboardSnapshot(
        state=state,
        status_detail=sanitize_detail(detail),
        wireguard_installed=installation.installed,
        wireguard_version=installation.version,
        wireguard_install_dir=str(installation.install_dir) if installation.install_dir else "Not detected",
        wireguard_exe_path=str(installation.wireguard_exe) if installation.wireguard_exe else "Not found",
        is_admin=installation.is_admin,
        permission_status=installation.permission_status,
        active_profile=active_profile,
        active_tunnel_name=active_tunnel_name,
        adapter_present=adapter_present,
        external_tunnels=external_tunnels,
        cleanup_warning=sanitize_detail(cleanup_warning) if cleanup_warning else None,
        profiles=profiles,
        transfer=effective_transfer,
        connected_seconds=max(0, int(connected_seconds)),
        public_ip=(
            public_ip
            if public_ip is not None
            else PublicIPInfo(
                ip_address="Not checked",
                isp_or_org="On-demand HTTPS check",
                location="--",
                checked_at="--",
            )
        ),
        diagnostics=diagnostics,
        is_dev_preview=False,
    )


class DashboardPages(QWidget):
    """Stacked pages for Overview, Profiles, Diagnostics, and Settings."""

    dev_preview_toggled = Signal(bool)
    snapshot_updated = Signal(object)
    all_operations_finished = Signal()

    MAX_STARTUP_UNRESOLVED_CHECKS = 40
    _CONNECTING_IP_REASON = "Connecting — check IP again after connection completes"
    _DISCONNECTING_IP_REASON = "Disconnecting — check IP again after disconnect completes"

    def __init__(
        self,
        settings: AppSettings,
        wireguard_manager: WireGuardManager | None = None,
        config_manager: ConfigManager | None = None,
        worker_factory: Callable[[WireGuardManager], WireGuardWorker] | None = None,
        global_tunnel_inspector_fn: Callable[[], GlobalTunnelInspection] | None = None,
        parent: QWidget | None = None,
        *,
        telemetry_worker_factory: Callable[[], TelemetrySessionWorker] | None = None,
        network_info_service: NetworkInfoService | None = None,
        expected_helper_sha256: str | None = None,
        expected_launcher_sha256: str | None = None,
        expected_launcher_signer: str | None = None,
    ) -> None:
        super().__init__(parent)
        self.settings = settings
        self.config_manager = config_manager or ConfigManager()
        self.wireguard_manager = wireguard_manager or WireGuardManager(
            config_manager=self.config_manager,
            expected_helper_sha256=expected_helper_sha256,
            expected_launcher_sha256=expected_launcher_sha256,
            expected_launcher_signer=expected_launcher_signer,
        )
        self._worker_factory = worker_factory
        self._telemetry_worker_factory = telemetry_worker_factory
        self._network_info_service = network_info_service or NetworkInfoService()
        self._expected_helper_sha256 = expected_helper_sha256
        self._expected_launcher_sha256 = expected_launcher_sha256
        self._expected_launcher_signer = expected_launcher_signer
        self._global_tunnel_inspector_fn = global_tunnel_inspector_fn
        self._selected_profile_name: str | None = None

        self._active_operation: str | None = None  # "connect" | "disconnect" | None
        self._shutting_down: bool = False
        self._jobs: dict[int, dict[str, object]] = {}
        self._telemetry_jobs: dict[int, dict[str, object]] = {}
        self._ip_check_jobs: dict[int, dict[str, object]] = {}
        self._retained_qobjects: list[tuple[object, object | None, object | None]] = []
        self._next_job_id: int = 1
        self._next_telemetry_job_id: int = 1
        self._next_ip_check_job_id: int = 1

        self._tunnel_state: ConnectionState | None = None
        self._tunnel_detail: str | None = None
        self._active_tunnel_name: str | None = None
        self._service_state: str = "Not checked"
        self._adapter_checked: bool | None = None
        self._adapter_present: bool = False
        self._external_tunnels: tuple[str, ...] = ()
        self._cleanup_warning: str | None = None

        self._connected_started_mono: float | None = None
        self._connected_started_from_detection: bool = False
        self._connected_tunnel_name: str | None = None
        self._tunnel_state_generation: int = 0

        self._public_ip_info: PublicIPInfo = PublicIPInfo(
            ip_address="Not checked",
            isp_or_org=f"On-demand via {self._network_info_service.service_name}",
            location="--",
            checked_at="--",
        )
        self._ip_check_diag_status: str = "PENDING"
        self._ip_check_diag_detail: str = (
            f"Not checked (on-demand via {self._network_info_service.service_name}; "
            "single HTTPS lookup is not a complete DNS or IPv4/IPv6 leak check)."
        )

        self._monitoring_state: MonitoringState = MonitoringState.MONITORING_STOPPED
        self._monitoring_detail: str = (
            "Live monitoring stopped. Click 'Start Live Monitoring' after connecting a tunnel."
        )
        self._monitoring_poll_warning: str = ""
        self._monitoring_cleanup_warning: str | None = None
        self._last_telemetry_metrics: TelemetryDisplayMetrics | None = None
        self._telemetry_stop_requested: bool = False
        self._pending_disconnect_tunnel: str | None = None

        self._preview_tick_timer = QTimer(self)
        self._preview_tick_timer.setInterval(1000)
        self._preview_tick_timer.timeout.connect(self._tick_dev_preview)

        self._duration_timer = QTimer(self)
        self._duration_timer.setInterval(1000)
        self._duration_timer.timeout.connect(self._tick_connection_duration)

        self._cleanup_retry_timer = QTimer(self)
        self._cleanup_retry_timer.setSingleShot(True)
        self._cleanup_retry_timer.setInterval(25)
        self._cleanup_retry_timer.timeout.connect(self._on_cleanup_retry_timeout)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        # Clearly labelled Development Preview banner (hidden unless Dev Preview is enabled)
        self.dev_banner = QFrame()
        self.dev_banner.setObjectName("DevBanner")
        banner_layout = QHBoxLayout(self.dev_banner)
        banner_layout.setContentsMargins(12, 8, 12, 8)
        self.dev_banner_label = QLabel(
            "DEVELOPMENT PREVIEW MODE: Showing clearly labelled sample placeholders only. "
            "No live WireGuard tunnel is active."
        )
        self.dev_banner_label.setStyleSheet("color: #FCD34D; font-weight: 600; font-size: 12px;")
        self.dev_banner_label.setWordWrap(True)
        banner_layout.addWidget(self.dev_banner_label)
        root.addWidget(self.dev_banner)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        self.overview_page = self._build_overview_page()
        self.profiles_page = self._build_profiles_page()
        self.diagnostics_page = self._build_diagnostics_page()
        self.settings_page = self._build_settings_page()

        self.stack.addWidget(self.overview_page)
        self.stack.addWidget(self.profiles_page)
        self.stack.addWidget(self.diagnostics_page)
        self.stack.addWidget(self.settings_page)

        self._snapshot = build_dev_preview_snapshot() if settings.development_preview_mode else DashboardSnapshot()
        self.refresh_live_state()
        if self.settings.development_preview_mode:
            self._preview_tick_timer.start()

    # --- Page 1: Overview Dashboard -----------------------------------------

    def _build_overview_page(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(14)

        # 1 & 2. Prominent Connect/Disconnect + Actual Connection Status Hero Card
        hero = SectionCard(object_name="HeroCard")
        hero_row = QHBoxLayout()
        hero_row.setSpacing(16)

        status_col = QVBoxLayout()
        status_col.setSpacing(6)
        badge_row = QHBoxLayout()
        badge_row.setSpacing(10)
        self.hero_title = QLabel("VPN Tunnel Control")
        self.hero_title.setStyleSheet("font-size: 17px; font-weight: 700;")
        self.status_badge = StatusBadge("Disconnected", "neutral")
        badge_row.addWidget(self.hero_title)
        badge_row.addWidget(self.status_badge)
        badge_row.addStretch()

        self.status_detail_label = QLabel()
        self.status_detail_label.setProperty("role", "muted")
        self.status_detail_label.setWordWrap(True)

        self.cleanup_warning_label = QLabel()
        self.cleanup_warning_label.setStyleSheet(
            "color: #FCA5A5; background-color: rgba(239, 68, 68, 0.14); "
            "border: 1px solid rgba(239, 68, 68, 0.4); border-radius: 6px; padding: 6px 10px; font-size: 12px;"
        )
        self.cleanup_warning_label.setWordWrap(True)
        self.cleanup_warning_label.setVisible(False)

        self.profile_selector_row = QHBoxLayout()
        self.profile_selector_row.setSpacing(8)
        profile_lbl = QLabel("Selected Profile:")
        profile_lbl.setProperty("role", "muted")
        self.overview_profile_combo = QComboBox()
        self.overview_profile_combo.setMinimumWidth(240)
        self.overview_profile_combo.currentIndexChanged.connect(self._on_overview_profile_changed)
        self.profile_selector_row.addWidget(profile_lbl)
        self.profile_selector_row.addWidget(self.overview_profile_combo)
        self.profile_selector_row.addStretch()

        status_col.addLayout(badge_row)
        status_col.addWidget(self.status_detail_label)
        status_col.addWidget(self.cleanup_warning_label)
        status_col.addLayout(self.profile_selector_row)

        self.connect_button = QPushButton("Connect")
        self.connect_button.setProperty("role", "primary-connect")
        self.connect_button.setMinimumSize(175, 48)
        self.connect_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.connect_button.setIcon(load_icon("power.svg"))
        self.connect_button.clicked.connect(self._on_connect_clicked)

        hero_row.addLayout(status_col, 1)
        hero_row.addWidget(self.connect_button, 0, Qt.AlignmentFlag.AlignVCenter)
        hero.root_layout.addLayout(hero_row)
        layout.addWidget(hero)

        # Explicit Live Telemetry Monitoring controls (separate from tunnel state)
        mon_btn_bar = QWidget()
        mon_btn_layout = QHBoxLayout(mon_btn_bar)
        mon_btn_layout.setContentsMargins(0, 0, 0, 0)
        mon_btn_layout.setSpacing(8)
        self.start_monitoring_btn = QPushButton("Start Live Monitoring")
        self.start_monitoring_btn.setProperty("role", "secondary")
        self.start_monitoring_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_monitoring_btn.clicked.connect(self._on_start_monitoring_clicked)
        self.stop_monitoring_btn = QPushButton("Stop Monitoring")
        self.stop_monitoring_btn.setProperty("role", "secondary")
        self.stop_monitoring_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stop_monitoring_btn.clicked.connect(self._on_stop_monitoring_clicked)
        mon_btn_layout.addWidget(self.start_monitoring_btn)
        mon_btn_layout.addWidget(self.stop_monitoring_btn)

        self.monitoring_card = SectionCard("Live Telemetry Monitoring", right_widget=mon_btn_bar)
        mon_status_row = QHBoxLayout()
        mon_status_row.setSpacing(10)
        self.monitoring_badge = StatusBadge(MonitoringState.MONITORING_STOPPED.value, "neutral")
        self.monitoring_refresh_label = QLabel("Last refresh: --")
        self.monitoring_refresh_label.setProperty("role", "muted")
        mon_status_row.addWidget(self.monitoring_badge)
        mon_status_row.addWidget(self.monitoring_refresh_label)
        mon_status_row.addStretch()
        self.monitoring_card.root_layout.addLayout(mon_status_row)

        self.monitoring_detail_label = QLabel(self._monitoring_detail)
        self.monitoring_detail_label.setProperty("role", "muted")
        self.monitoring_detail_label.setWordWrap(True)
        self.monitoring_card.root_layout.addWidget(self.monitoring_detail_label)

        self.monitoring_warning_label = QLabel()
        self.monitoring_warning_label.setStyleSheet(
            "color: #FCD34D; background-color: rgba(245, 158, 11, 0.14); "
            "border: 1px solid rgba(245, 158, 11, 0.4); border-radius: 6px; padding: 6px 10px; font-size: 12px;"
        )
        self.monitoring_warning_label.setWordWrap(True)
        self.monitoring_warning_label.setVisible(False)
        self.monitoring_card.root_layout.addWidget(self.monitoring_warning_label)
        layout.addWidget(self.monitoring_card)

        # 4, 5, 6. Primary Telemetry Row: Public IP, Upload, Download, Duration
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(12)

        self.ip_refresh_btn = QPushButton("Check IP")
        self.ip_refresh_btn.setProperty("role", "secondary")
        self.ip_refresh_btn.clicked.connect(self._on_check_ip_clicked)

        self.public_ip_card = MetricCard(
            "Public IP Address",
            "Not checked",
            "On-demand HTTPS check",
        )
        self.public_ip_card.setToolTip(
            "Single on-demand HTTPS lookup; not a complete DNS or IPv4/IPv6 leak check."
        )
        ip_header = QHBoxLayout()
        ip_header.addStretch()
        ip_header.addWidget(self.ip_refresh_btn)
        self.public_ip_card.root_layout.addLayout(ip_header)

        self.download_card = MetricCard("Download (RX)", "0 B", "0 B/s")
        self.upload_card = MetricCard("Upload (TX)", "0 B", "0 B/s")
        self.duration_card = MetricCard("Connection Duration", "00:00:00", "Session inactive")

        metrics_grid.addWidget(self.public_ip_card, 0, 0)
        metrics_grid.addWidget(self.download_card, 0, 1)
        metrics_grid.addWidget(self.upload_card, 0, 2)
        metrics_grid.addWidget(self.duration_card, 0, 3)
        layout.addLayout(metrics_grid)

        # 3 & 8. Lower Split: Selected VPN Server Info + System Readiness
        lower_grid = QGridLayout()
        lower_grid.setSpacing(12)

        self.server_card = SectionCard("Selected VPN Server Information")
        self.row_profile_name = KeyValueRow("Selected Profile", "None imported")
        self.row_endpoint = KeyValueRow("Server Endpoint", "--")
        self.row_tunnel_ip = KeyValueRow("Tunnel Interface IP", "--")
        self.row_dns = KeyValueRow("Tunnel DNS", "--")
        self.row_allowed_ips = KeyValueRow("Routed Subnets", "--")
        self.row_pubkey = KeyValueRow("Server Public Key", "--")
        self.row_keepalive = KeyValueRow("Persistent Keepalive", "--")
        self.row_handshake = KeyValueRow("Latest Handshake", "--")
        for row in (
            self.row_profile_name,
            self.row_endpoint,
            self.row_tunnel_ip,
            self.row_dns,
            self.row_allowed_ips,
            self.row_pubkey,
            self.row_keepalive,
            self.row_handshake,
        ):
            self.server_card.root_layout.addWidget(row)

        diag_btn = QPushButton("Open Diagnostics")
        diag_btn.setProperty("role", "secondary")
        diag_btn.clicked.connect(lambda: self.set_active_page(2))
        self.diag_summary_card = SectionCard("System & WireGuard Readiness", right_widget=diag_btn)
        self.row_wg_installed = KeyValueRow("WireGuard Status", "Checking...")
        self.row_wg_version = KeyValueRow("WireGuard Version", "--")
        self.row_wg_path = KeyValueRow("Install Directory", "--")
        self.row_permissions = KeyValueRow("Privileges", "--")
        self.row_service_state = KeyValueRow("Tunnel Service State", "Not checked")
        self.row_adapter_status = KeyValueRow("Adapter Inspection", "Not checked")
        self.row_active_tunnel = KeyValueRow("Active Tunnel", "None")
        self.row_storage_mode = KeyValueRow("Profile Vault", "--")
        self.row_telemetry = KeyValueRow("Telemetry / Analytics", "Disabled (Zero Telemetry)")
        for row in (
            self.row_wg_installed,
            self.row_wg_version,
            self.row_wg_path,
            self.row_permissions,
            self.row_service_state,
            self.row_adapter_status,
            self.row_active_tunnel,
            self.row_storage_mode,
            self.row_telemetry,
        ):
            self.diag_summary_card.root_layout.addWidget(row)
        self.diag_summary_card.root_layout.addStretch()

        lower_grid.addWidget(self.server_card, 0, 0)
        lower_grid.addWidget(self.diag_summary_card, 0, 1)
        lower_grid.setColumnStretch(0, 1)
        lower_grid.setColumnStretch(1, 1)
        layout.addLayout(lower_grid)
        layout.addStretch()

        scroll.setWidget(container)
        return scroll

    # --- Page 2: VPN Profile Management -------------------------------------

    def _build_profiles_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        btn_bar = QWidget()
        bar_layout = QHBoxLayout(btn_bar)
        bar_layout.setContentsMargins(0, 0, 0, 0)
        bar_layout.setSpacing(8)
        self.import_btn = QPushButton("Import .conf Profile")
        self.import_btn.setProperty("role", "secondary")
        self.import_btn.clicked.connect(self._on_import_profile_clicked)
        self.remove_btn = QPushButton("Remove Selected")
        self.remove_btn.setProperty("role", "secondary")
        self.remove_btn.clicked.connect(self._on_remove_profile_clicked)
        bar_layout.addWidget(self.import_btn)
        bar_layout.addWidget(self.remove_btn)

        profiles_card = SectionCard("VPN Profile Management", right_widget=btn_bar)
        info_note = QLabel(
            "Security Policy: Imported configurations are validated strictly (script hooks like "
            "PreUp/PostUp are blocked), stored encrypted via Windows DPAPI (.conf.dpapi), and "
            "importing or selecting a profile does not start a VPN connection."
        )
        info_note.setProperty("role", "muted")
        info_note.setWordWrap(True)
        profiles_card.root_layout.addWidget(info_note)

        split = QHBoxLayout()
        split.setSpacing(14)

        self.profile_list = QListWidget()
        self.profile_list.currentRowChanged.connect(self._on_profile_list_selected)

        detail_box = SectionCard("Selected Profile Metadata")
        self.detail_name = KeyValueRow("Tunnel Name", "--")
        self.detail_conn_state = KeyValueRow("Tunnel State", "Imported (Not Connected)")
        self.detail_endpoint = KeyValueRow("Server Endpoint", "--")
        self.detail_addr = KeyValueRow("Interface Address", "--")
        self.detail_dns = KeyValueRow("DNS Servers", "--")
        self.detail_allowed = KeyValueRow("AllowedIPs", "--")
        self.detail_pubkey = KeyValueRow("Peer Public Key", "--")
        self.detail_keepalive = KeyValueRow("Persistent Keepalive", "--")
        self.detail_storage = KeyValueRow("Storage Protection", "--")
        self.detail_private_key = KeyValueRow("Client Private Key", "Encrypted in DPAPI vault (never shown)")
        for row in (
            self.detail_name,
            self.detail_conn_state,
            self.detail_endpoint,
            self.detail_addr,
            self.detail_dns,
            self.detail_allowed,
            self.detail_pubkey,
            self.detail_keepalive,
            self.detail_storage,
            self.detail_private_key,
        ):
            detail_box.root_layout.addWidget(row)
        detail_box.root_layout.addStretch()

        split.addWidget(self.profile_list, 1)
        split.addWidget(detail_box, 1)
        profiles_card.root_layout.addLayout(split, 1)

        layout.addWidget(profiles_card, 1)
        return page

    # --- Page 3: Diagnostics ------------------------------------------------

    def _build_diagnostics_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        self.rescan_btn = QPushButton("Re-Scan System")
        self.rescan_btn.setProperty("role", "secondary")
        self.rescan_btn.clicked.connect(self._on_run_diagnostics_clicked)

        diag_card = SectionCard("Connection & Engine Diagnostics", right_widget=self.rescan_btn)
        self.diag_table = QTableWidget(0, 3)
        self.diag_table.setHorizontalHeaderLabels(["Check", "Status", "Detail"])
        self.diag_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.diag_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.diag_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.diag_table.verticalHeader().setVisible(False)
        self.diag_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.diag_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        diag_card.root_layout.addWidget(self.diag_table, 1)

        log_card = SectionCard("Diagnostic Log (Sanitized — Private Keys Never Logged)")
        self.log_viewer = QPlainTextEdit()
        self.log_viewer.setReadOnly(True)
        self.log_viewer.setMaximumHeight(180)
        self.log_viewer.setPlainText("[MyTunnel] Dashboard initialized.")
        log_card.root_layout.addWidget(self.log_viewer)

        layout.addWidget(diag_card, 2)
        layout.addWidget(log_card, 1)
        return page

    # --- Page 4: Settings ---------------------------------------------------

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        general_card = SectionCard("Application Settings")
        refresh_row = QHBoxLayout()
        refresh_lbl = QLabel("Tunnel Status Poll Interval (ms)")
        refresh_lbl.setProperty("role", "muted")
        self.refresh_spin = QSpinBox()
        self.refresh_spin.setRange(1000, 30000)
        self.refresh_spin.setSingleStep(500)
        self.refresh_spin.setValue(self.settings.auto_refresh_ms)
        self.refresh_spin.valueChanged.connect(self._on_refresh_changed)
        refresh_row.addWidget(refresh_lbl)
        refresh_row.addStretch()
        refresh_row.addWidget(self.refresh_spin)
        general_card.root_layout.addLayout(refresh_row)

        self.confirm_disconnect_cb = QCheckBox("Ask for confirmation before disconnecting an active tunnel")
        self.confirm_disconnect_cb.setChecked(self.settings.confirm_before_disconnect)
        self.confirm_disconnect_cb.toggled.connect(
            lambda checked: setattr(self.settings, "confirm_before_disconnect", checked)
        )
        general_card.root_layout.addWidget(self.confirm_disconnect_cb)

        self.dpapi_cb = QCheckBox("Prefer Windows DPAPI encrypted storage (.conf.dpapi) for imported profiles")
        self.dpapi_cb.setChecked(self.settings.prefer_dpapi_storage)
        self.dpapi_cb.toggled.connect(
            lambda checked: setattr(self.settings, "prefer_dpapi_storage", checked)
        )
        general_card.root_layout.addWidget(self.dpapi_cb)

        dev_card = SectionCard("Developer & UI Preview Options")
        self.dev_preview_cb = QCheckBox(
            "Enable Development Preview Mode (populates UI with clearly labelled SAMPLE data only)"
        )
        self.dev_preview_cb.setChecked(self.settings.development_preview_mode)
        self.dev_preview_cb.toggled.connect(self._on_dev_preview_toggled)
        dev_card.root_layout.addWidget(self.dev_preview_cb)

        dev_note = QLabel(
            "When disabled (default), MyTunnel reports real WireGuard detection results and imported DPAPI profiles."
        )
        dev_note.setProperty("role", "muted")
        dev_note.setWordWrap(True)
        dev_card.root_layout.addWidget(dev_note)

        security_card = SectionCard("Security Commitments (Built-In)")
        commitments = QLabel(
            "• Official WireGuard cryptography only (ChaCha20-Poly1305 / Noise_IK) — no custom crypto.\n"
            "• No shell=True subprocess execution and no execution of PreUp/PostUp/PreDown/PostDown hooks.\n"
            "• No telemetry, analytics, or silent modifications to Windows Firewall / DNS / routing tables.\n"
            "• Client private keys are stored encrypted with Windows DPAPI and never logged or displayed."
        )
        commitments.setProperty("role", "muted")
        commitments.setWordWrap(True)
        security_card.root_layout.addWidget(commitments)

        layout.addWidget(general_card)
        layout.addWidget(dev_card)
        layout.addWidget(security_card)
        layout.addStretch()
        return page

    # --- Public State Refresh, Shutdown & Worker Lifecycle ------------------

    def has_running_operations(self) -> bool:
        """Return True while any control, telemetry, or IP check background QThread has not finished."""
        return bool(
            self._jobs
            or self._telemetry_jobs
            or self._ip_check_jobs
            or self._pending_disconnect_tunnel is not None
        )

    def _current_connected_seconds(self) -> int:
        if self._connected_started_mono is None:
            return 0
        return max(0, int(time.monotonic() - self._connected_started_mono))

    def _start_duration_clock(self, tunnel_name: str, *, from_detection: bool) -> None:
        self._connected_started_mono = time.monotonic()
        self._connected_started_from_detection = bool(from_detection)
        self._connected_tunnel_name = tunnel_name
        if not self._shutting_down and not self.settings.development_preview_mode:
            if not self._duration_timer.isActive():
                self._duration_timer.start()

    def _ensure_duration_clock_for_active_tunnel(self, tunnel_name: str, *, from_detection: bool) -> None:
        if (
            self._connected_started_mono is None
            or self._connected_tunnel_name != tunnel_name
        ):
            self._start_duration_clock(tunnel_name, from_detection=from_detection)
        elif not self._shutting_down and not self.settings.development_preview_mode:
            if not self._duration_timer.isActive():
                self._duration_timer.start()

    def _reset_duration_clock(self) -> None:
        self._connected_started_mono = None
        self._connected_started_from_detection = False
        self._connected_tunnel_name = None
        if self._duration_timer.isActive():
            self._duration_timer.stop()

    def _observed_tunnel_signature(
        self,
    ) -> tuple[ConnectionState | None, str | None, tuple[str, ...]]:
        """Return observed tunnel state, active tunnel identity, and sorted external tunnels."""
        return (
            self._tunnel_state,
            self._active_tunnel_name,
            tuple(sorted(self._external_tunnels)),
        )

    def _maybe_invalidate_public_ip_for_observation(
        self,
        previous_signature: tuple[ConnectionState | None, str | None, tuple[str, ...]],
        reason: str = "Tunnel state changed — check again",
    ) -> None:
        """Invalidate Public IP only when observed tunnel state or identity actually changed."""
        if previous_signature[0] is None:
            return
        if self._observed_tunnel_signature() != previous_signature:
            self._invalidate_public_ip_for_tunnel_transition(reason)

    def _invalidate_public_ip_for_tunnel_transition(self, reason: str) -> None:
        """Advance tunnel generation and clear displayed Public IP even if a lookup is in flight."""
        self._tunnel_state_generation += 1
        clean_reason = sanitize_detail(reason)
        self._public_ip_info = PublicIPInfo(
            ip_address="Not checked",
            isp_or_org=clean_reason,
            location="--",
            checked_at="--",
        )
        self._ip_check_diag_status = "PENDING"
        self._ip_check_diag_detail = (
            f"{clean_reason} (on-demand via {self._network_info_service.service_name}; "
            "single HTTPS lookup is not a complete DNS or IPv4/IPv6 leak check)."
        )

    def _set_public_ip_pending_reason_if_transitioning(self, reason: str) -> None:
        """Replace a stale Connecting/Disconnecting caption when an operation fails or is cancelled."""
        if self._ip_check_jobs:
            return
        if (
            self._ip_check_diag_status == "PENDING"
            and self._public_ip_info.ip_address == "Not checked"
            and self._public_ip_info.isp_or_org in (
                self._CONNECTING_IP_REASON,
                self._DISCONNECTING_IP_REASON,
            )
        ):
            clean_reason = sanitize_detail(reason)
            self._public_ip_info = PublicIPInfo(
                ip_address="Not checked",
                isp_or_org=clean_reason,
                location="--",
                checked_at="--",
            )
            self._ip_check_diag_detail = (
                f"{clean_reason} (on-demand via {self._network_info_service.service_name}; "
                "single HTTPS lookup is not a complete DNS or IPv4/IPv6 leak check)."
            )

    def _format_duration_caption(
        self,
        *,
        is_tunnel_up: bool,
        state: ConnectionState | None = None,
    ) -> str:
        if self._connected_started_mono is None:
            return "Session inactive"
        effective_state = state if state is not None else self._snapshot.state
        if (
            effective_state == ConnectionState.DISCONNECTING
            or self._active_operation == "disconnect"
            or self._pending_disconnect_tunnel is not None
        ):
            return "Disconnecting…"
        if not is_tunnel_up:
            return "Preserved (disconnect unverified)"
        if self._connected_started_from_detection:
            return "Since detection (start unknown)"
        if self._monitoring_state == MonitoringState.MONITORING_ACTIVE:
            return "Active (monitoring on)"
        return "Active (monitoring stopped)"

    def _tick_connection_duration(self) -> None:
        if (
            self._shutting_down
            or self._snapshot.is_dev_preview
            or self._connected_started_mono is None
        ):
            if self._duration_timer.isActive():
                self._duration_timer.stop()
            return
        is_tunnel_up = self._snapshot.state in (
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.HANDSHAKE_ESTABLISHED,
            ConnectionState.CONNECTED,
        )
        elapsed = self._current_connected_seconds()
        self._snapshot.connected_seconds = elapsed
        self.duration_card.set_metric(
            format_duration(elapsed),
            self._format_duration_caption(is_tunnel_up=is_tunnel_up, state=self._snapshot.state),
        )

    @property
    def monitoring_state(self) -> MonitoringState:
        return self._monitoring_state

    def _is_busy(self) -> bool:
        return (
            self._active_operation is not None
            or self._shutting_down
            or bool(self._jobs)
            or self._pending_disconnect_tunnel is not None
        )

    def _can_start_monitoring(self) -> bool:
        if self._shutting_down or self._snapshot.is_dev_preview:
            return False
        if self._is_busy() or self._telemetry_jobs:
            return False
        if self._snapshot.state not in (
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.HANDSHAKE_ESTABLISHED,
        ):
            return False
        if not self._active_tunnel_name or self._snapshot.active_profile is None:
            return False
        if self._active_tunnel_name != self._snapshot.active_profile.name:
            return False
        return (
            self._service_state == "RUNNING"
            and self._adapter_checked is True
            and self._adapter_present is True
        )

    def _has_unresolved_tunnel(self, snapshot: DashboardSnapshot | None = None) -> bool:
        """Return True when CONNECTION_FAILED still tracks a potentially uncleaned active tunnel."""
        snap = snapshot if snapshot is not None else self._snapshot
        if snap.is_dev_preview:
            return False
        return snap.state == ConnectionState.CONNECTION_FAILED and bool(snap.active_tunnel_name)

    def _are_profile_controls_locked(self) -> bool:
        if self._is_busy() or self._telemetry_jobs:
            return True
        if self._snapshot.is_dev_preview:
            return False
        if self._snapshot.state in (
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.HANDSHAKE_ESTABLISHED,
        ):
            return True
        if self._tunnel_state in (
            ConnectionState.CONNECTING,
            ConnectionState.DISCONNECTING,
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.HANDSHAKE_ESTABLISHED,
        ):
            return True
        return self._has_unresolved_tunnel(self._snapshot) or (
            self._tunnel_state == ConnectionState.CONNECTION_FAILED and bool(self._active_tunnel_name)
        )

    def _capture_evidence(self) -> dict[str, object]:
        """Capture current authoritative tunnel/inspection evidence before an operation starts."""
        state = self._tunnel_state if self._tunnel_state is not None else self._snapshot.state
        detail = self._tunnel_detail if self._tunnel_detail is not None else self._snapshot.status_detail
        return {
            "tunnel_state": state,
            "tunnel_detail": detail,
            "active_tunnel_name": self._active_tunnel_name,
            "service_state": self._service_state,
            "adapter_checked": self._adapter_checked,
            "adapter_present": self._adapter_present,
            "external_tunnels": self._external_tunnels,
            "cleanup_warning": self._cleanup_warning,
        }

    def _restore_evidence(self, evidence: dict[str, object]) -> None:
        """Restore previously captured authoritative evidence verbatim."""
        state = evidence.get("tunnel_state")
        self._tunnel_state = state if isinstance(state, ConnectionState) else None
        detail = evidence.get("tunnel_detail")
        self._tunnel_detail = str(detail) if detail is not None else None
        tun = evidence.get("active_tunnel_name")
        self._active_tunnel_name = str(tun) if tun else None
        self._service_state = str(evidence.get("service_state", "Not checked"))
        ac = evidence.get("adapter_checked")
        self._adapter_checked = ac if isinstance(ac, bool) or ac is None else False
        self._adapter_present = bool(evidence.get("adapter_present", False))
        ext = evidence.get("external_tunnels", ())
        self._external_tunnels = tuple(str(x) for x in ext) if isinstance(ext, (tuple, list)) else ()
        cw = evidence.get("cleanup_warning")
        self._cleanup_warning = str(cw) if cw else None

    def _build_restored_snapshot(self, prev_snapshot: DashboardSnapshot, combined_detail: str) -> DashboardSnapshot:
        """Rebuild a snapshot using restored authoritative evidence and a sanitized detail message."""
        updated_diags = [
            DiagnosticCheck(
                "Public IP Check",
                self._ip_check_diag_status,
                sanitize_detail(self._ip_check_diag_detail),
            )
            if check.name == "Public IP Check"
            else check
            for check in prev_snapshot.diagnostics
        ]
        return DashboardSnapshot(
            state=prev_snapshot.state,
            status_detail=sanitize_detail(combined_detail),
            wireguard_installed=prev_snapshot.wireguard_installed,
            wireguard_version=prev_snapshot.wireguard_version,
            wireguard_install_dir=prev_snapshot.wireguard_install_dir,
            wireguard_exe_path=prev_snapshot.wireguard_exe_path,
            is_admin=prev_snapshot.is_admin,
            permission_status=prev_snapshot.permission_status,
            active_profile=prev_snapshot.active_profile,
            active_tunnel_name=self._active_tunnel_name,
            adapter_present=self._adapter_present,
            external_tunnels=self._external_tunnels,
            cleanup_warning=self._cleanup_warning,
            profiles=prev_snapshot.profiles,
            transfer=prev_snapshot.transfer,
            connected_seconds=self._current_connected_seconds(),
            public_ip=self._public_ip_info,
            diagnostics=updated_diags,
            is_dev_preview=prev_snapshot.is_dev_preview,
        )

    def begin_shutdown(self) -> None:
        """Mark dashboard shutting down, stop timers and telemetry asynchronously, and wait safely."""
        self._shutting_down = True
        self._pending_disconnect_tunnel = None
        self._preview_tick_timer.stop()
        self._duration_timer.stop()
        if self._telemetry_jobs:
            self._request_stop_active_telemetry(reason="shutdown")
            self.append_log("[Shutdown] Waiting cleanly for active telemetry session to close...")
        if self._jobs:
            self.append_log("[Shutdown] Waiting cleanly for active tunnel worker to finish...")
            self._tunnel_detail = (
                "Shutting down — waiting safely for the active tunnel operation to finish..."
            )
        if self._ip_check_jobs:
            self.append_log("[Shutdown] Waiting cleanly for active Public IP check to finish...")
        self.apply_snapshot(self._snapshot)

    def refresh_live_state(
        self,
        log_detection: bool = True,
        *,
        probe_tunnel_status: bool = True,
    ) -> DashboardSnapshot:
        """Probe WireGuard and load stored profiles unless busy or in Dev Preview mode."""
        if self._shutting_down or self._active_operation is not None:
            return self._snapshot

        if self.settings.development_preview_mode:
            snap = build_dev_preview_snapshot()
        else:
            installation = self.wireguard_manager.detect_installation()
            profiles = self.config_manager.list_profiles()

            selected = self._selected_profile_name
            active_profile: TunnelProfile | None = None
            if profiles:
                if selected:
                    active_profile = next((p for p in profiles if p.name == selected), None)
                if active_profile is None:
                    active_profile = profiles[0]
            self._selected_profile_name = active_profile.name if active_profile is not None else None

            prev_sig = self._observed_tunnel_signature()
            if not installation.installed:
                self._tunnel_state = ConnectionState.WIREGUARD_MISSING
                self._service_state = "Not checked"
                self._adapter_checked = None
                self._adapter_present = False
                self._active_tunnel_name = None
                self._external_tunnels = ()
                self._tunnel_detail = installation.detail
                self._reset_duration_clock()
            elif probe_tunnel_status:
                target_name = (
                    self._active_tunnel_name
                    or self.wireguard_manager.active_tunnel_name
                    or (active_profile.name if active_profile is not None else None)
                )
                if target_name is not None:
                    self._probe_and_update_status(target_name)
                else:
                    self._inspect_all_tunnels_when_no_profile()

            mgr_warning = self.wireguard_manager.cleanup_warning
            if mgr_warning:
                self._cleanup_warning = mgr_warning
                if self._tunnel_state == ConnectionState.DISCONNECTED:
                    self._tunnel_state = ConnectionState.CONNECTION_FAILED

            self._maybe_invalidate_public_ip_for_observation(prev_sig)

            if (
                self._last_telemetry_metrics is not None
                and self._last_telemetry_metrics.tunnel_name != self._active_tunnel_name
            ):
                self._last_telemetry_metrics = None
                self._monitoring_poll_warning = ""

            has_recent_handshake = bool(
                self._monitoring_state == MonitoringState.MONITORING_ACTIVE
                and self._last_telemetry_metrics is not None
                and self._last_telemetry_metrics.handshake_recent is True
                and self._last_telemetry_metrics.tunnel_name == self._active_tunnel_name
            )
            transfer_stats = (
                self._last_telemetry_metrics.stats
                if self._last_telemetry_metrics is not None
                else None
            )
            refreshed_at = (
                self._last_telemetry_metrics.refreshed_at_utc
                if self._last_telemetry_metrics is not None
                else "--"
            )
            combined_mon_warn = self._monitoring_cleanup_warning or self._monitoring_poll_warning or None

            snap = build_live_snapshot(
                installation=installation,
                profiles=profiles,
                selected_profile_name=self._selected_profile_name,
                vault_dir=self.config_manager.vault_dir,
                connection_state=self._tunnel_state,
                status_detail=self._tunnel_detail,
                active_tunnel_name=self._active_tunnel_name,
                service_state=self._service_state,
                adapter_checked=self._adapter_checked,
                adapter_present=self._adapter_present,
                external_tunnels=self._external_tunnels,
                cleanup_warning=self._cleanup_warning,
                handshake_verified=has_recent_handshake,
                transfer_stats=transfer_stats,
                monitoring_state=self._monitoring_state,
                monitoring_detail=self._monitoring_detail,
                monitoring_warning=combined_mon_warn,
                monitoring_refreshed_at=refreshed_at,
                connected_seconds=self._current_connected_seconds(),
                public_ip=self._public_ip_info,
                public_ip_diag_status=self._ip_check_diag_status,
                public_ip_diag_detail=self._ip_check_diag_detail,
            )
            if log_detection:
                self.append_log(f"[Detection] {installation.detail}")
        self.apply_snapshot(snap)
        return snap

    def _inspect_all_tunnels_when_no_profile(self) -> GlobalTunnelInspection:
        """Authoritatively check whether any WireGuard tunnel service/adapter exists without inventing a name."""
        prev_sig = self._observed_tunnel_signature()
        inspector = (
            self._global_tunnel_inspector_fn
            if self._global_tunnel_inspector_fn is not None
            else inspect_all_wireguard_tunnels
        )
        try:
            inspection = inspector()
        except Exception as exc:
            inspection = GlobalTunnelInspection(
                checked=False,
                detail=sanitize_detail(f"Global WireGuard tunnel inspection failed ({type(exc).__name__})."),
            )

        self._active_tunnel_name = None
        if not inspection.checked:
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
            self._service_state = "Unknown"
            self._adapter_checked = False
            self._adapter_present = False
            self._external_tunnels = ()
            self._tunnel_detail = sanitize_detail(
                inspection.detail or "Authoritative global WireGuard tunnel inspection was inconclusive."
            )
            self._maybe_invalidate_public_ip_for_observation(prev_sig)
            return inspection

        if inspection.services or inspection.adapters:
            external_names = tuple(
                dict.fromkeys([name for name, _ in inspection.services] + list(inspection.adapters))
            )
            self._external_tunnels = external_names
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
            if inspection.services:
                states = [st for _n, st in inspection.services]
                self._service_state = "RUNNING" if "RUNNING" in states else (states[0] or "Unknown")
            else:
                self._service_state = "ABSENT"
            self._adapter_checked = True
            self._adapter_present = bool(inspection.adapters)
            self._tunnel_detail = sanitize_detail(
                f"Detected existing WireGuard tunnel(s) outside MyTunnel selection ({', '.join(external_names)}). "
                "Left untouched."
            )
            self._maybe_invalidate_public_ip_for_observation(prev_sig)
            return inspection

        self._external_tunnels = ()
        self._service_state = "ABSENT"
        self._adapter_checked = True
        self._adapter_present = False
        if self._cleanup_warning or self.wireguard_manager.cleanup_warning:
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
            self._tunnel_detail = "No WireGuard service/adapter found, but an unresolved cleanup warning remains."
        else:
            self._tunnel_state = ConnectionState.DISCONNECTED
            self._tunnel_detail = None
            self._reset_duration_clock()
        self._maybe_invalidate_public_ip_for_observation(prev_sig)
        return inspection

    def _evaluate_status_snapshot(self, status_snap: TunnelStatusSnapshot) -> ConnectionState:
        """Strictly map `TunnelStatusSnapshot` to `ConnectionState` requiring explicit absence."""
        if (
            not status_snap.adapter_checked
            or status_snap.service_state in ("Unknown", "", "INVALID")
        ):
            return ConnectionState.CONNECTION_FAILED

        if status_snap.state == ConnectionState.WIREGUARD_MISSING:
            return ConnectionState.WIREGUARD_MISSING

        if status_snap.state == ConnectionState.CONNECTING:
            return ConnectionState.CONNECTING

        if (
            status_snap.state in (ConnectionState.TUNNEL_ACTIVE, ConnectionState.HANDSHAKE_ESTABLISHED)
            and status_snap.service_exists is True
            and status_snap.service_state == "RUNNING"
            and status_snap.adapter_checked is True
            and status_snap.adapter_present is True
        ):
            if (
                self._monitoring_state == MonitoringState.MONITORING_ACTIVE
                and self._last_telemetry_metrics is not None
                and self._last_telemetry_metrics.handshake_recent is True
                and self._last_telemetry_metrics.tunnel_name == status_snap.tunnel_name
            ):
                return ConnectionState.HANDSHAKE_ESTABLISHED
            return ConnectionState.TUNNEL_ACTIVE

        # Strict DISCONNECTED requires explicit verified service & adapter absence and no cleanup warning.
        if (
            status_snap.state == ConnectionState.DISCONNECTED
            and status_snap.service_exists is False
            and status_snap.service_state == "ABSENT"
            and status_snap.adapter_checked is True
            and status_snap.adapter_present is False
            and not self._cleanup_warning
            and not self.wireguard_manager.cleanup_warning
        ):
            return ConnectionState.DISCONNECTED

        return ConnectionState.CONNECTION_FAILED

    def _probe_and_update_status(self, tunnel_name: str) -> TunnelStatusSnapshot:
        """Query authoritative SCM + adapter state without UAC and apply strictly."""
        prev_sig = self._observed_tunnel_signature()
        try:
            status_snap = self.wireguard_manager.query_tunnel_status(tunnel_name, use_bridge=False)
        except Exception as exc:
            msg = sanitize_detail(f"Tunnel status probe failed ({type(exc).__name__}).")
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
            self._service_state = "Unknown"
            self._adapter_checked = False
            self._adapter_present = False
            self._tunnel_detail = msg
            self._maybe_invalidate_public_ip_for_observation(prev_sig)
            return TunnelStatusSnapshot(
                state=ConnectionState.CONNECTION_FAILED,
                tunnel_name=tunnel_name,
                service_exists=False,
                service_state="Unknown",
                adapter_present=False,
                adapter_checked=False,
                handshake_verified=False,
                detail=msg,
            )

        self._service_state = status_snap.service_state or "Unknown"
        self._adapter_checked = bool(status_snap.adapter_checked)
        self._adapter_present = bool(status_snap.adapter_checked and status_snap.adapter_present)

        evaluated = self._evaluate_status_snapshot(status_snap)
        self._tunnel_state = evaluated
        if evaluated == ConnectionState.DISCONNECTED:
            self._active_tunnel_name = None
            self._reset_duration_clock()
        elif evaluated in (ConnectionState.TUNNEL_ACTIVE, ConnectionState.CONNECTING):
            self._active_tunnel_name = status_snap.tunnel_name
            if evaluated == ConnectionState.TUNNEL_ACTIVE:
                self._ensure_duration_clock_for_active_tunnel(
                    status_snap.tunnel_name,
                    from_detection=True,
                )
        elif evaluated == ConnectionState.CONNECTION_FAILED and (
            status_snap.service_exists or status_snap.adapter_present or self._cleanup_warning
        ):
            self._active_tunnel_name = status_snap.tunnel_name

        self._maybe_invalidate_public_ip_for_observation(prev_sig)

        if evaluated == ConnectionState.CONNECTION_FAILED and not status_snap.detail:
            self._tunnel_detail = "Authoritative service or adapter inspection was inconsistent or inconclusive."
        else:
            self._tunnel_detail = sanitize_detail(status_snap.detail)
        return status_snap

    def apply_status_snapshot(self, status_snap: TunnelStatusSnapshot) -> None:
        """Render an externally obtained `TunnelStatusSnapshot` using explicit evidence checks."""
        prev_sig = self._observed_tunnel_signature()
        self._service_state = status_snap.service_state or "Unknown"
        self._adapter_checked = bool(status_snap.adapter_checked)
        self._adapter_present = bool(status_snap.adapter_checked and status_snap.adapter_present)

        evaluated = self._evaluate_status_snapshot(status_snap)
        self._tunnel_state = evaluated
        if evaluated == ConnectionState.TUNNEL_ACTIVE:
            self._active_tunnel_name = status_snap.tunnel_name
            self._ensure_duration_clock_for_active_tunnel(
                status_snap.tunnel_name,
                from_detection=True,
            )
        elif evaluated == ConnectionState.DISCONNECTED:
            self._active_tunnel_name = None
            self._reset_duration_clock()
        elif evaluated == ConnectionState.CONNECTION_FAILED and (
            status_snap.service_exists or status_snap.adapter_present or self._cleanup_warning
        ):
            self._active_tunnel_name = status_snap.tunnel_name

        self._maybe_invalidate_public_ip_for_observation(prev_sig)

        self._tunnel_detail = sanitize_detail(
            status_snap.detail or "Authoritative service or adapter inspection was inconsistent or inconclusive."
        )
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    def set_active_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)

    def append_log(self, line: str) -> None:
        self.log_viewer.appendPlainText(sanitize_detail(line))

    def apply_snapshot(self, snapshot: DashboardSnapshot) -> None:
        """Render a `DashboardSnapshot` cleanly across all dashboard widgets."""
        self._snapshot = snapshot
        self.dev_banner.setVisible(snapshot.is_dev_preview)

        tone_map = {
            ConnectionState.DISCONNECTED: "neutral",
            ConnectionState.CONNECTING: "warning",
            ConnectionState.DISCONNECTING: "warning",
            ConnectionState.TUNNEL_ACTIVE: "success",
            ConnectionState.HANDSHAKE_ESTABLISHED: "success",
            ConnectionState.CONNECTION_FAILED: "danger",
            ConnectionState.WIREGUARD_MISSING: "danger",
            ConnectionState.CONNECTED: "success",
            ConnectionState.ERROR: "danger",
        }
        badge_text = (
            f"{snapshot.state.value} (SAMPLE)"
            if snapshot.is_dev_preview
            else snapshot.state.value
        )
        self.status_badge.set_state(badge_text, tone_map.get(snapshot.state, "neutral"))
        self.status_detail_label.setText(sanitize_detail(snapshot.status_detail))

        if snapshot.cleanup_warning and not snapshot.is_dev_preview:
            self.cleanup_warning_label.setText(
                f"Cleanup Warning: {sanitize_detail(snapshot.cleanup_warning)}"
            )
            self.cleanup_warning_label.setVisible(True)
        else:
            self.cleanup_warning_label.clear()
            self.cleanup_warning_label.setVisible(False)

        in_transition = (
            self._active_operation is not None
            or self._pending_disconnect_tunnel is not None
            or snapshot.state in (ConnectionState.CONNECTING, ConnectionState.DISCONNECTING)
        )
        is_tunnel_up = snapshot.state in (
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.HANDSHAKE_ESTABLISHED,
            ConnectionState.CONNECTED,
        )
        is_disconnect_mode = is_tunnel_up or (
            snapshot.state == ConnectionState.CONNECTION_FAILED and bool(snapshot.active_tunnel_name)
        )

        self.connect_button.setProperty("connected", is_disconnect_mode)
        self.connect_button.style().unpolish(self.connect_button)
        self.connect_button.style().polish(self.connect_button)

        if snapshot.is_dev_preview:
            self.connect_button.setEnabled(not self._shutting_down)
            self.connect_button.setText("Disconnect (Sample)" if is_tunnel_up else "Connect (Sample)")
            self.connect_button.setToolTip("Sample preview toggle (no real WireGuard tunnel).")
        else:
            if self._pending_disconnect_tunnel is not None:
                self.connect_button.setText("Stopping Monitor…")
                self.connect_button.setEnabled(False)
            elif snapshot.state == ConnectionState.CONNECTING or self._active_operation == "connect":
                self.connect_button.setText("Connecting…")
                self.connect_button.setEnabled(False)
            elif snapshot.state == ConnectionState.DISCONNECTING or self._active_operation == "disconnect":
                self.connect_button.setText("Disconnecting…")
                self.connect_button.setEnabled(False)
            elif is_disconnect_mode:
                self.connect_button.setText("Disconnect")
                self.connect_button.setEnabled(not self._shutting_down)
            else:
                self.connect_button.setText("Connect")
                self.connect_button.setEnabled(not self._shutting_down)
            self.connect_button.setToolTip(
                "Start or stop the elevated WireGuard tunnel service via MyTunnel protected helper."
            )

        # Monitoring badge, status detail, warning banner, and explicit buttons
        mon_tone_map = {
            MonitoringState.MONITORING_STARTING: "warning",
            MonitoringState.MONITORING_ACTIVE: "success",
            MonitoringState.MONITORING_STOPPED: "neutral",
            MonitoringState.MONITORING_FAILED: "danger",
        }
        if snapshot.is_dev_preview:
            self.monitoring_badge.set_state("Sample Preview", "neutral")
            self.monitoring_detail_label.setText(
                "Development Preview — live wg.exe telemetry monitoring is disabled in preview mode."
            )
            self.monitoring_refresh_label.setText("Last refresh: Sample")
            self.monitoring_warning_label.clear()
            self.monitoring_warning_label.setVisible(False)
            self.start_monitoring_btn.setEnabled(False)
            self.stop_monitoring_btn.setEnabled(False)
        else:
            self.monitoring_badge.set_state(
                self._monitoring_state.value,
                mon_tone_map.get(self._monitoring_state, "neutral"),
            )
            self.monitoring_detail_label.setText(sanitize_detail(self._monitoring_detail))
            refreshed_text = (
                self._last_telemetry_metrics.refreshed_at_utc
                if self._last_telemetry_metrics is not None
                else "--"
            )
            self.monitoring_refresh_label.setText(f"Last refresh: {refreshed_text}")
            mon_warn = self._monitoring_cleanup_warning or self._monitoring_poll_warning
            if mon_warn:
                prefix = (
                    "Monitoring Cleanup Warning: "
                    if self._monitoring_cleanup_warning
                    else "Telemetry Warning: "
                )
                self.monitoring_warning_label.setText(f"{prefix}{sanitize_detail(mon_warn)}")
                self.monitoring_warning_label.setVisible(True)
            else:
                self.monitoring_warning_label.clear()
                self.monitoring_warning_label.setVisible(False)
            self.start_monitoring_btn.setEnabled(self._can_start_monitoring())
            self.stop_monitoring_btn.setEnabled(
                bool(self._telemetry_jobs)
                and self._monitoring_state in (
                    MonitoringState.MONITORING_STARTING,
                    MonitoringState.MONITORING_ACTIVE,
                )
                and not self._telemetry_stop_requested
                and not self._shutting_down
            )

        ip_caption = (
            f"{snapshot.public_ip.isp_or_org} · {snapshot.public_ip.location}"
            if snapshot.public_ip.location != "--"
            else snapshot.public_ip.isp_or_org
        )
        self.public_ip_card.set_metric(snapshot.public_ip.ip_address, ip_caption)
        if snapshot.is_dev_preview:
            self.ip_refresh_btn.setText("Check IP")
            self.ip_refresh_btn.setEnabled(not self._shutting_down)
        elif self._ip_check_jobs:
            self.ip_refresh_btn.setText("Checking…")
            self.ip_refresh_btn.setEnabled(False)
        else:
            self.ip_refresh_btn.setText("Check IP")
            self.ip_refresh_btn.setEnabled(not self._shutting_down)
        self.download_card.set_metric(
            format_bytes(snapshot.transfer.rx_bytes),
            format_rate(snapshot.transfer.rx_rate_bps),
        )
        self.upload_card.set_metric(
            format_bytes(snapshot.transfer.tx_bytes),
            format_rate(snapshot.transfer.tx_rate_bps),
        )
        if snapshot.is_dev_preview:
            duration_caption = "Sample timer"
            self.duration_card.setToolTip("Sample preview timer (no real WireGuard tunnel).")
        else:
            duration_caption = self._format_duration_caption(
                is_tunnel_up=is_tunnel_up,
                state=snapshot.state,
            )
            if self._connected_started_mono is not None and (
                snapshot.state == ConnectionState.DISCONNECTING
                or self._active_operation == "disconnect"
                or self._pending_disconnect_tunnel is not None
            ):
                self.duration_card.setToolTip(
                    "Disconnect in progress; retaining elapsed time until service and adapter removal are verified."
                )
            elif self._connected_started_mono is not None and not is_tunnel_up:
                self.duration_card.setToolTip(
                    "Disconnect was not verified; preserving elapsed time for the active session."
                )
            elif self._connected_started_mono is not None and self._connected_started_from_detection:
                self.duration_card.setToolTip(
                    "Tunnel was already active when MyTunnel detected it; "
                    "tracking elapsed time from detection (true start time unknown)."
                )
            elif self._connected_started_mono is not None:
                self.duration_card.setToolTip(
                    "Tracking elapsed time with a monotonic clock since verified Connect "
                    "(continues whether live telemetry is running or stopped)."
                )
            else:
                self.duration_card.setToolTip("No active tunnel session.")
        self.duration_card.set_metric(
            format_duration(snapshot.connected_seconds),
            duration_caption,
        )

        # Profile controls locked during transitions, active tunnel, active monitoring, unresolved tunnel, or shutdown
        is_unresolved_tunnel = self._has_unresolved_tunnel(snapshot)
        lock_profiles = (
            in_transition
            or is_tunnel_up
            or is_unresolved_tunnel
            or bool(self._telemetry_jobs)
            or self._shutting_down
        )
        self.overview_profile_combo.blockSignals(True)
        self.overview_profile_combo.clear()
        self.profile_list.blockSignals(True)
        self.profile_list.clear()

        selected_idx = -1
        if not snapshot.profiles:
            self.overview_profile_combo.addItem("No profiles imported")
            empty_item = QListWidgetItem("No VPN profiles imported yet. Click 'Import .conf Profile'.")
            empty_item.setFlags(Qt.ItemFlag.NoItemFlags)
            self.profile_list.addItem(empty_item)
            self.remove_btn.setEnabled(False)
            self.overview_profile_combo.setEnabled(False)
            self.profile_list.setEnabled(False)
        else:
            for idx, prof in enumerate(snapshot.profiles):
                self.overview_profile_combo.addItem(prof.name)
                self.profile_list.addItem(prof.name)
                if snapshot.active_profile and prof.name == snapshot.active_profile.name:
                    selected_idx = idx
            if selected_idx >= 0:
                self.overview_profile_combo.setCurrentIndex(selected_idx)
                self.profile_list.setCurrentRow(selected_idx)
            self.remove_btn.setEnabled(not snapshot.is_dev_preview and not lock_profiles)
            self.overview_profile_combo.setEnabled(not snapshot.is_dev_preview and not lock_profiles)
            self.profile_list.setEnabled(not snapshot.is_dev_preview and not lock_profiles)

        self.overview_profile_combo.blockSignals(False)
        self.profile_list.blockSignals(False)

        self.import_btn.setEnabled(not snapshot.is_dev_preview and not lock_profiles)
        self.rescan_btn.setEnabled(not in_transition and not self._shutting_down)
        is_real_tunnel_up = (not snapshot.is_dev_preview) and is_tunnel_up
        self.dev_preview_cb.setEnabled(
            not in_transition
            and not is_real_tunnel_up
            and not is_unresolved_tunnel
            and not self._telemetry_jobs
            and not self._shutting_down
        )

        # Server metadata & profile detail
        prof = snapshot.active_profile
        if prof is not None:
            dns_text = ", ".join(prof.dns_servers) if prof.dns_servers else "Not specified"
            allowed_text = ", ".join(prof.allowed_ips) if prof.allowed_ips else "Not specified"
            ka_text = f"{prof.persistent_keepalive}s" if prof.persistent_keepalive is not None else "Not set"
            pub_text = prof.peer_public_key_preview or prof.peer_public_key

            self.row_profile_name.set_value(prof.name)
            self.row_endpoint.set_value(prof.endpoint)
            self.row_tunnel_ip.set_value(prof.interface_address)
            self.row_dns.set_value(dns_text)
            self.row_allowed_ips.set_value(allowed_text)
            self.row_pubkey.set_value(pub_text)
            self.row_pubkey.value_label.setToolTip(prof.peer_public_key or pub_text)
            self.row_keepalive.set_value(ka_text)
            self.row_handshake.set_value(snapshot.transfer.latest_handshake)

            self.detail_name.set_value(prof.name)
            if snapshot.is_dev_preview:
                prof_state_text = "Sample Connected"
            elif snapshot.state == ConnectionState.DISCONNECTED:
                prof_state_text = "Imported (Not Connected)"
            else:
                prof_state_text = snapshot.state.value
            self.detail_conn_state.set_value(prof_state_text)
            self.detail_endpoint.set_value(prof.endpoint)
            self.detail_addr.set_value(prof.interface_address)
            self.detail_dns.set_value(dns_text)
            self.detail_allowed.set_value(allowed_text)
            self.detail_pubkey.set_value(pub_text)
            self.detail_pubkey.value_label.setToolTip(prof.peer_public_key or pub_text)
            self.detail_keepalive.set_value(ka_text)
            self.detail_storage.set_value(prof.storage_label)
        else:
            for r in (
                self.row_profile_name,
                self.row_endpoint,
                self.row_tunnel_ip,
                self.row_dns,
                self.row_allowed_ips,
                self.row_pubkey,
                self.row_keepalive,
                self.row_handshake,
                self.detail_name,
                self.detail_endpoint,
                self.detail_addr,
                self.detail_dns,
                self.detail_allowed,
                self.detail_pubkey,
                self.detail_keepalive,
                self.detail_storage,
            ):
                r.set_value("--")
            self.detail_conn_state.set_value("No profile selected")

        # Real WireGuard readiness & tunnel inspection rows
        self.row_wg_installed.set_value(
            "Installed" if snapshot.wireguard_installed else "Not Installed"
        )
        self.row_wg_version.set_value(snapshot.wireguard_version)
        self.row_wg_path.set_value(snapshot.wireguard_install_dir)
        self.row_permissions.set_value(
            "Administrator" if snapshot.is_admin else "Standard User (UAC on Connect)"
        )
        self.row_service_state.set_value(
            "Sample Service" if snapshot.is_dev_preview else self._service_state
        )
        if snapshot.is_dev_preview:
            adapter_text = "Sample Adapter Present"
        elif self._adapter_checked is False:
            adapter_text = "Inconclusive / Check Failed"
        elif self._adapter_checked is True:
            adapter_text = "Present (Verified)" if (self._adapter_present or snapshot.adapter_present) else "Absent (Verified)"
        else:
            adapter_text = "Not checked"
        self.row_adapter_status.set_value(adapter_text)
        self.row_active_tunnel.set_value(snapshot.active_tunnel_name or "None")
        self.row_storage_mode.set_value(
            f"DPAPI ({len(snapshot.profiles)} profile(s))"
            if snapshot.profiles
            else "DPAPI Vault (Empty)"
        )

        # Diagnostics table
        self.diag_table.setRowCount(len(snapshot.diagnostics))
        for idx, check in enumerate(snapshot.diagnostics):
            self.diag_table.setItem(idx, 0, QTableWidgetItem(check.name))
            status_item = QTableWidgetItem(check.status)
            status_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.diag_table.setItem(idx, 1, status_item)
            self.diag_table.setItem(idx, 2, QTableWidgetItem(check.detail))

        self.snapshot_updated.emit(snapshot)

    # --- Profile Import / Selection / Removal (Blocked While Busy/Unresolved) ---

    def import_config_file(self, source_path: Path, overwrite: bool | None = None) -> TunnelProfile | None:
        """Validate and import a `.conf` file into the DPAPI vault, confirming overwrites."""
        if self._are_profile_controls_locked():
            self.append_log(
                "[Profile] Cannot import configuration while a tunnel operation or unresolved tunnel is active."
            )
            return None

        safe_name = sanitize_profile_name(source_path.stem)
        if overwrite is None and self.config_manager.profile_exists(safe_name):
            reply = QMessageBox.question(
                self,
                "Overwrite Existing Profile?",
                f"A profile named '{safe_name}' is already stored in MyTunnel.\n\n"
                "Do you want to overwrite it with the selected configuration?",
            )
            if reply != QMessageBox.StandardButton.Yes:
                return None
            overwrite = True

        profile = self.config_manager.import_profile(
            source_path,
            profile_name=safe_name,
            overwrite=bool(overwrite),
        )
        self._selected_profile_name = profile.name
        self.append_log(
            f"[Profile] Imported '{profile.name}' (endpoint {profile.endpoint}, DPAPI protected)."
        )
        self.refresh_live_state()
        return profile

    def remove_selected_profile(self, skip_confirmation: bool = False) -> bool:
        """Remove the currently selected profile after explicit confirmation."""
        if self._are_profile_controls_locked():
            self.append_log(
                "[Profile] Cannot remove a profile while a tunnel operation or unresolved tunnel is active."
            )
            return False
        if not self._snapshot.profiles or self._snapshot.active_profile is None:
            return False
        name = self._snapshot.active_profile.name

        if not skip_confirmation:
            reply = QMessageBox.question(
                self,
                "Remove Profile?",
                f"Remove profile '{name}' from MyTunnel's DPAPI vault?\n\n"
                "(Your original .conf file will not be touched.)",
            )
            if reply != QMessageBox.StandardButton.Yes:
                return False

        self.config_manager.remove_profile(name)
        if self._selected_profile_name == name:
            self._selected_profile_name = None
        if not self._cleanup_warning and self._tunnel_state == ConnectionState.CONNECTION_FAILED:
            self._tunnel_state = None
            self._tunnel_detail = None
        self.append_log(f"[Profile] Removed '{name}' from DPAPI vault.")
        self.refresh_live_state()
        return True

    def select_profile_by_index(self, index: int) -> None:
        """Select a profile by index and refresh overview/profile details."""
        if self._are_profile_controls_locked():
            return
        if self._snapshot.is_dev_preview or not (0 <= index < len(self._snapshot.profiles)):
            return
        chosen = self._snapshot.profiles[index]
        if chosen.name != self._selected_profile_name:
            self._selected_profile_name = chosen.name
            if not self._cleanup_warning and self._tunnel_state == ConnectionState.CONNECTION_FAILED:
                self._tunnel_state = None
                self._tunnel_detail = None
            self.refresh_live_state(log_detection=False)

    # --- Asynchronous Connect / Disconnect Worker Launching -----------------

    @staticmethod
    def _is_qobject_destroyed(obj: object, tag: str, destroyed_tags: set[str]) -> bool:
        """Return True only when a QObject is confirmed destroyed in Qt (or is not a QObject)."""
        if obj is None or not isinstance(obj, QObject):
            return True
        if tag in destroyed_tags:
            return True
        try:
            import shiboken6

            return not shiboken6.isValid(obj)
        except Exception:
            return False

    def _start_worker_operation(self, op_kind: str, target_name: str) -> bool:
        """Launch `WireGuardWorker` on a dedicated `QThread` without blocking the GUI.

        Strictly separates Phase 1 (pre-start setup, moving QObjects to `thread` as the
        final step before launch) from Phase 2 (`thread.start()` boundary, after which
        references remain retained until termination and Qt ownership cleanup resolve).
        """
        if self._is_busy():
            return False
        if self._telemetry_jobs:
            msg = sanitize_detail(
                f"Cannot start {op_kind} for '{target_name}' while live telemetry "
                "monitoring is still active or shutting down. Wait for monitoring cleanup to finish."
            )
            self._tunnel_detail = msg
            self.status_detail_label.setText(msg)
            self.append_log(f"[Control Guard] {msg}")
            return False

        previous_evidence = self._capture_evidence()
        prev_snapshot = self._snapshot

        worker: object | None = None
        relay: object | None = None
        dispatcher: _WorkerSignalDispatcher | None = None
        thread: QThread | None = None
        job_id: int | None = None
        job: dict[str, object] | None = None
        destroyed_tags: set[str] = set()
        worker_moved = False
        relay_moved = False

        # Phase 1: Pre-start setup. Objects remain on the GUI thread until right before start().
        try:
            worker = (
                self._worker_factory(self.wireguard_manager)
                if self._worker_factory is not None
                else WireGuardWorker(self.wireguard_manager)
            )
            if isinstance(worker, QObject):
                worker.setParent(None)
            thread = QThread()
            task_fn = (
                (lambda w=worker, n=target_name: w.run_connect(n))  # type: ignore[union-attr]
                if op_kind == "connect"
                else (lambda w=worker, n=target_name: w.run_disconnect(n))  # type: ignore[union-attr]
            )
            relay = _WorkerTaskRelay(task_fn)

            transition_state = (
                ConnectionState.CONNECTING if op_kind == "connect" else ConnectionState.DISCONNECTING
            )
            transition_detail = (
                f"Connecting '{target_name}' via protected elevated helper…"
                if op_kind == "connect"
                else f"Disconnecting '{target_name}' and verifying service/adapter removal…"
            )
            transition_service = "START_PENDING" if op_kind == "connect" else "STOP_PENDING"
            transition_adapter_checked = None if op_kind == "connect" else previous_evidence["adapter_checked"]
            transition_adapter_present = False if op_kind == "connect" else bool(previous_evidence["adapter_present"])

            snap = build_live_snapshot(
                installation=self.wireguard_manager.detect_installation(),
                profiles=self.config_manager.list_profiles(),
                selected_profile_name=self._selected_profile_name,
                vault_dir=self.config_manager.vault_dir,
                connection_state=transition_state,
                status_detail=transition_detail,
                active_tunnel_name=target_name,
                service_state=transition_service,
                adapter_checked=transition_adapter_checked if (isinstance(transition_adapter_checked, bool) or transition_adapter_checked is None) else None,
                adapter_present=transition_adapter_present,
                external_tunnels=self._external_tunnels,
                cleanup_warning=str(previous_evidence["cleanup_warning"]) if previous_evidence["cleanup_warning"] else None,
            )

            job_id = self._next_job_id
            self._next_job_id += 1
            dispatcher = _WorkerSignalDispatcher(self, job_id)

            # Route worker-thread signals through a GUI-thread QObject dispatcher using
            # explicit QueuedConnection so dashboard handlers and widgets always run on
            # the GUI thread and remain correlated by job_id even after worker deletion.
            worker.state_updated.connect(  # type: ignore[attr-defined]
                dispatcher.on_state_updated,
                Qt.ConnectionType.QueuedConnection,
            )
            worker.operation_finished.connect(  # type: ignore[attr-defined]
                dispatcher.on_operation_finished,
                Qt.ConnectionType.QueuedConnection,
            )
            worker.operation_failed.connect(  # type: ignore[attr-defined]
                dispatcher.on_operation_failed,
                Qt.ConnectionType.QueuedConnection,
            )

            if isinstance(worker, QObject):
                worker.destroyed.connect(
                    lambda: destroyed_tags.add("worker"),
                    Qt.ConnectionType.DirectConnection,
                )
            if isinstance(relay, QObject):
                relay.destroyed.connect(
                    lambda: destroyed_tags.add("relay"),
                    Qt.ConnectionType.DirectConnection,
                )

            thread.started.connect(self._on_worker_thread_started)
            thread.started.connect(relay.execute)
            # Schedule worker and relay deferred deletion on their owning worker thread.
            if isinstance(worker, QObject):
                relay.completed.connect(worker.deleteLater, Qt.ConnectionType.DirectConnection)
                thread.finished.connect(worker.deleteLater, Qt.ConnectionType.DirectConnection)
            if isinstance(relay, QObject):
                relay.completed.connect(relay.deleteLater, Qt.ConnectionType.DirectConnection)
                thread.finished.connect(relay.deleteLater, Qt.ConnectionType.DirectConnection)
            # Keep thread.quit queued to the GUI thread (FIFO after worker.operation_finished).
            relay.completed.connect(thread.quit)
            thread.finished.connect(self._on_worker_thread_finished)

            job = {
                "id": job_id,
                "kind": op_kind,
                "target": target_name,
                "thread": thread,
                "worker": worker,
                "relay": relay,
                "dispatcher": dispatcher,
                "worker_moved": False,
                "relay_moved": False,
                "destroyed_tags": destroyed_tags,
                "settled": False,
                "finished_signaled": False,
                "thread_started_seen": False,
                "startup_unresolved": False,
                "startup_checks": 0,
                "has_reported_state": False,
                "reported_state": None,
                "previous_evidence": previous_evidence,
                "prev_snapshot": prev_snapshot,
            }
            self._jobs[job_id] = job

            self._active_operation = op_kind
            self._active_tunnel_name = target_name
            self._tunnel_state = transition_state
            self._tunnel_detail = transition_detail
            self._service_state = transition_service
            self._adapter_checked = (
                transition_adapter_checked
                if isinstance(transition_adapter_checked, bool) or transition_adapter_checked is None
                else None
            )
            self._adapter_present = transition_adapter_present

            # Invalidate any displayed or in-flight Public IP Check as soon as a tunnel operation starts.
            self._invalidate_public_ip_for_tunnel_transition(
                self._CONNECTING_IP_REASON
                if op_kind == "connect"
                else self._DISCONNECTING_IP_REASON
            )
            snap.connected_seconds = self._current_connected_seconds()
            snap.public_ip = self._public_ip_info
            snap.diagnostics = [
                DiagnosticCheck(
                    "Public IP Check",
                    self._ip_check_diag_status,
                    sanitize_detail(self._ip_check_diag_detail),
                )
                if check.name == "Public IP Check"
                else check
                for check in snap.diagnostics
            ]

            self.apply_snapshot(snap)
            self.append_log(
                f"[{'Connect' if op_kind == 'connect' else 'Disconnect'}] Started background worker for '{target_name}'."
            )

            # Move QObjects to the background thread as the final pre-start step.
            relay.moveToThread(thread)
            relay_moved = True
            job["relay_moved"] = True
            if isinstance(worker, QObject):
                worker.moveToThread(thread)
                worker_moved = True
                job["worker_moved"] = True
        except Exception as exc:
            if job_id is not None:
                self._jobs.pop(job_id, None)
            self._active_operation = None
            self._restore_evidence(previous_evidence)

            # Only schedule deleteLater() on objects still owned by the GUI thread.
            if isinstance(dispatcher, QObject):
                try:
                    dispatcher.blockSignals(True)
                    dispatcher.deleteLater()
                except Exception:
                    pass
            if worker_moved or relay_moved:
                retained_worker = worker if (worker_moved and isinstance(worker, QObject)) else None
                retained_relay = relay if (relay_moved and isinstance(relay, QObject)) else None
                if thread is not None:
                    self._retained_qobjects.append((thread, retained_worker, retained_relay))
                if not worker_moved and isinstance(worker, QObject):
                    try:
                        worker.blockSignals(True)
                        worker.deleteLater()
                    except Exception:
                        pass
                if not relay_moved and isinstance(relay, QObject):
                    try:
                        relay.blockSignals(True)
                        relay.deleteLater()
                    except Exception:
                        pass
            else:
                for obj in (worker, relay, thread):
                    if isinstance(obj, QObject):
                        try:
                            obj.blockSignals(True)
                            obj.deleteLater()
                        except Exception:
                            pass

            err_msg = sanitize_detail(
                f"Unable to start background {op_kind} worker ({type(exc).__name__})."
            )
            prev_detail = str(previous_evidence.get("tunnel_detail") or "")
            combined_detail = sanitize_detail(
                f"{prev_detail} | {err_msg}" if prev_detail else err_msg
            )
            self._tunnel_detail = combined_detail
            self._set_public_ip_pending_reason_if_transitioning(
                "Connection failed — check IP when ready"
                if op_kind == "connect"
                else "Disconnect failed — check IP when ready"
            )
            self.append_log(f"[Worker Setup Error] {err_msg}")
            self.apply_snapshot(self._build_restored_snapshot(prev_snapshot, combined_detail))
            return False

        # Phase 2: thread.start() boundary. Once attempted, NEVER enter pre-start disposal.
        assert thread is not None and job is not None
        start_exc: Exception | None = None
        try:
            thread.start()
        except Exception as exc:
            start_exc = exc

        running_now = False
        finished_now = False
        try:
            running_now = bool(hasattr(thread, "isRunning") and thread.isRunning())
        except Exception:
            running_now = False
        try:
            finished_now = bool(hasattr(thread, "isFinished") and thread.isFinished())
        except Exception:
            finished_now = False

        if start_exc is not None or (not running_now and not finished_now):
            job["startup_unresolved"] = True
            job["startup_checks"] = 0
            if start_exc is not None:
                err_msg = sanitize_detail(
                    f"Background {op_kind} worker start raised {type(start_exc).__name__}; "
                    "retaining thread safely until state resolves."
                )
            else:
                err_msg = sanitize_detail(
                    f"Background {op_kind} worker startup not yet confirmed running; "
                    "retaining thread safely until state resolves."
                )
            self._tunnel_detail = err_msg
            self.status_detail_label.setText(err_msg)
            self.append_log(f"[Worker Startup] {err_msg}")
            if not self._cleanup_retry_timer.isActive():
                self._cleanup_retry_timer.start()
            return False

        return True

    def _find_job_by_sender(self, sender_obj: object, key: str) -> dict[str, object] | None:
        if sender_obj is not None:
            for job in self._jobs.values():
                if job.get(key) is sender_obj:
                    return job
        if len(self._jobs) == 1:
            return next(iter(self._jobs.values()))
        return None

    def _handle_worker_state_updated(self, job_id: int, state: object) -> None:
        job = self._jobs.get(job_id)
        if job is not None and isinstance(state, ConnectionState):
            job["has_reported_state"] = True
            job["reported_state"] = state

    @Slot(object)
    def _on_worker_state_updated(self, state: object) -> None:
        job = self._find_job_by_sender(self.sender(), "worker")
        if job is not None:
            self._handle_worker_state_updated(int(job["id"]), state)

    def _handle_worker_operation_finished(self, job_id: int, result: object) -> None:
        job = self._jobs.get(job_id)
        if job is None or job.get("settled"):
            return
        job["settled"] = True

        op_kind = str(job["kind"])
        target_name = str(job["target"])
        reported_state = job.get("reported_state") if job.get("has_reported_state") else self.wireguard_manager.state
        previous_evidence = job.get("previous_evidence")
        prev_ev = previous_evidence if isinstance(previous_evidence, dict) else self._capture_evidence()
        self._active_operation = None

        if not isinstance(result, HelperOperationResult):
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
            self._service_state = "Unknown"
            self._adapter_checked = False
            self._adapter_present = False
            self._tunnel_detail = "Worker returned an invalid operation result."
            self.append_log(f"[Error] {self._tunnel_detail}")
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
            return

        if op_kind == "connect":
            self._apply_connect_result(target_name, result, reported_state, prev_ev)
        else:
            self._apply_disconnect_result(target_name, result, reported_state, prev_ev)

        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    @Slot(object)
    def _on_worker_operation_finished(self, result: object) -> None:
        job = self._find_job_by_sender(self.sender(), "worker")
        if job is not None:
            self._handle_worker_operation_finished(int(job["id"]), result)

    def _apply_connect_result(
        self,
        target_name: str,
        result: HelperOperationResult,
        reported_state: object,
        previous_evidence: dict[str, object],
    ) -> None:
        """Apply Connect result strictly; require RUNNING service + verified present adapter."""
        mgr_warning = self.wireguard_manager.cleanup_warning
        mgr_state = reported_state if isinstance(reported_state, ConnectionState) else self.wireguard_manager.state

        # Never auto-promote to HANDSHAKE_ESTABLISHED on Connect; monitoring is explicitly user-initiated.
        if mgr_state == ConnectionState.HANDSHAKE_ESTABLISHED:
            mgr_state = ConnectionState.TUNNEL_ACTIVE

        verified_active = (
            result.outcome == HelperOutcome.CONNECT_OK
            and result.success is True
            and result.service_state == "RUNNING"
            and result.adapter_present is True
            and mgr_state == ConnectionState.TUNNEL_ACTIVE
        )
        if verified_active:
            tunnel = result.tunnel_name or target_name
            self._tunnel_state = ConnectionState.TUNNEL_ACTIVE
            self._active_tunnel_name = tunnel
            self._service_state = "RUNNING"
            self._adapter_checked = True
            self._adapter_present = True
            self._external_tunnels = ()
            self._cleanup_warning = mgr_warning
            self._last_telemetry_metrics = None
            self._monitoring_poll_warning = ""
            self._monitoring_cleanup_warning = None
            self._monitoring_state = MonitoringState.MONITORING_STOPPED
            self._monitoring_detail = (
                f"Tunnel '{tunnel}' active. Click 'Start Live Monitoring' to authorize read-only telemetry."
            )
            self._tunnel_detail = sanitize_detail(
                f"Tunnel Active — Service RUNNING and Wintun adapter present for '{tunnel}' "
                "(live monitoring stopped; click 'Start Live Monitoring' for handshake & rates)."
            )
            self._start_duration_clock(tunnel, from_detection=False)
            self._invalidate_public_ip_for_tunnel_transition("Tunnel connected — check again")
            self.append_log(f"[Connect] Tunnel Active for '{tunnel}' (service RUNNING, adapter present).")
            return

        if result.outcome == HelperOutcome.UAC_CANCELLED:
            self._restore_evidence(previous_evidence)
            if mgr_warning:
                self._cleanup_warning = mgr_warning
            self._set_public_ip_pending_reason_if_transitioning(
                "Connection cancelled — check IP when ready"
            )
            self.append_log(
                "[Connect] Elevation cancelled by user; preserved previous state "
                f"({self._tunnel_state.value if self._tunnel_state else 'Unknown'})."
            )
            return

        if mgr_state == ConnectionState.WIREGUARD_MISSING:
            self._tunnel_state = ConnectionState.WIREGUARD_MISSING
        else:
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
        self._active_tunnel_name = self.wireguard_manager.active_tunnel_name
        self._service_state = result.service_state or "Unknown"
        detail_lower = (result.detail or "").lower()
        if result.outcome == HelperOutcome.ADAPTER_DETECTION_FAILED or "inconclusive" in detail_lower or "inspection" in detail_lower:
            self._adapter_checked = False
            self._adapter_present = False
        else:
            self._adapter_checked = True
            self._adapter_present = bool(result.adapter_present)

        retained_warn = (
            f"Encrypted runtime configuration retained at {result.retained_path}."
            if result.runtime_file_retained and result.retained_path
            else None
        )
        self._cleanup_warning = mgr_warning or retained_warn
        self._tunnel_detail = sanitize_detail(
            result.detail or "Tunnel activation did not verify both RUNNING service and present adapter."
        )
        self._set_public_ip_pending_reason_if_transitioning(
            "Connection failed — check IP when ready"
        )
        self.append_log(f"[Connect] Failed ({result.outcome.value}): {self._tunnel_detail}")

    def _apply_disconnect_result(
        self,
        target_name: str,
        result: HelperOperationResult,
        reported_state: object,
        previous_evidence: dict[str, object],
    ) -> None:
        """Apply Disconnect result strictly; display Disconnected only after verified cleanup."""
        mgr_warning = self.wireguard_manager.cleanup_warning
        mgr_state = reported_state if isinstance(reported_state, ConnectionState) else self.wireguard_manager.state
        if mgr_state == ConnectionState.HANDSHAKE_ESTABLISHED:
            mgr_state = ConnectionState.TUNNEL_ACTIVE

        clean_disconnect = (
            result.outcome == HelperOutcome.DISCONNECT_OK
            and result.success is True
            and result.service_state == "ABSENT"
            and result.adapter_present is False
            and result.runtime_file_retained is False
            and not mgr_warning
            and mgr_state == ConnectionState.DISCONNECTED
        )
        if clean_disconnect:
            self._tunnel_state = ConnectionState.DISCONNECTED
            self._active_tunnel_name = None
            self._service_state = "ABSENT"
            self._adapter_checked = True
            self._adapter_present = False
            self._external_tunnels = ()
            self._cleanup_warning = None
            self._last_telemetry_metrics = None
            self._monitoring_poll_warning = ""
            self._monitoring_state = MonitoringState.MONITORING_STOPPED
            self._monitoring_detail = (
                "Monitoring stopped (tunnel disconnected)."
                if not self._monitoring_cleanup_warning
                else "Monitoring stopped with unconfirmed helper exit warning (see warning banner)."
            )
            self._tunnel_detail = sanitize_detail(
                result.detail or f"Disconnected — Tunnel '{target_name}' removed and cleanup verified."
            )
            self._reset_duration_clock()
            self._invalidate_public_ip_for_tunnel_transition("Tunnel disconnected — check again")
            self.append_log(f"[Disconnect] Cleanly disconnected '{target_name}'.")
            return

        if result.outcome == HelperOutcome.UAC_CANCELLED:
            # Restore prior authoritative evidence verbatim rather than inventing absence or clearing warnings.
            self._restore_evidence(previous_evidence)
            if mgr_warning:
                self._cleanup_warning = mgr_warning
            self._set_public_ip_pending_reason_if_transitioning(
                "Disconnect cancelled — check IP when ready"
            )
            self.append_log(
                "[Disconnect] Elevation cancelled by user; preserved previous state "
                f"({self._tunnel_state.value if self._tunnel_state else 'Unknown'})."
            )
            return

        # External tunnel not owned by MyTunnel (and no retained runtime file): safe to unlock profile controls.
        if result.outcome == HelperOutcome.NOT_OWNED and not result.runtime_file_retained:
            self._tunnel_state = ConnectionState.CONNECTION_FAILED
            self._active_tunnel_name = None
            self._service_state = result.service_state or "Unknown"
            # Preserve adapter inspection status strictly: only claim Verified when explicit bool True is carried.
            raw_adapter_checked = getattr(result, "adapter_checked", None)
            if raw_adapter_checked is True:
                self._adapter_checked = True
                self._adapter_present = bool(result.adapter_present)
            elif raw_adapter_checked is False:
                self._adapter_checked = False
                self._adapter_present = False
            else:
                self._adapter_checked = None
                self._adapter_present = False
            self._cleanup_warning = mgr_warning
            self._tunnel_detail = sanitize_detail(
                result.detail or f"Service '{target_name}' is not owned by MyTunnel and was left untouched."
            )
            self._set_public_ip_pending_reason_if_transitioning(
                "Disconnect skipped (not owned) — check IP when ready"
            )
            self.append_log(f"[Disconnect] Not owned by MyTunnel: {self._tunnel_detail}")
            return

        # Cleanup failure / service removal failure / unverified inspection: lock tunnel as unresolved
        self._tunnel_state = ConnectionState.CONNECTION_FAILED
        self._active_tunnel_name = self.wireguard_manager.active_tunnel_name or target_name
        self._service_state = result.service_state or "Unknown"
        detail_lower = (result.detail or "").lower()
        if "inconclusive" in detail_lower or "inspection" in detail_lower or (
            result.outcome == HelperOutcome.CLEANUP_FAILED and not result.adapter_present
        ):
            self._adapter_checked = False
            self._adapter_present = False
        else:
            self._adapter_checked = True
            self._adapter_present = bool(result.adapter_present)

        warn = mgr_warning or (
            f"Cleanup incomplete ({result.detail})"
            + (f" — retained: {result.retained_path}" if result.retained_path else "")
            if (result.runtime_file_retained or result.outcome in (
                HelperOutcome.CLEANUP_FAILED,
                HelperOutcome.SERVICE_REMOVE_FAILED,
                HelperOutcome.RUNTIME_DIR_UNSAFE,
            ))
            else None
        )
        self._cleanup_warning = sanitize_detail(warn) if warn else None
        self._tunnel_detail = sanitize_detail(result.detail or "Disconnect verification failed.")
        self._set_public_ip_pending_reason_if_transitioning(
            "Disconnect failed — check IP when ready"
        )
        self.append_log(f"[Disconnect] Failed ({result.outcome.value}): {self._tunnel_detail}")

    def _handle_worker_operation_failed(self, job_id: int, error_text: str) -> None:
        job = self._jobs.get(job_id)
        if job is not None:
            if job.get("settled"):
                return
            job["settled"] = True

        op_kind = str(job["kind"]) if job is not None else self._active_operation
        self._active_operation = None
        clean_msg = sanitize_detail(error_text or "Unexpected worker error.")
        self._tunnel_state = ConnectionState.CONNECTION_FAILED
        self._service_state = "Unknown"
        self._adapter_checked = False
        self._tunnel_detail = clean_msg
        self._set_public_ip_pending_reason_if_transitioning(
            "Disconnect failed — check IP when ready"
            if op_kind == "disconnect"
            else "Connection failed — check IP when ready"
        )
        self.append_log(f"[Worker Error] {clean_msg}")
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    @Slot(str)
    def _on_worker_operation_failed(self, error_text: str) -> None:
        job = self._find_job_by_sender(self.sender(), "worker")
        if job is not None:
            self._handle_worker_operation_failed(int(job["id"]), error_text)

    @Slot()
    def _on_worker_thread_started(self) -> None:
        job = self._find_job_by_sender(self.sender(), "thread")
        if job is not None:
            job["thread_started_seen"] = True
            if job.get("startup_unresolved"):
                job["startup_unresolved"] = False
                job["startup_checks"] = 0

    @Slot()
    def _on_worker_thread_finished(self) -> None:
        finished_thread = self.sender()
        job = self._find_job_by_sender(finished_thread, "thread")
        if job is None:
            return
        job["startup_unresolved"] = False
        job["finished_signaled"] = True
        self._finalize_job_if_stopped(int(job["id"]))

    def _finalize_job_if_stopped(self, job_id: int) -> bool:
        """Finalize and release job references ONLY once `thread.wait(50)` confirms termination."""
        job = self._jobs.get(job_id)
        if job is None:
            return True

        thread = job["thread"]
        if hasattr(thread, "wait"):
            stopped = bool(thread.wait(50))  # type: ignore[attr-defined]
        else:
            stopped = not (hasattr(thread, "isRunning") and bool(thread.isRunning()))  # type: ignore[attr-defined]

        if not stopped:
            # Keep job, QThread/worker references, and shutdown state intact; retry on GUI loop.
            if not self._cleanup_retry_timer.isActive():
                self._cleanup_retry_timer.start()
            return False

        if not job.get("settled"):
            job["settled"] = True
            self._active_operation = None
            if not self._shutting_down:
                self._tunnel_state = ConnectionState.CONNECTION_FAILED
                self._tunnel_detail = "Tunnel worker stopped without reporting a completion result."
                self._set_public_ip_pending_reason_if_transitioning(
                    "Disconnect failed — check IP when ready"
                    if str(job["kind"]) == "disconnect"
                    else "Connection failed — check IP when ready"
                )
                self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

        dispatcher = job.get("dispatcher")
        if isinstance(dispatcher, QObject):
            dispatcher.deleteLater()

        worker = job.get("worker")
        relay = job.get("relay")
        raw_tags = job.get("destroyed_tags")
        destroyed_tags = raw_tags if isinstance(raw_tags, set) else set()
        worker_destroyed = self._is_qobject_destroyed(worker, "worker", destroyed_tags)
        relay_destroyed = self._is_qobject_destroyed(relay, "relay", destroyed_tags)

        if worker_destroyed and relay_destroyed:
            if hasattr(thread, "deleteLater"):
                thread.deleteLater()  # type: ignore[attr-defined]
        else:
            # Never drop or cross-thread delete worker/relay (or their owning QThread)
            # if Qt destruction inside the owning thread was not confirmed.
            self._retained_qobjects.append(
                (
                    thread,
                    None if worker_destroyed else worker,
                    None if relay_destroyed else relay,
                )
            )
            self.append_log(
                "[Worker Cleanup] Thread stopped before Qt confirmed worker/relay destruction; "
                "retaining references safely without cross-thread deletion."
            )

        self._jobs.pop(job_id, None)
        if not self._shutting_down:
            self.start_monitoring_btn.setEnabled(self._can_start_monitoring())
        if (
            not self._jobs
            and not self._telemetry_jobs
            and not self._ip_check_jobs
            and self._pending_disconnect_tunnel is None
        ):
            self.all_operations_finished.emit()
        return True

    def _resolve_dead_startup_job(self, job_id: int) -> None:
        """Release a never-started job only after non-blocking `wait(0)` confirms inactive.

        Do not call `deleteLater()` on QObjects that were already moved to an unstarted
        `QThread`, because that thread has no event loop to process deferred deletes.
        Retain the thread and moved QObjects safely instead of cross-thread destroying them.
        """
        job = self._jobs.get(job_id)
        if job is None:
            return
        thread = job["thread"]
        worker = job.get("worker")
        relay = job.get("relay")
        worker_moved = bool(job.get("worker_moved"))
        relay_moved = bool(job.get("relay_moved"))
        raw_tags = job.get("destroyed_tags")
        destroyed_tags = raw_tags if isinstance(raw_tags, set) else set()
        op_kind = str(job["kind"])
        previous_evidence = job.get("previous_evidence")
        prev_ev = previous_evidence if isinstance(previous_evidence, dict) else self._capture_evidence()
        prev_snapshot = job.get("prev_snapshot")

        job["settled"] = True
        self._active_operation = None
        self._restore_evidence(prev_ev)

        err_msg = sanitize_detail(
            f"Background {op_kind} worker did not start and was confirmed inactive."
        )
        prev_detail = str(prev_ev.get("tunnel_detail") or "")
        combined_detail = sanitize_detail(
            f"{prev_detail} | {err_msg}" if prev_detail else err_msg
        )
        self._tunnel_detail = combined_detail
        self._set_public_ip_pending_reason_if_transitioning(
            "Disconnect failed — check IP when ready"
            if op_kind == "disconnect"
            else "Connection failed — check IP when ready"
        )

        dispatcher = job.get("dispatcher")
        if isinstance(dispatcher, QObject):
            dispatcher.deleteLater()

        worker_destroyed = self._is_qobject_destroyed(worker, "worker", destroyed_tags)
        relay_destroyed = self._is_qobject_destroyed(relay, "relay", destroyed_tags)
        retain_worker = worker_moved and not worker_destroyed
        retain_relay = relay_moved and not relay_destroyed

        if retain_worker or retain_relay:
            self._retained_qobjects.append(
                (
                    thread,
                    worker if retain_worker else None,
                    relay if retain_relay else None,
                )
            )
            if not worker_moved and isinstance(worker, QObject):
                worker.deleteLater()
            if not relay_moved and isinstance(relay, QObject):
                relay.deleteLater()
            self.append_log(
                f"[Worker Startup Error] {err_msg} "
                "Retaining unstarted thread and moved QObjects safely without cross-thread deletion."
            )
        else:
            if not worker_moved and isinstance(worker, QObject):
                worker.deleteLater()
            if not relay_moved and isinstance(relay, QObject):
                relay.deleteLater()
            if hasattr(thread, "deleteLater"):
                thread.deleteLater()  # type: ignore[attr-defined]
            self.append_log(f"[Worker Startup Error] {err_msg}")

        self._jobs.pop(job_id, None)
        if not self._shutting_down and isinstance(prev_snapshot, DashboardSnapshot):
            self.apply_snapshot(self._build_restored_snapshot(prev_snapshot, combined_detail))
        if (
            not self._jobs
            and not self._telemetry_jobs
            and not self._ip_check_jobs
            and self._pending_disconnect_tunnel is None
        ):
            self.all_operations_finished.emit()

    # --- Dedicated Telemetry Worker Lifecycle (Milestone 4, Step 3) ---------

    def _default_telemetry_worker_factory(self) -> TelemetrySessionWorker:
        return TelemetrySessionWorker(
            session_factory=lambda: TelemetryBridgeSession(
                expected_helper_sha256=self._expected_helper_sha256,
                expected_launcher_sha256=self._expected_launcher_sha256,
                expected_launcher_signer=self._expected_launcher_signer,
            ),
            poll_interval_ms=self.settings.auto_refresh_ms,
        )

    def start_monitoring(self) -> bool:
        """Explicitly start one persistent read-only telemetry session on its own QThread."""
        if not self._can_start_monitoring():
            return False
        target_name = str(self._active_tunnel_name)

        worker: object | None = None
        relay: object | None = None
        dispatcher: TelemetrySignalDispatcher | None = None
        thread: QThread | None = None
        job_id: int | None = None
        job: dict[str, object] | None = None
        destroyed_tags: set[str] = set()
        worker_moved = False
        relay_moved = False

        prev_mon_state = self._monitoring_state
        prev_mon_detail = self._monitoring_detail
        prev_mon_cleanup_warn = self._monitoring_cleanup_warning

        # Phase 1: Pre-start setup on GUI thread.
        try:
            worker = (
                self._telemetry_worker_factory()
                if self._telemetry_worker_factory is not None
                else self._default_telemetry_worker_factory()
            )
            if isinstance(worker, QObject):
                worker.setParent(None)
            thread = QThread()
            relay = _WorkerTaskRelay(lambda w=worker, n=target_name: w.start_session(n))  # type: ignore[union-attr]

            job_id = self._next_telemetry_job_id
            self._next_telemetry_job_id += 1
            dispatcher = TelemetrySignalDispatcher(self, job_id)

            worker.monitoring_state_changed.connect(  # type: ignore[attr-defined]
                dispatcher.on_monitoring_state_changed,
                Qt.ConnectionType.QueuedConnection,
            )
            worker.metrics_updated.connect(  # type: ignore[attr-defined]
                dispatcher.on_metrics_updated,
                Qt.ConnectionType.QueuedConnection,
            )
            worker.poll_warning.connect(  # type: ignore[attr-defined]
                dispatcher.on_poll_warning,
                Qt.ConnectionType.QueuedConnection,
            )
            worker.session_stopped.connect(  # type: ignore[attr-defined]
                dispatcher.on_session_stopped,
                Qt.ConnectionType.QueuedConnection,
            )
            dispatcher.stop_requested.connect(
                worker.on_stop_requested,  # type: ignore[attr-defined]
                Qt.ConnectionType.QueuedConnection,
            )
            dispatcher.poll_interval_changed.connect(
                worker.on_poll_interval_changed,  # type: ignore[attr-defined]
                Qt.ConnectionType.QueuedConnection,
            )

            if isinstance(worker, QObject):
                worker.destroyed.connect(
                    lambda: destroyed_tags.add("worker"),
                    Qt.ConnectionType.DirectConnection,
                )
            if isinstance(relay, QObject):
                relay.destroyed.connect(
                    lambda: destroyed_tags.add("relay"),
                    Qt.ConnectionType.DirectConnection,
                )

            thread.started.connect(self._on_telemetry_thread_started)
            thread.started.connect(relay.execute)
            # Only worker_finished quits the thread (relay.execute returns while QTimer polls!).
            if isinstance(worker, QObject):
                worker.worker_finished.connect(worker.deleteLater, Qt.ConnectionType.DirectConnection)  # type: ignore[attr-defined]
                thread.finished.connect(worker.deleteLater, Qt.ConnectionType.DirectConnection)
            if isinstance(relay, QObject):
                worker.worker_finished.connect(relay.deleteLater, Qt.ConnectionType.DirectConnection)  # type: ignore[attr-defined]
                thread.finished.connect(relay.deleteLater, Qt.ConnectionType.DirectConnection)
            worker.worker_finished.connect(thread.quit)  # type: ignore[attr-defined]
            thread.finished.connect(self._on_telemetry_thread_finished)

            job = {
                "id": job_id,
                "target": target_name,
                "thread": thread,
                "worker": worker,
                "relay": relay,
                "dispatcher": dispatcher,
                "worker_moved": False,
                "relay_moved": False,
                "destroyed_tags": destroyed_tags,
                "stopped_seen": False,
                "finished_signaled": False,
                "thread_started_seen": False,
                "startup_unresolved": False,
                "startup_checks": 0,
                "prev_mon_state": prev_mon_state,
                "prev_mon_detail": prev_mon_detail,
            }
            self._telemetry_jobs[job_id] = job
            self._telemetry_stop_requested = False
            self._monitoring_poll_warning = ""
            self._monitoring_cleanup_warning = None
            self._monitoring_state = MonitoringState.MONITORING_STARTING
            self._monitoring_detail = sanitize_detail(
                f"Starting live read-only telemetry for '{target_name}' (awaiting UAC / helper session)…"
            )
            self.append_log(f"[Telemetry] Starting monitoring worker for '{target_name}'.")
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

            relay.moveToThread(thread)
            relay_moved = True
            job["relay_moved"] = True
            if isinstance(worker, QObject):
                worker.moveToThread(thread)
                worker_moved = True
                job["worker_moved"] = True
        except Exception as exc:
            if job_id is not None:
                self._telemetry_jobs.pop(job_id, None)
            self._telemetry_stop_requested = False
            self._monitoring_state = MonitoringState.MONITORING_FAILED
            self._monitoring_cleanup_warning = prev_mon_cleanup_warn
            err_msg = sanitize_detail(f"Unable to start telemetry worker ({type(exc).__name__}).")
            self._monitoring_detail = err_msg

            if isinstance(dispatcher, QObject):
                try:
                    dispatcher.blockSignals(True)
                    dispatcher.deleteLater()
                except Exception:
                    pass
            if worker_moved or relay_moved:
                retained_worker = worker if (worker_moved and isinstance(worker, QObject)) else None
                retained_relay = relay if (relay_moved and isinstance(relay, QObject)) else None
                if thread is not None:
                    self._retained_qobjects.append((thread, retained_worker, retained_relay))
                if not worker_moved and isinstance(worker, QObject):
                    worker.deleteLater()
                if not relay_moved and isinstance(relay, QObject):
                    relay.deleteLater()
            else:
                for obj in (worker, relay, thread):
                    if isinstance(obj, QObject):
                        obj.deleteLater()

            self.append_log(f"[Telemetry Error] {err_msg}")
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
            return False

        # Phase 2: thread.start() boundary — never enter pre-start disposal once attempted.
        assert thread is not None and job is not None
        start_exc: Exception | None = None
        try:
            thread.start()
        except Exception as exc:
            start_exc = exc

        running_now = False
        finished_now = False
        try:
            running_now = bool(hasattr(thread, "isRunning") and thread.isRunning())
        except Exception:
            running_now = False
        try:
            finished_now = bool(hasattr(thread, "isFinished") and thread.isFinished())
        except Exception:
            finished_now = False

        if start_exc is not None or (not running_now and not finished_now):
            job["startup_unresolved"] = True
            job["startup_checks"] = 0
            err_msg = sanitize_detail(
                f"Telemetry worker start raised {type(start_exc).__name__}; retaining thread safely."
                if start_exc is not None
                else "Telemetry worker startup not yet confirmed running; retaining thread safely."
            )
            self._monitoring_detail = err_msg
            self.monitoring_detail_label.setText(err_msg)
            self.append_log(f"[Telemetry Startup] {err_msg}")
            if not self._cleanup_retry_timer.isActive():
                self._cleanup_retry_timer.start()
            return False

        return True

    def _request_stop_active_telemetry(self, *, reason: str) -> bool:
        if not self._telemetry_jobs:
            return False
        self._telemetry_stop_requested = True
        for job in list(self._telemetry_jobs.values()):
            worker = job.get("worker")
            dispatcher = job.get("dispatcher")
            if worker is not None and hasattr(worker, "request_stop"):
                try:
                    worker.request_stop(reason)  # type: ignore[attr-defined]
                except Exception:
                    pass
            if isinstance(dispatcher, TelemetrySignalDispatcher):
                try:
                    dispatcher.stop_requested.emit(reason)
                except Exception:
                    pass
        return True

    def stop_monitoring(self, *, reason: str = "user_stopped") -> bool:
        """Asynchronously request telemetry session shutdown without blocking the GUI."""
        if not self._telemetry_jobs:
            return False
        if not self._request_stop_active_telemetry(reason=reason):
            return False
        self._monitoring_detail = sanitize_detail(
            "Stopping live monitoring and verifying helper exit…"
        )
        self.append_log(f"[Telemetry] Stop requested ({reason}).")
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        return True

    def _find_telemetry_job_by_sender(self, sender_obj: object, key: str) -> dict[str, object] | None:
        if sender_obj is not None:
            for job in self._telemetry_jobs.values():
                if job.get(key) is sender_obj:
                    return job
        if len(self._telemetry_jobs) == 1:
            return next(iter(self._telemetry_jobs.values()))
        return None

    def _handle_telemetry_state_changed(self, job_id: int, state_value: str, detail: str) -> None:
        if job_id not in self._telemetry_jobs:
            return
        try:
            new_state = MonitoringState(state_value)
        except ValueError:
            new_state = MonitoringState.MONITORING_FAILED
        self._monitoring_state = new_state
        self._monitoring_detail = sanitize_detail(detail)
        if new_state in (MonitoringState.MONITORING_STOPPED, MonitoringState.MONITORING_FAILED):
            if self._tunnel_state == ConnectionState.HANDSHAKE_ESTABLISHED:
                self._tunnel_state = ConnectionState.TUNNEL_ACTIVE
                self._tunnel_detail = sanitize_detail(
                    f"Tunnel Active — Service RUNNING and Wintun adapter present for "
                    f"'{self._active_tunnel_name or ''}' (live monitoring no longer active)."
                )
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    def _handle_telemetry_metrics_updated(self, job_id: int, metrics: object) -> None:
        if job_id not in self._telemetry_jobs or not isinstance(metrics, TelemetryDisplayMetrics):
            return
        if (
            not self._active_tunnel_name
            or metrics.tunnel_name != self._active_tunnel_name
            or self._tunnel_state not in (ConnectionState.TUNNEL_ACTIVE, ConnectionState.HANDSHAKE_ESTABLISHED)
        ):
            return
        self._last_telemetry_metrics = metrics
        self._monitoring_poll_warning = ""
        if (
            metrics.handshake_recent
            and self._service_state == "RUNNING"
            and self._adapter_checked is True
            and self._adapter_present is True
        ):
            self._tunnel_state = ConnectionState.HANDSHAKE_ESTABLISHED
            self._tunnel_detail = sanitize_detail(
                f"Handshake Established — Recent WireGuard handshake within {HANDSHAKE_FRESHNESS_SECONDS}s "
                f"for '{metrics.tunnel_name}' (freshness heuristic, not proof of Internet reachability)."
            )
        else:
            self._tunnel_state = ConnectionState.TUNNEL_ACTIVE
            self._tunnel_detail = sanitize_detail(
                f"Tunnel Active — Service RUNNING and Wintun adapter present for '{metrics.tunnel_name}' "
                "(No recent handshake)."
            )
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    def _handle_telemetry_poll_warning(self, job_id: int, warning: str) -> None:
        if job_id not in self._telemetry_jobs:
            return
        clean = sanitize_detail(warning)
        self._monitoring_poll_warning = clean
        self.append_log(f"[Telemetry Warning] {clean}")
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    def _handle_telemetry_session_stopped(self, job_id: int, summary: object) -> None:
        job = self._telemetry_jobs.get(job_id)
        if job is None or job.get("stopped_seen"):
            return
        job["stopped_seen"] = True

        if not isinstance(summary, TelemetryStopSummary):
            self._monitoring_state = MonitoringState.MONITORING_FAILED
            self._monitoring_detail = "Telemetry worker stopped with invalid summary."
            self.append_log(f"[Telemetry Error] {self._monitoring_detail}")
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
            return

        self._monitoring_state = (
            MonitoringState.MONITORING_FAILED if summary.failed else MonitoringState.MONITORING_STOPPED
        )
        self._monitoring_detail = sanitize_detail(summary.detail)
        if not summary.helper_exit_confirmed:
            warn = sanitize_detail(
                summary.warning
                or "Telemetry helper exit was not confirmed (WireGuard tunnel left untouched)."
            )
            self._monitoring_cleanup_warning = warn
            self.append_log(f"[Telemetry Cleanup Warning] {warn}")
        else:
            self._monitoring_cleanup_warning = None

        if self._tunnel_state == ConnectionState.HANDSHAKE_ESTABLISHED:
            self._tunnel_state = ConnectionState.TUNNEL_ACTIVE
            self._tunnel_detail = sanitize_detail(
                f"Tunnel Active — Service RUNNING and Wintun adapter present for "
                f"'{self._active_tunnel_name or ''}' (live monitoring stopped)."
            )
        self.append_log(f"[Telemetry] Session ended ({summary.reason}): {self._monitoring_detail}")
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    @Slot()
    def _on_telemetry_thread_started(self) -> None:
        job = self._find_telemetry_job_by_sender(self.sender(), "thread")
        if job is not None:
            job["thread_started_seen"] = True
            if job.get("startup_unresolved"):
                job["startup_unresolved"] = False
                job["startup_checks"] = 0

    @Slot()
    def _on_telemetry_thread_finished(self) -> None:
        job = self._find_telemetry_job_by_sender(self.sender(), "thread")
        if job is None:
            return
        job["startup_unresolved"] = False
        job["finished_signaled"] = True
        self._finalize_telemetry_job_if_stopped(int(job["id"]))

    def _finalize_telemetry_job_if_stopped(self, job_id: int) -> bool:
        job = self._telemetry_jobs.get(job_id)
        if job is None:
            return True

        thread = job["thread"]
        if hasattr(thread, "wait"):
            stopped = bool(thread.wait(50))  # type: ignore[attr-defined]
        else:
            stopped = not (hasattr(thread, "isRunning") and bool(thread.isRunning()))  # type: ignore[attr-defined]

        if not stopped:
            if not self._cleanup_retry_timer.isActive():
                self._cleanup_retry_timer.start()
            return False

        if not job.get("stopped_seen"):
            job["stopped_seen"] = True
            self._monitoring_state = MonitoringState.MONITORING_FAILED
            self._monitoring_cleanup_warning = (
                self._monitoring_cleanup_warning
                or "Telemetry worker exited without reporting helper cleanup confirmation."
            )
            self._monitoring_detail = "Telemetry worker stopped unexpectedly (tunnel left untouched)."
            if self._tunnel_state == ConnectionState.HANDSHAKE_ESTABLISHED:
                self._tunnel_state = ConnectionState.TUNNEL_ACTIVE
            self.append_log(f"[Telemetry Cleanup Warning] {self._monitoring_cleanup_warning}")

        dispatcher = job.get("dispatcher")
        if isinstance(dispatcher, QObject):
            dispatcher.deleteLater()

        worker = job.get("worker")
        relay = job.get("relay")
        raw_tags = job.get("destroyed_tags")
        destroyed_tags = raw_tags if isinstance(raw_tags, set) else set()
        worker_destroyed = self._is_qobject_destroyed(worker, "worker", destroyed_tags)
        relay_destroyed = self._is_qobject_destroyed(relay, "relay", destroyed_tags)

        if worker_destroyed and relay_destroyed:
            if hasattr(thread, "deleteLater"):
                thread.deleteLater()  # type: ignore[attr-defined]
        else:
            self._retained_qobjects.append(
                (
                    thread,
                    None if worker_destroyed else worker,
                    None if relay_destroyed else relay,
                )
            )
            self.append_log(
                "[Telemetry Cleanup] Thread stopped before Qt confirmed worker/relay destruction; "
                "retaining references safely without cross-thread deletion."
            )

        self._telemetry_jobs.pop(job_id, None)
        if not self._telemetry_jobs:
            self._telemetry_stop_requested = False

        # If a Disconnect was waiting for telemetry shutdown, start it ONLY now (never concurrently!).
        if self._pending_disconnect_tunnel is not None and not self._telemetry_jobs:
            pending_tunnel = self._pending_disconnect_tunnel
            self._pending_disconnect_tunnel = None
            if not self._shutting_down:
                self.append_log(
                    f"[Disconnect] Telemetry shutdown finished; proceeding to disconnect '{pending_tunnel}'."
                )
                self._start_worker_operation("disconnect", pending_tunnel)

        if not self._shutting_down:
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        if (
            not self._jobs
            and not self._telemetry_jobs
            and not self._ip_check_jobs
            and self._pending_disconnect_tunnel is None
        ):
            self.all_operations_finished.emit()
        return True

    def _resolve_dead_telemetry_startup_job(self, job_id: int) -> None:
        job = self._telemetry_jobs.get(job_id)
        if job is None:
            return
        thread = job["thread"]
        worker = job.get("worker")
        relay = job.get("relay")
        worker_moved = bool(job.get("worker_moved"))
        relay_moved = bool(job.get("relay_moved"))
        raw_tags = job.get("destroyed_tags")
        destroyed_tags = raw_tags if isinstance(raw_tags, set) else set()

        job["stopped_seen"] = True
        self._telemetry_stop_requested = False
        self._monitoring_state = MonitoringState.MONITORING_FAILED
        self._monitoring_detail = "Telemetry worker did not start and was confirmed inactive."

        dispatcher = job.get("dispatcher")
        if isinstance(dispatcher, QObject):
            dispatcher.deleteLater()

        worker_destroyed = self._is_qobject_destroyed(worker, "worker", destroyed_tags)
        relay_destroyed = self._is_qobject_destroyed(relay, "relay", destroyed_tags)
        retain_worker = worker_moved and not worker_destroyed
        retain_relay = relay_moved and not relay_destroyed

        if retain_worker or retain_relay:
            self._retained_qobjects.append(
                (thread, worker if retain_worker else None, relay if retain_relay else None)
            )
            if not worker_moved and isinstance(worker, QObject):
                worker.deleteLater()
            if not relay_moved and isinstance(relay, QObject):
                relay.deleteLater()
            self.append_log(
                f"[Telemetry Startup Error] {self._monitoring_detail} "
                "Retaining unstarted thread and moved QObjects safely."
            )
        else:
            if not worker_moved and isinstance(worker, QObject):
                worker.deleteLater()
            if not relay_moved and isinstance(relay, QObject):
                relay.deleteLater()
            if hasattr(thread, "deleteLater"):
                thread.deleteLater()  # type: ignore[attr-defined]
            self.append_log(f"[Telemetry Startup Error] {self._monitoring_detail}")

        self._telemetry_jobs.pop(job_id, None)
        if self._pending_disconnect_tunnel is not None and not self._telemetry_jobs:
            pending_tunnel = self._pending_disconnect_tunnel
            self._pending_disconnect_tunnel = None
            if not self._shutting_down:
                self._start_worker_operation("disconnect", pending_tunnel)
        if not self._shutting_down:
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        if (
            not self._jobs
            and not self._telemetry_jobs
            and not self._ip_check_jobs
            and self._pending_disconnect_tunnel is None
        ):
            self.all_operations_finished.emit()

    @Slot()
    def _on_cleanup_retry_timeout(self) -> None:
        need_retry = False
        for job_id, job in list(self._jobs.items()):
            if job.get("finished_signaled"):
                if not self._finalize_job_if_stopped(job_id):
                    need_retry = True
                continue
            if not job.get("startup_unresolved"):
                continue

            thread = job["thread"]
            try:
                is_running = bool(hasattr(thread, "isRunning") and thread.isRunning())  # type: ignore[attr-defined]
            except Exception:
                is_running = False
            if job.get("thread_started_seen") or is_running:
                job["startup_unresolved"] = False
                job["startup_checks"] = 0
                continue

            try:
                is_finished = bool(hasattr(thread, "isFinished") and thread.isFinished())  # type: ignore[attr-defined]
            except Exception:
                is_finished = False
            if is_finished:
                job["startup_unresolved"] = False
                job["finished_signaled"] = True
                if not self._finalize_job_if_stopped(job_id):
                    need_retry = True
                continue

            checks = int(job.get("startup_checks", 0)) + 1
            job["startup_checks"] = checks
            if checks >= self.MAX_STARTUP_UNRESOLVED_CHECKS:
                try:
                    stopped = bool(thread.wait(0)) if hasattr(thread, "wait") else False  # type: ignore[attr-defined]
                    still_running = bool(hasattr(thread, "isRunning") and thread.isRunning())  # type: ignore[attr-defined]
                except Exception:
                    stopped = False
                    still_running = True
                if stopped and not still_running and not job.get("thread_started_seen"):
                    self._resolve_dead_startup_job(job_id)
                    continue
            need_retry = True

        for job_id, job in list(self._telemetry_jobs.items()):
            if job.get("finished_signaled"):
                if not self._finalize_telemetry_job_if_stopped(job_id):
                    need_retry = True
                continue
            if not job.get("startup_unresolved"):
                continue

            thread = job["thread"]
            try:
                is_running = bool(hasattr(thread, "isRunning") and thread.isRunning())  # type: ignore[attr-defined]
            except Exception:
                is_running = False
            if job.get("thread_started_seen") or is_running:
                job["startup_unresolved"] = False
                job["startup_checks"] = 0
                continue

            try:
                is_finished = bool(hasattr(thread, "isFinished") and thread.isFinished())  # type: ignore[attr-defined]
            except Exception:
                is_finished = False
            if is_finished:
                job["startup_unresolved"] = False
                job["finished_signaled"] = True
                if not self._finalize_telemetry_job_if_stopped(job_id):
                    need_retry = True
                continue

            checks = int(job.get("startup_checks", 0)) + 1
            job["startup_checks"] = checks
            if checks >= self.MAX_STARTUP_UNRESOLVED_CHECKS:
                try:
                    stopped = bool(thread.wait(0)) if hasattr(thread, "wait") else False  # type: ignore[attr-defined]
                    still_running = bool(hasattr(thread, "isRunning") and thread.isRunning())  # type: ignore[attr-defined]
                except Exception:
                    stopped = False
                    still_running = True
                if stopped and not still_running and not job.get("thread_started_seen"):
                    self._resolve_dead_telemetry_startup_job(job_id)
                    continue
            need_retry = True

        for job_id, job in list(self._ip_check_jobs.items()):
            if job.get("finished_signaled"):
                if not self._finalize_ip_check_job_if_stopped(job_id):
                    need_retry = True
                continue
            if not job.get("startup_unresolved"):
                continue

            thread = job["thread"]
            try:
                is_running = bool(hasattr(thread, "isRunning") and thread.isRunning())  # type: ignore[attr-defined]
            except Exception:
                is_running = False
            if job.get("thread_started_seen") or is_running:
                job["startup_unresolved"] = False
                job["startup_checks"] = 0
                continue

            try:
                is_finished = bool(hasattr(thread, "isFinished") and thread.isFinished())  # type: ignore[attr-defined]
            except Exception:
                is_finished = False
            if is_finished:
                job["startup_unresolved"] = False
                job["finished_signaled"] = True
                if not self._finalize_ip_check_job_if_stopped(job_id):
                    need_retry = True
                continue

            checks = int(job.get("startup_checks", 0)) + 1
            job["startup_checks"] = checks
            if checks >= self.MAX_STARTUP_UNRESOLVED_CHECKS:
                try:
                    stopped = bool(thread.wait(0)) if hasattr(thread, "wait") else False  # type: ignore[attr-defined]
                    still_running = bool(hasattr(thread, "isRunning") and thread.isRunning())  # type: ignore[attr-defined]
                except Exception:
                    stopped = False
                    still_running = True
                if stopped and not still_running and not job.get("thread_started_seen"):
                    self._resolve_dead_ip_check_startup_job(job_id)
                    continue
            need_retry = True

        if need_retry and not self._cleanup_retry_timer.isActive():
            self._cleanup_retry_timer.start()

    # --- UI Action Slots ----------------------------------------------------

    def _on_connect_clicked(self) -> None:
        if self._is_busy():
            return

        if self._snapshot.is_dev_preview:
            if self._snapshot.state in (ConnectionState.TUNNEL_ACTIVE, ConnectionState.CONNECTED):
                if self.settings.confirm_before_disconnect:
                    reply = QMessageBox.question(
                        self,
                        "Disconnect Sample Preview",
                        "Toggle sample preview tunnel to Disconnected?",
                    )
                    if reply != QMessageBox.StandardButton.Yes:
                        return
                self._snapshot.state = ConnectionState.DISCONNECTED
                self._snapshot.status_detail = "DEVELOPMENT PREVIEW ONLY — Sample tunnel paused."
                self._preview_tick_timer.stop()
            else:
                self._snapshot.state = ConnectionState.TUNNEL_ACTIVE
                self._snapshot.status_detail = "DEVELOPMENT PREVIEW ONLY — No real WireGuard tunnel is running."
                self._preview_tick_timer.start()
            self.apply_snapshot(self._snapshot)
            return

        installation = self.wireguard_manager.detect_installation()
        if not installation.installed:
            self._tunnel_state = ConnectionState.WIREGUARD_MISSING
            self._tunnel_detail = installation.detail
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
            QMessageBox.warning(
                self,
                "WireGuard Not Installed",
                "WireGuard for Windows was not found on this computer.\n\n"
                "Install the official WireGuard client from https://www.wireguard.com/install/ "
                "and click 'Re-Scan System' in Diagnostics.",
            )
            return

        # Disconnect if tunnel is currently active or failed teardown still holds an active tunnel
        should_disconnect = self._snapshot.state in (
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.HANDSHAKE_ESTABLISHED,
        ) or (
            self._snapshot.state == ConnectionState.CONNECTION_FAILED
            and bool(self._active_tunnel_name or self._snapshot.active_tunnel_name)
        )
        if should_disconnect:
            target_tunnel = (
                self._active_tunnel_name
                or self._snapshot.active_tunnel_name
                or self.wireguard_manager.active_tunnel_name
                or (self._snapshot.active_profile.name if self._snapshot.active_profile else None)
            )
            if not target_tunnel:
                QMessageBox.warning(self, "No Active Tunnel", "No active tunnel name is available to disconnect.")
                return
            if self.settings.confirm_before_disconnect:
                reply = QMessageBox.question(
                    self,
                    "Disconnect VPN Tunnel?",
                    f"Disconnect active WireGuard tunnel '{target_tunnel}' and remove runtime service?",
                )
                if reply != QMessageBox.StandardButton.Yes:
                    return
            # Coordinate telemetry shutdown asynchronously BEFORE starting WireGuard Disconnect.
            if self._telemetry_jobs:
                self._pending_disconnect_tunnel = target_tunnel
                self._invalidate_public_ip_for_tunnel_transition(
                    self._DISCONNECTING_IP_REASON
                )
                self.append_log(
                    f"[Disconnect] Stopping live monitoring before disconnecting '{target_tunnel}'."
                )
                self.stop_monitoring(reason="disconnect")
                return
            self._start_worker_operation("disconnect", target_tunnel)
            return

        # Otherwise start Connect for selected profile
        profile = self._snapshot.active_profile
        if profile is None:
            QMessageBox.information(
                self,
                "No Profile Selected",
                "Please import and select a valid WireGuard (.conf) profile under Profiles before connecting.",
            )
            return

        self._start_worker_operation("connect", profile.name)

    def _on_start_monitoring_clicked(self) -> None:
        self.start_monitoring()

    def _on_stop_monitoring_clicked(self) -> None:
        self.stop_monitoring(reason="user_stopped")

    def _find_ip_check_job_by_sender(self, sender: object, key: str) -> dict[str, object] | None:
        if sender is not None:
            for job in self._ip_check_jobs.values():
                if job.get(key) is sender:
                    return job
        return None

    def _on_check_ip_clicked(self) -> None:
        if self._shutting_down:
            return
        if self._snapshot.is_dev_preview:
            self.append_log("[Dev Preview] Sample Public IP refreshed (203.0.113.42 SAMPLE).")
            return
        if self._ip_check_jobs:
            return

        service_name = self._network_info_service.service_name
        reply = QMessageBox.question(
            self,
            "Public IP Check",
            f"Run a single on-demand HTTPS lookup to {service_name}?\n\n"
            f"• {service_name} will see your current public IP address.\n"
            "• This checks only one outbound connection and is NOT a complete "
            "DNS or IPv4/IPv6 leak check.\n"
            "• MyTunnel does not log or save the returned IP address.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._start_public_ip_check()

    def _start_public_ip_check(self) -> None:
        if self._shutting_down or self._ip_check_jobs:
            return

        job_id = self._next_ip_check_job_id
        self._next_ip_check_job_id += 1
        service = self._network_info_service
        tunnel_generation = self._tunnel_state_generation

        thread: QThread | None = None
        worker: _PublicIpWorker | None = None
        relay: _WorkerTaskRelay | None = None
        dispatcher: _PublicIpSignalDispatcher | None = None
        destroyed_tags: set[str] = set()
        worker_moved = False
        relay_moved = False
        job: dict[str, object] | None = None

        try:
            thread = QThread(self)
            worker = _PublicIpWorker(service, timeout_seconds=5.0)
            relay = _WorkerTaskRelay(worker.run)
            dispatcher = _PublicIpSignalDispatcher(self, job_id)

            worker.moveToThread(thread)
            worker_moved = True
            relay.moveToThread(thread)
            relay_moved = True

            worker.destroyed.connect(lambda _obj=None, s=destroyed_tags: s.add("worker"))
            relay.destroyed.connect(lambda _obj=None, s=destroyed_tags: s.add("relay"))
            worker.lookup_finished.connect(
                dispatcher.on_lookup_finished,
                Qt.ConnectionType.QueuedConnection,
            )
            worker.lookup_failed.connect(
                dispatcher.on_lookup_failed,
                Qt.ConnectionType.QueuedConnection,
            )
            thread.started.connect(relay.execute)
            relay.completed.connect(worker.deleteLater)
            relay.completed.connect(relay.deleteLater)
            relay.completed.connect(thread.quit)

            job = {
                "id": job_id,
                "tunnel_generation": tunnel_generation,
                "thread": thread,
                "worker": worker,
                "relay": relay,
                "dispatcher": dispatcher,
                "destroyed_tags": destroyed_tags,
                "worker_moved": worker_moved,
                "relay_moved": relay_moved,
                "settled": False,
                "finished_signaled": False,
                "thread_started_seen": False,
                "startup_unresolved": False,
                "startup_checks": 0,
            }
            self._ip_check_jobs[job_id] = job
            thread.started.connect(self._on_ip_check_thread_started)
            thread.finished.connect(self._on_ip_check_thread_finished)
        except Exception as exc:
            self._ip_check_jobs.pop(job_id, None)
            if isinstance(dispatcher, QObject):
                dispatcher.deleteLater()
            if worker_moved or relay_moved:
                self._retained_qobjects.append(
                    (
                        thread,
                        worker if worker_moved else None,
                        relay if relay_moved else None,
                    )
                )
            else:
                if isinstance(worker, QObject):
                    worker.deleteLater()
                if isinstance(relay, QObject):
                    relay.deleteLater()
                if isinstance(thread, QObject):
                    thread.deleteLater()
            err_msg = sanitize_detail(f"Failed starting Public IP Check ({type(exc).__name__}).")
            self._ip_check_diag_status = "FAIL"
            self._ip_check_diag_detail = err_msg
            self._public_ip_info = PublicIPInfo(
                ip_address="Check failed",
                isp_or_org=err_msg,
                location="--",
                checked_at="--",
            )
            self.append_log(f"[Public IP Check] {err_msg}")
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
            return

        self._public_ip_info = PublicIPInfo(
            ip_address="Checking…",
            isp_or_org=sanitize_detail(f"Requesting {service.service_name}…"),
            location="--",
            checked_at="--",
        )
        self._ip_check_diag_status = "PENDING"
        self._ip_check_diag_detail = (
            f"Checking via {service.service_name} (single HTTPS lookup; "
            "not a complete DNS or IPv4/IPv6 leak check)."
        )
        self.append_log(
            f"[Public IP Check] Requesting single HTTPS lookup from {service.service_name}…"
        )
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

        start_error: Exception | None = None
        try:
            thread.start()
        except Exception as exc:
            start_error = exc

        if start_error is not None and job is not None:
            try:
                is_running = bool(thread.isRunning())
            except Exception:
                is_running = True
            if is_running or job.get("thread_started_seen"):
                return
            job["startup_unresolved"] = True
            job["startup_checks"] = 0
            if not self._cleanup_retry_timer.isActive():
                self._cleanup_retry_timer.start()
            err_msg = sanitize_detail(
                f"Public IP Check thread start reported an error ({type(start_error).__name__}); "
                "verifying inactive state before cleanup."
            )
            self.append_log(f"[Public IP Check] {err_msg}")

    def _handle_ip_check_finished(self, job_id: int, info: object) -> None:
        job = self._ip_check_jobs.get(job_id)
        if job is None or job.get("settled"):
            return
        job["settled"] = True
        if self._shutting_down:
            return
        if int(job.get("tunnel_generation", -1)) != self._tunnel_state_generation:
            self.append_log(
                "[Public IP Check] Discarded stale lookup result because tunnel state changed (IP not logged)."
            )
            return

        if not isinstance(info, PublicIPInfo):
            self._handle_ip_check_failed_body("Public IP Check returned an invalid result.")
            return

        try:
            canonical_ip, ip_family = validate_global_public_ip(info.ip_address)
        except NetworkLookupError as exc:
            self._handle_ip_check_failed_body(str(exc))
            return

        validated_info = PublicIPInfo(
            ip_address=canonical_ip,
            isp_or_org=sanitize_detail(info.isp_or_org or f"Via {self._network_info_service.service_name} ({ip_family})"),
            location=sanitize_detail(info.location),
            checked_at=sanitize_detail(info.checked_at),
            is_sample=False,
        )
        self._public_ip_info = validated_info
        self._ip_check_diag_status = "PASS"
        self._ip_check_diag_detail = sanitize_detail(
            f"Completed via {self._network_info_service.service_name} at {validated_info.checked_at} "
            "(single HTTPS lookup; not a complete DNS or IPv4/IPv6 leak check; IP not logged)."
        )
        # Never log or persist the returned IP address.
        self.append_log(
            f"[Public IP Check] Lookup completed via {self._network_info_service.service_name} "
            f"at {validated_info.checked_at} (IP not logged)."
        )
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    def _handle_ip_check_failed_body(self, error_text: str) -> None:
        clean = sanitize_detail(error_text or "Public IP Check failed.")
        self._public_ip_info = PublicIPInfo(
            ip_address="Check failed",
            isp_or_org=clean,
            location="--",
            checked_at="--",
        )
        self._ip_check_diag_status = "FAIL"
        self._ip_check_diag_detail = sanitize_detail(
            f"{clean} (single HTTPS lookup; not a complete DNS or IPv4/IPv6 leak check)."
        )
        self.append_log(f"[Public IP Check] Failed: {clean}")
        self.refresh_live_state(log_detection=False, probe_tunnel_status=False)

    def _handle_ip_check_failed(self, job_id: int, error_text: str) -> None:
        job = self._ip_check_jobs.get(job_id)
        if job is None or job.get("settled"):
            return
        job["settled"] = True
        if self._shutting_down:
            return
        if int(job.get("tunnel_generation", -1)) != self._tunnel_state_generation:
            self.append_log(
                "[Public IP Check] Discarded stale lookup error because tunnel state changed."
            )
            return
        self._handle_ip_check_failed_body(error_text)

    @Slot()
    def _on_ip_check_thread_started(self) -> None:
        job = self._find_ip_check_job_by_sender(self.sender(), "thread")
        if job is not None:
            job["thread_started_seen"] = True
            if job.get("startup_unresolved"):
                job["startup_unresolved"] = False
                job["startup_checks"] = 0

    @Slot()
    def _on_ip_check_thread_finished(self) -> None:
        job = self._find_ip_check_job_by_sender(self.sender(), "thread")
        if job is None:
            return
        job["startup_unresolved"] = False
        job["finished_signaled"] = True
        self._finalize_ip_check_job_if_stopped(int(job["id"]))

    def _finalize_ip_check_job_if_stopped(self, job_id: int) -> bool:
        job = self._ip_check_jobs.get(job_id)
        if job is None:
            return True

        thread = job["thread"]
        if hasattr(thread, "wait"):
            stopped = bool(thread.wait(50))  # type: ignore[attr-defined]
        else:
            stopped = not (hasattr(thread, "isRunning") and bool(thread.isRunning()))  # type: ignore[attr-defined]

        if not stopped:
            if not self._cleanup_retry_timer.isActive():
                self._cleanup_retry_timer.start()
            return False

        if not job.get("settled"):
            job["settled"] = True
            if (
                not self._shutting_down
                and int(job.get("tunnel_generation", -1)) == self._tunnel_state_generation
            ):
                self._handle_ip_check_failed_body(
                    "Public IP Check stopped without returning a result."
                )

        dispatcher = job.get("dispatcher")
        if isinstance(dispatcher, QObject):
            dispatcher.deleteLater()

        worker = job.get("worker")
        relay = job.get("relay")
        raw_tags = job.get("destroyed_tags")
        destroyed_tags = raw_tags if isinstance(raw_tags, set) else set()
        worker_destroyed = self._is_qobject_destroyed(worker, "worker", destroyed_tags)
        relay_destroyed = self._is_qobject_destroyed(relay, "relay", destroyed_tags)

        if worker_destroyed and relay_destroyed:
            if hasattr(thread, "deleteLater"):
                thread.deleteLater()  # type: ignore[attr-defined]
        else:
            self._retained_qobjects.append(
                (
                    thread,
                    None if worker_destroyed else worker,
                    None if relay_destroyed else relay,
                )
            )
            self.append_log(
                "[Public IP Check Cleanup] Thread stopped before Qt confirmed worker/relay destruction; "
                "retaining references safely without cross-thread deletion."
            )

        self._ip_check_jobs.pop(job_id, None)
        if not self._shutting_down:
            self.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        if (
            not self._jobs
            and not self._telemetry_jobs
            and not self._ip_check_jobs
            and self._pending_disconnect_tunnel is None
        ):
            self.all_operations_finished.emit()
        return True

    def _resolve_dead_ip_check_startup_job(self, job_id: int) -> None:
        job = self._ip_check_jobs.get(job_id)
        if job is None:
            return
        thread = job["thread"]
        worker = job.get("worker")
        relay = job.get("relay")
        worker_moved = bool(job.get("worker_moved"))
        relay_moved = bool(job.get("relay_moved"))
        raw_tags = job.get("destroyed_tags")
        destroyed_tags = raw_tags if isinstance(raw_tags, set) else set()

        dispatcher = job.get("dispatcher")
        if isinstance(dispatcher, QObject):
            dispatcher.deleteLater()

        worker_destroyed = self._is_qobject_destroyed(worker, "worker", destroyed_tags)
        relay_destroyed = self._is_qobject_destroyed(relay, "relay", destroyed_tags)
        retain_worker = worker_moved and not worker_destroyed
        retain_relay = relay_moved and not relay_destroyed

        if retain_worker or retain_relay:
            self._retained_qobjects.append(
                (thread, worker if retain_worker else None, relay if retain_relay else None)
            )
        else:
            if hasattr(thread, "deleteLater"):
                thread.deleteLater()  # type: ignore[attr-defined]
        if not worker_moved and isinstance(worker, QObject):
            worker.deleteLater()
        if not relay_moved and isinstance(relay, QObject):
            relay.deleteLater()

        self._ip_check_jobs.pop(job_id, None)
        if (
            not self._shutting_down
            and int(job.get("tunnel_generation", -1)) == self._tunnel_state_generation
        ):
            self._handle_ip_check_failed_body("Public IP Check thread failed to start.")
        if (
            not self._jobs
            and not self._telemetry_jobs
            and not self._ip_check_jobs
            and self._pending_disconnect_tunnel is None
        ):
            self.all_operations_finished.emit()

    def _on_import_profile_clicked(self) -> None:
        if self._snapshot.is_dev_preview or self._are_profile_controls_locked():
            return
        selected_file, _ = QFileDialog.getOpenFileName(
            self,
            "Import WireGuard Configuration",
            "",
            "WireGuard Config (*.conf);;All Files (*)",
        )
        if not selected_file:
            return
        try:
            self.import_config_file(Path(selected_file))
        except (ConfigValidationError, ProfileExistsError, ProfileStorageError) as exc:
            msg = sanitize_detail(str(exc))
            QMessageBox.warning(self, "Configuration Import Rejected", msg)
            self.append_log(f"[Security/Validation] Import rejected: {msg}")

    def _on_remove_profile_clicked(self) -> None:
        if self._snapshot.is_dev_preview or self._are_profile_controls_locked():
            return
        try:
            self.remove_selected_profile(skip_confirmation=False)
        except (ConfigValidationError, FileNotFoundError, OSError) as exc:
            msg = sanitize_detail(str(exc))
            QMessageBox.warning(self, "Profile Removal Error", msg)

    def _on_run_diagnostics_clicked(self) -> None:
        if self._is_busy():
            return
        self.refresh_live_state(log_detection=True, probe_tunnel_status=True)

    def _on_overview_profile_changed(self, idx: int) -> None:
        self.select_profile_by_index(idx)

    def _on_profile_list_selected(self, row: int) -> None:
        self.select_profile_by_index(row)

    def _on_refresh_changed(self, val: int) -> None:
        self.settings.auto_refresh_ms = val
        for job in self._telemetry_jobs.values():
            dispatcher = job.get("dispatcher")
            if isinstance(dispatcher, TelemetrySignalDispatcher):
                dispatcher.poll_interval_changed.emit(val)
        self.append_log(f"[Settings] Poll interval updated to {val} ms.")

    def _on_dev_preview_toggled(self, enabled: bool) -> None:
        if self._are_profile_controls_locked():
            self.dev_preview_cb.blockSignals(True)
            self.dev_preview_cb.setChecked(self.settings.development_preview_mode)
            self.dev_preview_cb.blockSignals(False)
            return
        self.settings.development_preview_mode = enabled
        if enabled:
            self._duration_timer.stop()
            self._preview_tick_timer.start()
            self.append_log("[Settings] Development Preview Mode enabled (sample placeholders only).")
        else:
            self._preview_tick_timer.stop()
            self.append_log("[Settings] Development Preview Mode disabled (showing live host detection).")
        self.refresh_live_state()
        self.dev_preview_toggled.emit(enabled)

    def _tick_dev_preview(self) -> None:
        if not self._snapshot.is_dev_preview or self._snapshot.state not in (
            ConnectionState.TUNNEL_ACTIVE,
            ConnectionState.CONNECTED,
        ):
            return
        self._snapshot.connected_seconds += 1
        t = self._snapshot.transfer
        self._snapshot.transfer = TransferStats(
            rx_bytes=t.rx_bytes + 4096,
            tx_bytes=t.tx_bytes + 1024,
            rx_rate_bps=4096.0,
            tx_rate_bps=1024.0,
            latest_handshake=t.latest_handshake,
        )
        self.duration_card.set_metric(
            format_duration(self._snapshot.connected_seconds),
            "Sample timer",
        )
        self.download_card.set_metric(
            format_bytes(self._snapshot.transfer.rx_bytes),
            format_rate(self._snapshot.transfer.rx_rate_bps),
        )
        self.upload_card.set_metric(
            format_bytes(self._snapshot.transfer.tx_bytes),
            format_rate(self._snapshot.transfer.tx_rate_bps),
        )
