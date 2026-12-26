"""WireGuard for Windows engine detection and tunnel service control.

Milestone 2 implements read-only WireGuard installation and permission detection:
- Checks Windows Registry (`Uninstall`, `App Paths`, and `WireGuardManager` service),
  environment-derived installation directories, and system `PATH`.
- Extracts the installed WireGuard version from Registry metadata, Win32 PE file
  version resources (`GetFileVersionInfoW`), or `wg.exe --version` without `shell=True`.
- Checks Windows Administrator elevation status (`IsUserAnAdmin`) transparently.

Milestone 3 will implement explicit UAC-elevated tunnel connect/disconnect control.
"""

from __future__ import annotations

import ctypes
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from core.config_manager import (
    ConfigManager,
    ConfigValidationError,
    ProfileStorageError,
    sanitize_profile_name,
)
from core.elevated_helper import (
    SERVICE_RUNNING,
    SERVICE_START_PENDING,
    AdapterInspection,
    ServiceInspection,
    inspect_adapter_via_win32,
    inspect_service_via_scm,
    sanitize_detail,
)
from core.elevation_bridge import (
    BridgeError,
    ElevationBridge,
    ElevationCancelledError,
)
from models.connection import ConnectionState, HelperOperationResult, HelperOutcome

if sys.platform == "win32":
    import winreg
    from ctypes import wintypes
else:  # pragma: no cover - non-Windows fallback for static type completeness
    winreg = None  # type: ignore[assignment]
    wintypes = None  # type: ignore[assignment]


_VERSION_TOKEN_RE = re.compile(r"\d+(?:\.\d+){1,3}")


@dataclass(frozen=True)
class RegistryWireGuardHint:
    """Install hint collected from Windows Registry entries."""

    install_dir: Path | None = None
    wireguard_exe: Path | None = None
    version: str | None = None
    source: str = "Windows Registry"


@dataclass(frozen=True)
class WireGuardInstallation:
    """Result of probing the host system for official WireGuard for Windows binaries."""

    installed: bool
    install_dir: Path | None = None
    wireguard_exe: Path | None = None
    wg_exe: Path | None = None
    version: str = "Not installed"
    is_admin: bool = False
    permission_status: str = "Unknown"
    detection_source: str = "Not found"
    detail: str = ""


@dataclass(frozen=True)
class TunnelStatusSnapshot:
    """Authoritative tunnel status assembled from SCM and Wintun adapter checks."""

    state: ConnectionState
    tunnel_name: str
    service_exists: bool
    service_state: str
    adapter_present: bool
    adapter_checked: bool
    handshake_verified: bool = False
    detail: str = ""


def _parse_executable_path(raw_command: str) -> Path | None:
    """Extract an executable path from a Windows registry command or ImagePath string."""
    cleaned = raw_command.strip()
    if not cleaned:
        return None
    if cleaned.startswith('"'):
        end_quote = cleaned.find('"', 1)
        if end_quote > 1:
            return Path(cleaned[1:end_quote])
    # Fallback for unquoted paths containing flags like `/managerservice`
    lower = cleaned.lower()
    exe_idx = lower.find(".exe")
    if exe_idx != -1:
        return Path(cleaned[: exe_idx + 4].strip())
    try:
        parts = shlex.split(cleaned, posix=False)
        if parts:
            return Path(parts[0].strip('"'))
    except ValueError:
        pass
    return Path(cleaned.strip('"'))


_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800


def read_windows_pe_version(exe_path: Path) -> str | None:
    """Read ProductVersion/FileVersion directly from a Windows PE binary without executing it."""
    if sys.platform != "win32" or not exe_path.is_file():
        return None

    try:
        version_dll = ctypes.WinDLL("version.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)

        class VS_FIXEDFILEINFO(ctypes.Structure):
            _fields_ = [
                ("dwSignature", wintypes.DWORD),
                ("dwStrucVersion", wintypes.DWORD),
                ("dwFileVersionMS", wintypes.DWORD),
                ("dwFileVersionLS", wintypes.DWORD),
                ("dwProductVersionMS", wintypes.DWORD),
                ("dwProductVersionLS", wintypes.DWORD),
                ("dwFileFlagsMask", wintypes.DWORD),
                ("dwFileFlags", wintypes.DWORD),
                ("dwFileOS", wintypes.DWORD),
                ("dwFileType", wintypes.DWORD),
                ("dwFileSubtype", wintypes.DWORD),
                ("dwFileDateMS", wintypes.DWORD),
                ("dwFileDateLS", wintypes.DWORD),
            ]

        version_dll.GetFileVersionInfoSizeW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        version_dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD

        version_dll.GetFileVersionInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
        ]
        version_dll.GetFileVersionInfoW.restype = wintypes.BOOL

        version_dll.VerQueryValueW.argtypes = [
            wintypes.LPCVOID,
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.UINT),
        ]
        version_dll.VerQueryValueW.restype = wintypes.BOOL

        path_str = str(exe_path)
        dummy_handle = wintypes.DWORD(0)
        size = version_dll.GetFileVersionInfoSizeW(path_str, ctypes.byref(dummy_handle))
        if not size:
            return None

        buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(path_str, 0, size, buf):
            return None

        fixed_ptr = ctypes.c_void_p()
        fixed_len = wintypes.UINT(0)
        if not version_dll.VerQueryValueW(buf, "\\", ctypes.byref(fixed_ptr), ctypes.byref(fixed_len)):
            return None

        if not fixed_ptr.value or fixed_len.value < ctypes.sizeof(VS_FIXEDFILEINFO):
            return None

        info = ctypes.cast(fixed_ptr, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
        if info.dwSignature != 0xFEEF04BD:
            return None

        major = (info.dwProductVersionMS >> 16) & 0xFFFF
        minor = info.dwProductVersionMS & 0xFFFF
        patch = (info.dwProductVersionLS >> 16) & 0xFFFF
        build = info.dwProductVersionLS & 0xFFFF
        if (major, minor, patch, build) == (0, 0, 0, 0):
            major = (info.dwFileVersionMS >> 16) & 0xFFFF
            minor = info.dwFileVersionMS & 0xFFFF
            patch = (info.dwFileVersionLS >> 16) & 0xFFFF
            build = info.dwFileVersionLS & 0xFFFF
        if (major, minor, patch, build) == (0, 0, 0, 0):
            return None
        return f"{major}.{minor}.{patch}" if build == 0 else f"{major}.{minor}.{patch}.{build}"
    except (OSError, AttributeError, ValueError):
        return None


def default_is_admin() -> bool:
    """Return True if the current process holds Windows Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        shell32 = ctypes.WinDLL("shell32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = ctypes.c_int
        return bool(shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        return False


def default_registry_probe() -> list[RegistryWireGuardHint]:
    """Read official WireGuard installation hints from Windows Registry safely."""
    if sys.platform != "win32" or winreg is None:
        return []

    hints: list[RegistryWireGuardHint] = []

    # 1. Check App Paths\wireguard.exe
    for sam_flag in (winreg.KEY_READ | winreg.KEY_WOW64_64KEY, winreg.KEY_READ | winreg.KEY_WOW64_32KEY):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\wireguard.exe",
                0,
                sam_flag,
            ) as key:
                val, _ = winreg.QueryValueEx(key, "")
                exe = _parse_executable_path(str(val))
                if exe is not None:
                    hints.append(
                        RegistryWireGuardHint(
                            install_dir=exe.parent,
                            wireguard_exe=exe,
                            source="Registry (App Paths)",
                        )
                    )
        except OSError:
            pass

    # 2. Check WireGuardManager service ImagePath
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\WireGuardManager",
            0,
            winreg.KEY_READ,
        ) as key:
            image_path, _ = winreg.QueryValueEx(key, "ImagePath")
            exe = _parse_executable_path(str(image_path))
            if exe is not None:
                hints.append(
                    RegistryWireGuardHint(
                        install_dir=exe.parent,
                        wireguard_exe=exe,
                        source="Registry (WireGuardManager Service)",
                    )
                )
    except OSError:
        pass

    # 3. Check Uninstall entries across 64-bit, 32-bit, and current-user hives
    uninstall_roots = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ),
    )
    for hive, subkey, access in uninstall_roots:
        try:
            with winreg.OpenKey(hive, subkey, 0, access) as root_key:
                idx = 0
                while True:
                    try:
                        child_name = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_key, child_name, 0, access) as entry:
                            display_name, _ = winreg.QueryValueEx(entry, "DisplayName")
                            if "wireguard" not in str(display_name).lower():
                                continue
                            version_str = None
                            install_dir = None
                            exe_path = None
                            try:
                                ver_val, _ = winreg.QueryValueEx(entry, "DisplayVersion")
                                if str(ver_val).strip():
                                    version_str = str(ver_val).strip()
                            except OSError:
                                pass
                            try:
                                loc_val, _ = winreg.QueryValueEx(entry, "InstallLocation")
                                if str(loc_val).strip():
                                    install_dir = Path(str(loc_val).strip().strip('"'))
                            except OSError:
                                pass
                            if install_dir is None:
                                try:
                                    icon_val, _ = winreg.QueryValueEx(entry, "DisplayIcon")
                                    parsed_icon = _parse_executable_path(str(icon_val).split(",", 1)[0])
                                    if parsed_icon is not None and parsed_icon.name.lower() == "wireguard.exe":
                                        exe_path = parsed_icon
                                        install_dir = parsed_icon.parent
                                except OSError:
                                    pass
                            hints.append(
                                RegistryWireGuardHint(
                                    install_dir=install_dir,
                                    wireguard_exe=exe_path,
                                    version=version_str,
                                    source="Registry (Uninstall)",
                                )
                            )
                    except OSError:
                        continue
        except OSError:
            continue

    return hints


class WireGuardManager:
    """Manages official WireGuard for Windows CLI detection and future tunnel services."""

    DEFAULT_INSTALL_DIRS: tuple[Path, ...] = (
        Path(r"C:\Program Files\WireGuard"),
        Path(r"C:\Program Files (x86)\WireGuard"),
    )

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        registry_probe: Callable[[], list[RegistryWireGuardHint]] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
        pe_version_fn: Callable[[Path], str | None] | None = None,
        admin_check_fn: Callable[[], bool] | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        config_manager: ConfigManager | None = None,
        elevation_bridge: ElevationBridge | None = None,
        service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
        adapter_inspector_fn: Callable[[str], AdapterInspection] | None = None,
        *,
        expected_helper_sha256: str | None = None,
        expected_launcher_sha256: str | None = None,
        expected_launcher_signer: str | None = None,
        allow_unpinned_dev_mode: bool = False,
    ) -> None:
        self._env = env if env is not None else os.environ
        self._registry_probe = registry_probe or default_registry_probe
        self._which = which_fn or shutil.which
        self._pe_version = pe_version_fn or read_windows_pe_version
        self._admin_check = admin_check_fn or default_is_admin
        self._runner = runner or subprocess.run
        self._config_manager = config_manager or ConfigManager()
        self._elevation_bridge = elevation_bridge or ElevationBridge(
            expected_helper_sha256=expected_helper_sha256,
            expected_launcher_sha256=expected_launcher_sha256,
            expected_launcher_signer=expected_launcher_signer,
            allow_unpinned_dev_mode=allow_unpinned_dev_mode,
        )
        self._service_inspector_fn = service_inspector_fn or inspect_service_via_scm
        self._adapter_inspector_fn = adapter_inspector_fn or inspect_adapter_via_win32

        self._lock = threading.RLock()
        self._op_in_progress: str | None = None
        self._state = ConnectionState.DISCONNECTED
        self._active_tunnel_name: str | None = None
        self._cleanup_warning: str | None = None
        self._last_result: HelperOperationResult | None = None

    @property
    def state(self) -> ConnectionState:
        with self._lock:
            return self._state

    @property
    def active_tunnel_name(self) -> str | None:
        with self._lock:
            return self._active_tunnel_name

    @property
    def cleanup_warning(self) -> str | None:
        with self._lock:
            return self._cleanup_warning

    @property
    def last_result(self) -> HelperOperationResult | None:
        with self._lock:
            return self._last_result

    def _candidate_directories(self, registry_hints: list[RegistryWireGuardHint]) -> list[tuple[Path, str]]:
        """Collect ordered, deduplicated `(directory, source)` search candidates."""
        candidates: list[tuple[Path, str]] = []
        seen: set[str] = set()

        def add_dir(path: Path | None, source: str) -> None:
            if path is None:
                return
            key = str(path).lower()
            if key not in seen:
                seen.add(key)
                candidates.append((path, source))

        for hint in registry_hints:
            if hint.wireguard_exe is not None:
                add_dir(hint.wireguard_exe.parent, hint.source)
            add_dir(hint.install_dir, hint.source)

        env_vars = (
            ("ProgramFiles", "ProgramFiles"),
            ("ProgramW6432", "ProgramW6432"),
            ("ProgramFiles(x86)", "ProgramFiles(x86)"),
            ("LOCALAPPDATA", "LocalAppData"),
        )
        for var_name, label in env_vars:
            base = self._env.get(var_name, "").strip()
            if base:
                if var_name == "LOCALAPPDATA":
                    add_dir(Path(base) / "Programs" / "WireGuard", f"Standard ({label})")
                add_dir(Path(base) / "WireGuard", f"Standard ({label})")

        for fallback in self.DEFAULT_INSTALL_DIRS:
            add_dir(fallback, "Default Windows Path")

        for exe_name in ("wireguard.exe", "wg.exe"):
            found = self._which(exe_name)
            if found:
                add_dir(Path(found).parent, "System PATH")

        return candidates

    def _query_wg_tools_version(self, wg_exe: Path) -> str | None:
        """Query `wg.exe --version` safely without shell=True as a fallback."""
        if not wg_exe.is_file():
            return None
        try:
            proc = self._runner(
                [str(wg_exe), "--version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            output = (proc.stdout or proc.stderr or "").strip()
            if proc.returncode == 0 and output:
                match = _VERSION_TOKEN_RE.search(output)
                if match:
                    return f"wireguard-tools {match.group(0)}"
                return output.splitlines()[0][:64]
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def detect_installation(self) -> WireGuardInstallation:
        """Locate official WireGuard binaries, version, and current admin permission status."""
        is_admin = bool(self._admin_check())
        permission_status = (
            "Administrator (elevated — ready for tunnel service control)"
            if is_admin
            else "Standard user (explicit UAC elevation will be requested at Connect in Milestone 3)"
        )

        registry_hints = self._registry_probe()
        registry_version = next((h.version for h in registry_hints if h.version), None)

        candidates = self._candidate_directories(registry_hints)

        found_wireguard: Path | None = None
        found_wg: Path | None = None
        found_dir: Path | None = None
        detection_source = "Not found"

        # First honor explicit wireguard_exe path from registry if valid
        for hint in registry_hints:
            if hint.wireguard_exe is not None and hint.wireguard_exe.is_file():
                found_wireguard = hint.wireguard_exe
                found_dir = hint.wireguard_exe.parent
                detection_source = hint.source
                sibling_wg = found_dir / "wg.exe"
                if sibling_wg.is_file():
                    found_wg = sibling_wg
                break

        # Scan deduplicated candidate directories
        if found_wireguard is None:
            for directory, source in candidates:
                wg_gui = directory / "wireguard.exe"
                wg_cli = directory / "wg.exe"
                if wg_gui.is_file():
                    found_wireguard = wg_gui
                    found_dir = directory
                    detection_source = source
                    if wg_cli.is_file():
                        found_wg = wg_cli
                    break
                if wg_cli.is_file() and found_wg is None:
                    found_wg = wg_cli
                    found_dir = directory
                    detection_source = source

        # Check PATH for wg.exe if wireguard.exe was found without sibling wg.exe
        if found_wg is None:
            wg_in_path = self._which("wg.exe")
            if wg_in_path:
                candidate = Path(wg_in_path)
                if candidate.is_file():
                    found_wg = candidate

        if found_wireguard is None and found_wg is None:
            return WireGuardInstallation(
                installed=False,
                install_dir=None,
                wireguard_exe=None,
                wg_exe=None,
                version="Not installed",
                is_admin=is_admin,
                permission_status=permission_status,
                detection_source="Not found",
                detail=(
                    "Official WireGuard for Windows was not found in Windows Registry, "
                    "Program Files, or PATH. Install it from https://www.wireguard.com/install/."
                ),
            )

        # Resolve version safely without launching GUI
        version_str = registry_version
        if not version_str and found_wireguard is not None:
            version_str = self._pe_version(found_wireguard)
        if not version_str and found_wg is not None:
            version_str = self._query_wg_tools_version(found_wg)
        if not version_str:
            version_str = "Installed (version unavailable)"

        if found_wireguard is not None and found_wg is not None:
            detail = (
                f"Detected official WireGuard ({version_str}) in '{found_dir}' via {detection_source}."
            )
        elif found_wireguard is not None:
            detail = (
                f"Detected wireguard.exe ({version_str}) in '{found_dir}', but wg.exe was not found alongside it."
            )
        else:
            detail = (
                f"Detected wg.exe ({version_str}) in '{found_dir}', but wireguard.exe service manager was not found."
            )

        return WireGuardInstallation(
            installed=found_wireguard is not None,
            install_dir=found_dir,
            wireguard_exe=found_wireguard,
            wg_exe=found_wg,
            version=version_str,
            is_admin=is_admin,
            permission_status=permission_status,
            detection_source=detection_source,
            detail=detail,
        )

    def _interpret_tunnel_status(
        self,
        safe_name: str,
        *,
        service_exists: bool,
        service_state: str,
        adapter_checked: bool,
        adapter_present: bool,
    ) -> TunnelStatusSnapshot:
        """Map authoritative SCM + adapter evidence to `ConnectionState` honestly.

        Step 3 never claims `HANDSHAKE_ESTABLISHED` (no real peer handshake check yet).
        """
        if not adapter_checked:
            return TunnelStatusSnapshot(
                state=ConnectionState.CONNECTION_FAILED,
                tunnel_name=safe_name,
                service_exists=service_exists,
                service_state=service_state,
                adapter_present=False,
                adapter_checked=False,
                handshake_verified=False,
                detail="Authoritative adapter inspection was inconclusive.",
            )

        if service_exists and service_state == "RUNNING" and adapter_present:
            return TunnelStatusSnapshot(
                state=ConnectionState.TUNNEL_ACTIVE,
                tunnel_name=safe_name,
                service_exists=True,
                service_state="RUNNING",
                adapter_present=True,
                adapter_checked=True,
                handshake_verified=False,
                detail="WireGuard tunnel service is RUNNING and Wintun adapter is present (handshake not yet verified).",
            )

        if not service_exists and not adapter_present:
            return TunnelStatusSnapshot(
                state=ConnectionState.DISCONNECTED,
                tunnel_name=safe_name,
                service_exists=False,
                service_state="ABSENT",
                adapter_present=False,
                adapter_checked=True,
                handshake_verified=False,
                detail="Tunnel service and adapter are both absent.",
            )

        if service_exists and service_state == "START_PENDING" and not adapter_present:
            return TunnelStatusSnapshot(
                state=ConnectionState.CONNECTING,
                tunnel_name=safe_name,
                service_exists=True,
                service_state="START_PENDING",
                adapter_present=False,
                adapter_checked=True,
                handshake_verified=False,
                detail="WireGuard tunnel service is still starting.",
            )

        if service_exists and not adapter_present:
            return TunnelStatusSnapshot(
                state=ConnectionState.CONNECTION_FAILED,
                tunnel_name=safe_name,
                service_exists=True,
                service_state=service_state,
                adapter_present=False,
                adapter_checked=True,
                handshake_verified=False,
                detail=f"Tunnel service is present ({service_state}), but the Wintun adapter is absent.",
            )

        return TunnelStatusSnapshot(
            state=ConnectionState.CONNECTION_FAILED,
            tunnel_name=safe_name,
            service_exists=False,
            service_state=service_state,
            adapter_present=True,
            adapter_checked=True,
            handshake_verified=False,
            detail="Wintun adapter is present without an active WireGuard tunnel service.",
        )

    def query_tunnel_status(
        self,
        tunnel_name: str,
        *,
        use_bridge: bool = False,
    ) -> TunnelStatusSnapshot:
        """Query authoritative SCM service state and adapter presence for `tunnel_name`."""
        try:
            safe_name = sanitize_profile_name(tunnel_name)
        except ConfigValidationError as exc:
            return TunnelStatusSnapshot(
                state=ConnectionState.CONNECTION_FAILED,
                tunnel_name="",
                service_exists=False,
                service_state="INVALID",
                adapter_present=False,
                adapter_checked=False,
                handshake_verified=False,
                detail=str(exc),
            )

        install = self.detect_installation()
        if not install.installed:
            return TunnelStatusSnapshot(
                state=ConnectionState.WIREGUARD_MISSING,
                tunnel_name=safe_name,
                service_exists=False,
                service_state="ABSENT",
                adapter_present=False,
                adapter_checked=True,
                handshake_verified=False,
                detail=install.detail,
            )

        if use_bridge:
            try:
                resp = self._elevation_bridge.execute("STATUS", safe_name)
                if resp.service_state in ("Unknown", ""):
                    return TunnelStatusSnapshot(
                        state=ConnectionState.CONNECTION_FAILED,
                        tunnel_name=safe_name,
                        service_exists=False,
                        service_state=resp.service_state or "Unknown",
                        adapter_present=False,
                        adapter_checked=False,
                        handshake_verified=False,
                        detail="Authoritative service status via helper was inconclusive.",
                    )
                svc_exists = resp.service_state != "ABSENT"
                return self._interpret_tunnel_status(
                    safe_name,
                    service_exists=svc_exists,
                    service_state=resp.service_state,
                    adapter_checked=bool(resp.adapter_checked),
                    adapter_present=bool(resp.adapter_checked and resp.adapter_present),
                )
            except Exception as exc:
                msg = str(exc) if isinstance(exc, BridgeError) else f"Status check via helper failed ({type(exc).__name__})."
                return TunnelStatusSnapshot(
                    state=ConnectionState.CONNECTION_FAILED,
                    tunnel_name=safe_name,
                    service_exists=False,
                    service_state="Unknown",
                    adapter_present=False,
                    adapter_checked=False,
                    handshake_verified=False,
                    detail=sanitize_detail(msg),
                )

        try:
            svc = self._service_inspector_fn(f"WireGuardTunnel${safe_name}")
            adp = self._adapter_inspector_fn(safe_name)
        except Exception as exc:
            return TunnelStatusSnapshot(
                state=ConnectionState.CONNECTION_FAILED,
                tunnel_name=safe_name,
                service_exists=False,
                service_state="Unknown",
                adapter_present=False,
                adapter_checked=False,
                handshake_verified=False,
                detail=sanitize_detail(f"Authoritative status inspection failed ({type(exc).__name__})."),
            )

        svc_state_str = svc.state_name if svc.exists else "ABSENT"
        return self._interpret_tunnel_status(
            safe_name,
            service_exists=bool(svc.exists),
            service_state=svc_state_str,
            adapter_checked=bool(adp.checked),
            adapter_present=bool(adp.checked and adp.present),
        )

    def query_service_state(self, tunnel_name: str) -> ConnectionState:
        """Query the actual Windows `WireGuardTunnel$<name>` state."""
        return self.query_tunnel_status(tunnel_name).state

    def _try_acquire_operation(self, op_label: str) -> str | None:
        with self._lock:
            if self._op_in_progress is not None:
                return self._op_in_progress
            self._op_in_progress = op_label
            return None

    def _release_operation(self) -> None:
        with self._lock:
            self._op_in_progress = None

    def connect(self, profile_name: str) -> HelperOperationResult:
        """Export validated config bytes in memory and request elevated helper Connect."""
        busy_op = self._try_acquire_operation("Connect")
        if busy_op is not None:
            return HelperOperationResult(
                outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
                success=False,
                tunnel_name="",
                detail=f"Another tunnel operation ({busy_op}) is already in progress.",
            )

        try:
            install = self.detect_installation()
            if not install.installed:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
                    success=False,
                    tunnel_name="",
                    detail="WireGuard for Windows is not installed.",
                )
                with self._lock:
                    self._state = ConnectionState.WIREGUARD_MISSING
                    self._active_tunnel_name = None
                    self._last_result = res
                return res

            try:
                safe_name = sanitize_profile_name(profile_name)
            except ConfigValidationError as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
                    success=False,
                    tunnel_name="",
                    detail=sanitize_detail(str(exc)),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._active_tunnel_name = None
                    self._last_result = res
                return res

            if not self._config_manager.profile_exists(safe_name):
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
                    success=False,
                    tunnel_name=safe_name,
                    detail=f"Profile '{safe_name}' does not exist in DPAPI vault.",
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._active_tunnel_name = None
                    self._last_result = res
                return res

            try:
                exported = bytearray(self._config_manager.export_validated_config_bytes(safe_name))
            except (ConfigValidationError, ProfileStorageError, FileNotFoundError) as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
                    success=False,
                    tunnel_name=safe_name,
                    detail=sanitize_detail(str(exc)),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._active_tunnel_name = None
                    self._last_result = res
                return res

            with self._lock:
                self._state = ConnectionState.CONNECTING
                self._cleanup_warning = None

            try:
                resp = self._elevation_bridge.execute("CONNECT", safe_name, config_bytes=bytes(exported))
            except ElevationCancelledError as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.UAC_CANCELLED,
                    success=False,
                    tunnel_name=safe_name,
                    detail=sanitize_detail(str(exc)),
                )
                with self._lock:
                    self._state = ConnectionState.DISCONNECTED
                    self._active_tunnel_name = None
                    self._last_result = res
                return res
            except BridgeError as exc:
                res = HelperOperationResult(
                    outcome=exc.outcome,
                    success=False,
                    tunnel_name=safe_name,
                    exit_code=exc.exit_code,
                    detail=sanitize_detail(str(exc)),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._active_tunnel_name = None
                    self._last_result = res
                return res
            except Exception as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
                    success=False,
                    tunnel_name=safe_name,
                    detail=sanitize_detail(f"Unexpected elevation bridge error ({type(exc).__name__})."),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._active_tunnel_name = None
                    self._last_result = res
                return res
            finally:
                exported[:] = b"\x00" * len(exported)

            result = resp.to_helper_operation_result()

            # Verify actual evidence before entering TUNNEL_ACTIVE (never HANDSHAKE_ESTABLISHED in Step 3)
            if (
                result.outcome == HelperOutcome.CONNECT_OK
                and result.success
                and result.service_state == "RUNNING"
                and resp.adapter_checked
                and result.adapter_present
            ):
                with self._lock:
                    self._state = ConnectionState.TUNNEL_ACTIVE
                    self._active_tunnel_name = safe_name
                    self._cleanup_warning = None
                    self._last_result = result
                return result

            if result.outcome == HelperOutcome.CONNECT_OK:
                # Inconsistent helper reply claiming success without running service + verified adapter
                result = HelperOperationResult(
                    outcome=HelperOutcome.ADAPTER_DETECTION_FAILED,
                    success=False,
                    tunnel_name=safe_name,
                    service_state=result.service_state,
                    adapter_present=result.adapter_present,
                    runtime_file_retained=result.runtime_file_retained,
                    retained_path=result.retained_path,
                    exit_code=result.exit_code,
                    detail="Tunnel activation did not verify both RUNNING service and present adapter.",
                )

            with self._lock:
                self._state = (
                    ConnectionState.DISCONNECTED
                    if result.outcome == HelperOutcome.UAC_CANCELLED
                    else ConnectionState.CONNECTION_FAILED
                )
                self._active_tunnel_name = None
                if result.runtime_file_retained and result.retained_path and result.outcome != HelperOutcome.CONNECT_OK:
                    self._cleanup_warning = sanitize_detail(
                        f"Encrypted runtime configuration retained at {result.retained_path}."
                    )
                self._last_result = result
            return result
        finally:
            self._release_operation()

    def disconnect(self, tunnel_name: str) -> HelperOperationResult:
        """Request verified ownership-checked tunnel teardown and runtime cleanup."""
        busy_op = self._try_acquire_operation("Disconnect")
        if busy_op is not None:
            return HelperOperationResult(
                outcome=HelperOutcome.SERVICE_REMOVE_FAILED,
                success=False,
                tunnel_name="",
                detail=f"Another tunnel operation ({busy_op}) is already in progress.",
            )

        try:
            install = self.detect_installation()
            if not install.installed:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_REMOVE_FAILED,
                    success=False,
                    tunnel_name="",
                    detail="WireGuard for Windows is not installed.",
                )
                with self._lock:
                    self._state = ConnectionState.WIREGUARD_MISSING
                    self._last_result = res
                return res

            try:
                safe_name = sanitize_profile_name(tunnel_name)
            except ConfigValidationError as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_REMOVE_FAILED,
                    success=False,
                    tunnel_name="",
                    detail=sanitize_detail(str(exc)),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._last_result = res
                return res

            try:
                resp = self._elevation_bridge.execute("DISCONNECT", safe_name)
            except ElevationCancelledError as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.UAC_CANCELLED,
                    success=False,
                    tunnel_name=safe_name,
                    detail=sanitize_detail(str(exc)),
                )
                status = self.query_tunnel_status(safe_name)
                with self._lock:
                    self._state = status.state
                    self._last_result = res
                return res
            except BridgeError as exc:
                res = HelperOperationResult(
                    outcome=exc.outcome,
                    success=False,
                    tunnel_name=safe_name,
                    exit_code=exc.exit_code,
                    detail=sanitize_detail(str(exc)),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._last_result = res
                return res
            except Exception as exc:
                res = HelperOperationResult(
                    outcome=HelperOutcome.SERVICE_REMOVE_FAILED,
                    success=False,
                    tunnel_name=safe_name,
                    detail=sanitize_detail(f"Unexpected elevation bridge error ({type(exc).__name__})."),
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._last_result = res
                return res

            result = resp.to_helper_operation_result()

            clean_disconnect = (
                result.outcome == HelperOutcome.DISCONNECT_OK
                and result.success
                and not result.runtime_file_retained
                and result.service_state == "ABSENT"
                and resp.adapter_checked
                and not result.adapter_present
            )
            if clean_disconnect:
                with self._lock:
                    self._state = ConnectionState.DISCONNECTED
                    if self._active_tunnel_name == safe_name:
                        self._active_tunnel_name = None
                    self._cleanup_warning = None
                    self._last_result = result
                return result

            if result.outcome == HelperOutcome.NOT_OWNED:
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._last_result = result
                return result

            if result.runtime_file_retained or result.outcome in (
                HelperOutcome.CLEANUP_FAILED,
                HelperOutcome.SERVICE_REMOVE_FAILED,
                HelperOutcome.RUNTIME_DIR_UNSAFE,
            ) or result.outcome == HelperOutcome.DISCONNECT_OK:
                if result.outcome == HelperOutcome.DISCONNECT_OK:
                    result = HelperOperationResult(
                        outcome=HelperOutcome.CLEANUP_FAILED,
                        success=False,
                        tunnel_name=safe_name,
                        service_state=result.service_state,
                        adapter_present=result.adapter_present,
                        runtime_file_retained=True,
                        retained_path=result.retained_path,
                        exit_code=result.exit_code,
                        detail="Disconnect finished without verified cleanup completion; runtime files may remain.",
                    )
                warn = sanitize_detail(
                    f"Cleanup incomplete ({result.detail})"
                    + (f" — retained: {result.retained_path}" if result.retained_path else "")
                )
                with self._lock:
                    self._state = ConnectionState.CONNECTION_FAILED
                    self._cleanup_warning = warn
                    self._last_result = result
                return result

            with self._lock:
                self._state = ConnectionState.CONNECTION_FAILED
                self._last_result = result
            return result
        finally:
            self._release_operation()


class WireGuardWorker(QObject):
    """Non-blocking PySide6 worker object for executing tunnel operations off the GUI thread."""

    operation_finished = Signal(object)
    state_updated = Signal(object)
    status_ready = Signal(object)
    operation_failed = Signal(str)

    def __init__(self, manager: WireGuardManager, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._manager = manager

    def run_connect(self, profile_name: str) -> None:
        """Execute `manager.connect(profile_name)` safely and emit signals."""
        try:
            result = self._manager.connect(profile_name)
            self.state_updated.emit(self._manager.state)
            self.operation_finished.emit(result)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self.operation_failed.emit(sanitize_detail(f"Connect worker error ({type(exc).__name__})."))

    def run_disconnect(self, tunnel_name: str) -> None:
        """Execute `manager.disconnect(tunnel_name)` safely and emit signals."""
        try:
            result = self._manager.disconnect(tunnel_name)
            self.state_updated.emit(self._manager.state)
            self.operation_finished.emit(result)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self.operation_failed.emit(sanitize_detail(f"Disconnect worker error ({type(exc).__name__})."))

    def run_status(self, tunnel_name: str, *, use_bridge: bool = False) -> None:
        """Execute `manager.query_tunnel_status(...)` off the GUI thread."""
        try:
            snapshot = self._manager.query_tunnel_status(tunnel_name, use_bridge=use_bridge)
            self.status_ready.emit(snapshot)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self.operation_failed.emit(sanitize_detail(f"Status worker error ({type(exc).__name__})."))
