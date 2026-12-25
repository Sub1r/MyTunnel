"""Protected elevated helper foundation for MyTunnel (Milestone 3, Step 2).

Designed to be installed into `C:\\Program Files\\MyTunnel\\` and executed
under an isolated Python runtime (`-I -s -E`) with zero imports from the
user-writable project directory or third-party packages.

Step 2 establishes the security foundation:
- Safe DLL search-path hardening (`SetDefaultDllDirectories`).
- Strict tunnel name, pipe name, and canonical path validation.
- Atomic `CreateDirectoryW` with protected SDDL (`SYSTEM` + `Administrators`),
  fail-closed reparse-point inspection, and strict owner + DACL permissions
  (`FullControl` + `OICI` inheritance for `SYSTEM` and `Administrators` only).
- Machine-scoped DPAPI helpers (`CRYPTPROTECT_LOCAL_MACHINE` + `szDataDescr`).
- Win32 SCM (`QueryServiceConfigW` / `QueryServiceStatusEx`) 4-factor ownership checks.
- Hardened duplex named-pipe framing with `GetNamedPipeServerProcessId`.
- Comprehensive result field validation and secret scrubbing.

Actual production Connect/Disconnect service control (`wireguard.exe`) will be
enabled in Step 3 after independent review.
"""

from __future__ import annotations

import ctypes
import sys

# IMPORTANT SECURITY LIMITATION — Pre-Python DLL Search-Path Hardening:
# Pure Python code CANNOT call SetDefaultDllDirectories() before CPython loads
# python313.dll / vcruntime140*.dll, and importing `ctypes` below loads
# `_ctypes.pyd` + `libffi-8.dll` BEFORE `_bootstrap_dll_search_if_main()` runs.
#
# Therefore `_bootstrap_dll_search_if_main()` hardens ONLY *subsequent* dynamic
# DLL loads (such as advapi32, crypt32, iphlpapi, shell32, ole32). It does NOT
# retroactively harden CPython startup or `_ctypes` loads.
#
# Note also that `SetDefaultDllDirectories()` is strictly per-process and is NOT
# inherited across `CreateProcessW`. A genuine pre-CPython fix therefore requires
# a minimal, hash-pinned/signed native C/Win32 host launcher residing inside
# `C:\Program Files\MyTunnel\` (linked with `/DEPENDENTLOADFLAG:0x800`) that:
#   1. Calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 |
#      LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` at the start of `wmain()`,
#   2. Loads `runtime_py\python313.dll` in-process via `LoadLibraryExW` with
#      `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, and
#   3. Invokes `mytunnel_helper.py` in-process via CPython 3.13 isolated embedding APIs.
# That native host launcher now exists at `native/mytunnel_launcher.c` (using
# `Py_PreInitialize()` / `PyConfig_InitIsolatedConfig()` / `Py_InitializeFromConfig()`
# / `Py_RunMain()`), has been compiled locally with MSVC, and passed a 42-case ACL
# harness — however, it has NOT yet been runtime-executed or validated.
# If this module is ever invoked directly as `__main__`, `_bootstrap_dll_search_if_main()`
# only hardens dynamic DLL loads performed after `import ctypes`.
#
# Avoid altering process-wide DLL search rules when imported by the GUI or pytest.
_EARLY_LOAD_LIBRARY_SEARCH_APPLICATION_DIR = 0x00000200
_EARLY_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800


def _bootstrap_dll_search_if_main() -> None:
    """Restrict post-`_ctypes` dynamic DLL loads when invoked directly as `__main__`."""
    if sys.platform != "win32":
        return
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_dirs = k32.SetDefaultDllDirectories
    set_dirs.argtypes = [ctypes.c_uint32]
    set_dirs.restype = ctypes.c_int
    if not set_dirs(_EARLY_LOAD_LIBRARY_SEARCH_SYSTEM32 | _EARLY_LOAD_LIBRARY_SEARCH_APPLICATION_DIR):
        raise RuntimeError(
            f"SetDefaultDllDirectories failed during helper startup (Win32 error {ctypes.get_last_error()})."
        )


if __name__ == "__main__" and sys.platform == "win32":
    _bootstrap_dll_search_if_main()

import argparse  # noqa: E402
import base64  # noqa: E402
import binascii  # noqa: E402
import hashlib  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import secrets  # noqa: E402
import shlex  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import uuid  # noqa: E402
from collections import deque  # noqa: E402
from collections.abc import Callable  # noqa: E402
from dataclasses import asdict, dataclass  # noqa: E402
from pathlib import Path  # noqa: E402

if sys.platform == "win32":
    import winreg
    from ctypes import wintypes
else:  # pragma: no cover - allows static inspection / mocked tests off Windows
    winreg = None  # type: ignore[assignment]
    wintypes = None  # type: ignore[assignment]

# --- Security & Protocol Constants ------------------------------------------

PROTOCOL_VERSION = "1.0"
SAFE_TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
SAFE_PIPE_NAME_RE = re.compile(r"^\\\\\.\\pipe\\MyTunnelElev_[0-9a-f]{32}$")
SAFE_OUTCOME_RE = re.compile(r"^[a-z0-9_]{1,48}$")
SAFE_STATE_RE = re.compile(r"^[A-Za-z0-9_ -]{1,40}$")
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SESSION_TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_DIRECTIVES = frozenset({"preup", "postup", "predown", "postdown", "table"})
VALID_INTERFACE_KEYS = frozenset({"privatekey", "address", "dns", "mtu", "listenport", "fwmark"})
VALID_PEER_KEYS = frozenset({"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"})
ALLOWED_IPC_OPERATIONS = frozenset({"CONNECT", "DISCONNECT", "STATUS"})
REQUIRED_REQUEST_KEYS = frozenset({"version", "request_id", "session_token", "operation", "tunnel_name", "payload"})
MAX_PIPE_PAYLOAD_BYTES = 65_536
MAX_CONNECT_CONFIG_BYTES = 40_960

# Separate read-only telemetry IPC protocol constants (Milestone 4, Step 2)
TELEMETRY_PIPE_NAME_RE = re.compile(r"^\\\\\.\\pipe\\MyTunnelTel_[0-9a-f]{32}$")
ALLOWED_TELEMETRY_OPERATIONS = frozenset({"OPEN_SESSION", "POLL_TELEMETRY", "CLOSE_SESSION"})
REQUIRED_TELEMETRY_REQUEST_KEYS = frozenset(
    {"version", "request_id", "session_token", "seq", "operation", "tunnel_name", "payload"}
)
ALLOWED_TELEMETRY_OUTCOMES = frozenset(
    {
        "session_opened",
        "telemetry_ok",
        "session_closed",
        "not_owned",
        "service_absent",
        "wg_missing",
        "command_failed",
        "output_limit_exceeded",
        "session_rejected",
    }
)
ALLOWED_WG_SUBCOMMANDS = frozenset({"latest-handshakes", "transfer"})
WG_COMMAND_TIMEOUT_S = 3.0
MAX_WG_STDOUT_BYTES = 24_576
MAX_WG_STDERR_BYTES = 4_096
TELEMETRY_OPEN_TIMEOUT_S = 10.0
TELEMETRY_IDLE_TIMEOUT_S = 90.0
TELEMETRY_MAX_LIFETIME_S = 86_400.0
TELEMETRY_MAX_REPLAY_IDS = 4_096
CREATE_NO_WINDOW = 0x08000000
PROCESS_SYNCHRONIZE = 0x00100000
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_NOT_CONNECTED = 233

# Secret & raw config scrubbers for diagnostic/output sanitization
_BASE64_KEY_RE = re.compile(r"[A-Za-z0-9+/]{42,43}=")
_SECRET_LINE_RE = re.compile(r"(?i)(privatekey|presharedkey)\s*=\s*\S+")
_SECTION_TAG_RE = re.compile(r"(?i)\[(interface|peer)\]")

# Win32 constants
LOAD_LIBRARY_SEARCH_APPLICATION_DIR = 0x00000200
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4

INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ALREADY_EXISTS = 183
ERROR_BUFFER_OVERFLOW = 111
ERROR_IO_PENDING = 997
ERROR_OPERATION_ABORTED = 995
ERROR_IO_INCOMPLETE = 996
ERROR_NOT_FOUND = 1168
ERROR_SERVICE_DOES_NOT_EXIST = 1060

WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
DEFAULT_IPC_TIMEOUT_S = 15.0
CANCEL_COMPLETION_TIMEOUT_MS = 5_000

READ_CONTROL = 0x00020000
DELETE = 0x00010000
FILE_READ_DATA = 0x0001
FILE_LIST_DIRECTORY = 0x0001
FILE_READ_ATTRIBUTES = 0x0080
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
CREATE_NEW = 1
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_OVERLAPPED = 0x40000000
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
FILE_TYPE_DISK = 1
FILE_DISPOSITION_INFO_CLASS = 4
VOLUME_NAME_DOS = 0
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MAX_RUNTIME_FILE_BYTES = 1_048_576

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
SE_DACL_PROTECTED = 0x1000
ACCESS_ALLOWED_ACE_TYPE = 0

OBJECT_INHERIT_ACE = 0x01
CONTAINER_INHERIT_ACE = 0x02
REQUIRED_INHERIT_FLAGS = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
NO_PROPAGATE_INHERIT_ACE = 0x04
INHERIT_ONLY_ACE = 0x08
INHERITED_ACE = 0x10

FILE_ALL_ACCESS = 0x001F01FF
GENERIC_ALL = 0x10000000

SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_CONFIG = 0x0001
SERVICE_QUERY_STATUS = 0x0004
SC_STATUS_PROCESS_INFO = 0

SERVICE_STOPPED = 1
SERVICE_START_PENDING = 2
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
_SERVICE_STATE_NAMES = {
    SERVICE_STOPPED: "STOPPED",
    SERVICE_START_PENDING: "START_PENDING",
    SERVICE_STOP_PENDING: "STOP_PENDING",
    SERVICE_RUNNING: "RUNNING",
}

AF_UNSPEC = 0
GAA_FLAG_INCLUDE_ALL_INTERFACES = 0x0100

SYSTEM_SID_STR = "S-1-5-18"
ADMIN_SID_STR = "S-1-5-32-544"
TRUSTED_INSTALLER_SID_STR = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
CREATOR_OWNER_SID_STR = "S-1-3-0"
READ_ONLY_WG_SIDS = frozenset({"S-1-5-32-545", "S-1-15-2-1", "S-1-15-2-2"})
PRIVILEGED_WG_SIDS = frozenset({SYSTEM_SID_STR, ADMIN_SID_STR, TRUSTED_INSTALLER_SID_STR})
# Reject write/append/write-EA/write-attr/delete/delete-child/write-DAC/write-owner/generic-write/generic-all.
WG_DISALLOWED_USER_WRITE_MASK = 0x500D0156
ALLOWED_RUNTIME_SIDS = frozenset({SYSTEM_SID_STR, ADMIN_SID_STR})
RUNTIME_DIR_SDDL = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"

# Deterministic Exit Codes
EXIT_SUCCESS = 0
EXIT_INVALID_REQUEST = 10
EXIT_CONFIG_VALIDATION = 11
EXIT_RUNTIME_DIR_UNSAFE = 12
EXIT_SERVICE_COLLISION = 13
EXIT_SERVICE_INSTALL_FAILED = 14
EXIT_SERVICE_START_TIMEOUT = 15
EXIT_ADAPTER_NOT_FOUND = 16
EXIT_SERVICE_REMOVE_FAILED = 20
EXIT_CLEANUP_FAILED = 21
EXIT_NOT_OWNED_BY_MYTUNNEL = 22
EXIT_PLATFORM_UNAVAILABLE = 25
EXIT_UNRESOLVED_IPC_IO = 26
EXIT_NOT_IMPLEMENTED = 30
EXIT_TELEMETRY_REJECTED = 31
EXIT_WG_MISSING = 32
EXIT_TELEMETRY_COMMAND_FAILED = 33
EXIT_TELEMETRY_OUTPUT_LIMIT = 34


class HelperError(Exception):
    """Base error carrying a deterministic exit code and sanitized message."""

    def __init__(self, message: str, exit_code: int = EXIT_INVALID_REQUEST) -> None:
        super().__init__(sanitize_detail(message))
        self.exit_code = exit_code


class UnsafeRuntimeDirectoryError(HelperError):
    """Raised when `%ProgramData%\\MyTunnel\\runtime` fails ACL or reparse checks."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=EXIT_RUNTIME_DIR_UNSAFE)


class HelperPlatformError(HelperError):
    """Raised when required Windows APIs are unavailable or fail initialization."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=EXIT_PLATFORM_UNAVAILABLE)


class UnresolvedOverlappedIoError(HelperError):
    """Raised when overlapped I/O cancellation could not confirm kernel completion."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=EXIT_UNRESOLVED_IPC_IO)


# Process-lifetime retention registry for unresolved overlapped I/O tuples
# `(ov, buf, event_handle)`. Entries MUST NOT be cleared or freed during normal
# Python execution because an unconfirmed Win32 IRP may still reference
# `OVERLAPPED` (`IO_STATUS_BLOCK`), the I/O buffer, and `ov.hEvent`.
_UNRESOLVED_OVERLAPPED_RETAINED: list[tuple[object, object, object]] = []


@dataclass(frozen=True)
class DaclAceInfo:
    """Normalized representation of a Windows ACE for strict validation & unit testing."""

    ace_type: int
    ace_flags: int
    mask: int
    sid: str


@dataclass(frozen=True)
class HelperResultPayload:
    """Sanitized JSON-serializable result returned from the elevated helper."""

    outcome: str
    success: bool
    tunnel_name: str = ""
    service_state: str = "Unknown"
    adapter_present: bool = False
    adapter_checked: bool = False
    runtime_file_retained: bool = False
    retained_path: str = ""
    exit_code: int = 0
    detail: str = ""

    def sanitized(self) -> HelperResultPayload:
        """Return a strictly constrained, scrubbed copy safe for IPC/logging."""
        clean_outcome = self.outcome.strip()
        if not SAFE_OUTCOME_RE.fullmatch(clean_outcome):
            clean_outcome = "invalid_outcome"

        clean_tunnel = ""
        if self.tunnel_name:
            clean_tunnel = (
                self.tunnel_name
                if SAFE_TUNNEL_NAME_RE.fullmatch(self.tunnel_name)
                else "[INVALID_TUNNEL]"
            )

        raw_state = sanitize_detail(self.service_state).strip()
        clean_state = raw_state if SAFE_STATE_RE.fullmatch(raw_state) else "Unknown"

        clean_retained = ""
        if self.retained_path:
            clean_retained = sanitize_detail(self.retained_path.replace("\r", " ").replace("\n", " "))

        clean_checked = bool(self.adapter_checked)
        clean_present = bool(self.adapter_present) if clean_checked else False

        return HelperResultPayload(
            outcome=clean_outcome,
            success=bool(self.success),
            tunnel_name=clean_tunnel,
            service_state=clean_state,
            adapter_present=clean_present,
            adapter_checked=clean_checked,
            runtime_file_retained=bool(self.runtime_file_retained),
            retained_path=clean_retained,
            exit_code=int(self.exit_code),
            detail=sanitize_detail(self.detail),
        )

    def to_json_bytes(self) -> bytes:
        return json.dumps(asdict(self.sanitized()), separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class ServiceInspection:
    """Structured snapshot read from Win32 Service Control Manager."""

    exists: bool
    service_name: str = ""
    state_code: int = 0
    state_name: str = "ABSENT"
    binary_path: str = ""
    start_name: str = ""


@dataclass(frozen=True)
class AdapterInspection:
    """Structured adapter inspection result from Windows IP Helper."""

    checked: bool
    present: bool
    detail: str = ""


@dataclass(frozen=True)
class RuntimeCleanupResult:
    """Structured decision and outcome from protected runtime file cleanup."""

    deleted: bool
    retained_path: str = ""
    reason: str = ""


# --- Sanitization & Input Validation ----------------------------------------


def sanitize_detail(text: str) -> str:
    """Scrub private keys, raw config blocks, control chars, and long tokens from output."""
    if not text:
        return ""
    flat = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    scrubbed = _SECRET_LINE_RE.sub(r"\1 = [REDACTED]", flat)
    scrubbed = _BASE64_KEY_RE.sub("[REDACTED_KEY]", scrubbed)
    scrubbed = _SECTION_TAG_RE.sub("[REDACTED_SECTION]", scrubbed)
    return scrubbed[:512]


def validate_tunnel_name(name: str) -> str:
    """Strictly validate a sanitized WireGuard tunnel name without mutating traversal strings."""
    if not isinstance(name, str) or not SAFE_TUNNEL_NAME_RE.fullmatch(name):
        raise HelperError(
            "Invalid tunnel name: must match ^[A-Za-z0-9_-]{1,32}$ without path separators.",
            exit_code=EXIT_INVALID_REQUEST,
        )
    return name


def validate_pipe_name(pipe_name: str) -> str:
    """Validate an elevated IPC pipe path against the strict expected prefix/token format."""
    if not isinstance(pipe_name, str) or not SAFE_PIPE_NAME_RE.fullmatch(pipe_name):
        raise HelperError(
            "Invalid named-pipe identifier format.",
            exit_code=EXIT_INVALID_REQUEST,
        )
    return pipe_name


def validate_telemetry_pipe_name(pipe_name: str) -> str:
    """Validate a telemetry IPC pipe path against the isolated `MyTunnelTel_` namespace."""
    if not isinstance(pipe_name, str) or not TELEMETRY_PIPE_NAME_RE.fullmatch(pipe_name):
        raise HelperError(
            "Invalid telemetry named-pipe identifier format.",
            exit_code=EXIT_INVALID_REQUEST,
        )
    return pipe_name


def resolve_contained_path(base_dir: Path, filename: str) -> Path:
    """Return `base_dir / filename` safely without dereferencing any leaf reparse point."""
    if not filename or any(sep in filename for sep in ("/", "\\", ":", "\x00")) or filename in (".", ".."):
        raise HelperError("Filename contains disallowed path characters.", exit_code=EXIT_INVALID_REQUEST)
    base_resolved = base_dir.resolve()
    target_path = base_resolved / filename
    if target_path.parent != base_resolved or target_path.name != filename:
        raise HelperError("Resolved path escaped protected directory.", exit_code=EXIT_INVALID_REQUEST)
    return target_path


def validate_config_safety(raw_text: str) -> str:
    """Verify no forbidden script/routing directives or oversized payload exist."""
    if not raw_text or not raw_text.strip():
        raise HelperError("Configuration payload is empty.", exit_code=EXIT_CONFIG_VALIDATION)
    if len(raw_text.encode("utf-8")) > MAX_PIPE_PAYLOAD_BYTES:
        raise HelperError("Configuration payload exceeds maximum allowed size.", exit_code=EXIT_CONFIG_VALIDATION)

    has_interface = False
    has_peer = False
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            if sec == "interface":
                has_interface = True
            elif sec == "peer":
                has_peer = True
            else:
                raise HelperError(
                    f"Unsupported section on line {line_no}.",
                    exit_code=EXIT_CONFIG_VALIDATION,
                )
            continue
        if "=" not in line:
            raise HelperError(
                f"Malformed configuration line {line_no}.",
                exit_code=EXIT_CONFIG_VALIDATION,
            )
        key = line.split("=", 1)[0].strip()
        if key.lower() in FORBIDDEN_DIRECTIVES:
            raise HelperError(
                f"Unsafe directive '{key}' is blocked for security.",
                exit_code=EXIT_CONFIG_VALIDATION,
            )

    if not has_interface or not has_peer:
        raise HelperError(
            "Configuration must include both [Interface] and [Peer] sections.",
            exit_code=EXIT_CONFIG_VALIDATION,
        )
    return raw_text


# --- Process & DLL Search-Path Hardening ------------------------------------


def harden_process_dll_search(kernel32: object | None = None) -> None:
    """Restrict subsequent Win32 DLL loading to System32 and the application directory.

    Note: cannot retroactively harden DLLs already loaded before Python execution
    or during `import ctypes` (see module header note).
    """
    if sys.platform != "win32" and kernel32 is None:
        raise HelperPlatformError("DLL search-path hardening is only supported on Windows.")

    k32 = kernel32 if kernel32 is not None else ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        set_default_dirs = k32.SetDefaultDllDirectories  # type: ignore[attr-defined]
        if kernel32 is None:
            set_default_dirs.argtypes = [wintypes.DWORD] if wintypes is not None else [ctypes.c_uint32]
            set_default_dirs.restype = wintypes.BOOL if wintypes is not None else ctypes.c_int
        ok = set_default_dirs(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)
        if not ok:
            err = ctypes.get_last_error() if hasattr(ctypes, "get_last_error") else 0
            raise HelperPlatformError(f"SetDefaultDllDirectories failed (Win32 error {err}).")
    except AttributeError as exc:
        raise HelperPlatformError("SetDefaultDllDirectories API is unavailable on this host.") from exc


# --- Win32 Security, Directory, & Reparse-Point Validation ------------------


def _default_win32_check() -> None:
    if sys.platform != "win32":
        raise HelperPlatformError("Windows security APIs are unavailable on non-Windows platforms.")


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_uint32),
        ("dwHighDateTime", ctypes.c_uint32),
    ]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", ctypes.c_uint32),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", ctypes.c_uint32),
        ("nFileSizeHigh", ctypes.c_uint32),
        ("nFileSizeLow", ctypes.c_uint32),
        ("nNumberOfLinks", ctypes.c_uint32),
        ("nFileIndexHigh", ctypes.c_uint32),
        ("nFileIndexLow", ctypes.c_uint32),
    ]


class _FILE_DISPOSITION_INFO(ctypes.Structure):
    _fields_ = [("DeleteFile", ctypes.c_ubyte)]


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
        ("dwProcessId", ctypes.c_uint32),
        ("dwServiceFlags", ctypes.c_uint32),
    ]


class _QUERY_SERVICE_CONFIGW(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwStartType", ctypes.c_uint32),
        ("dwErrorControl", ctypes.c_uint32),
        ("lpBinaryPathName", ctypes.c_wchar_p),
        ("lpLoadOrderGroup", ctypes.c_wchar_p),
        ("dwTagId", ctypes.c_uint32),
        ("lpDependencies", ctypes.c_wchar_p),
        ("lpServiceStartName", ctypes.c_wchar_p),
        ("lpDisplayName", ctypes.c_wchar_p),
    ]


class _IP_ADAPTER_ADDRESSES_HDR(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_uint32),
        ("IfIndex", ctypes.c_uint32),
        ("Next", ctypes.c_void_p),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_wchar_p),
        ("Description", ctypes.c_wchar_p),
        ("FriendlyName", ctypes.c_wchar_p),
    ]


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", ctypes.c_uint32),
        ("AclBytesInUse", ctypes.c_uint32),
        ("AclBytesFree", ctypes.c_uint32),
    ]


class _ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_uint16),
        ("Mask", ctypes.c_uint32),
    ]


def _sid_pointer_to_string(advapi32: object, kernel32: object, sid_ptr: ctypes.c_void_p) -> str:
    str_ptr = ctypes.c_wchar_p()
    conv = advapi32.ConvertSidToStringSidW  # type: ignore[attr-defined]
    if isinstance(advapi32, ctypes.WinDLL):
        conv.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
        conv.restype = ctypes.c_int
    if not conv(sid_ptr, ctypes.byref(str_ptr)):
        raise UnsafeRuntimeDirectoryError(f"Failed to convert SID (error {ctypes.get_last_error()}).")
    try:
        return str_ptr.value or ""
    finally:
        kernel32.LocalFree(str_ptr)  # type: ignore[attr-defined]


def is_reparse_point(
    path: Path,
    *,
    allow_missing: bool = False,
    kernel32: object | None = None,
    get_last_error_fn: Callable[[], int] | None = None,
) -> bool:
    """Fail-closed reparse-point check using Win32 `GetFileAttributesW`.

    - `allow_missing=False`: raises `UnsafeRuntimeDirectoryError` on ANY failure
      (`INVALID_FILE_ATTRIBUTES`), including missing path or access denied.
    - `allow_missing=True`: returns `False` ONLY when Win32 reports
      `ERROR_FILE_NOT_FOUND` (2) or `ERROR_PATH_NOT_FOUND` (3); raises
      `UnsafeRuntimeDirectoryError` on all other attribute inspection failures.
    """
    if sys.platform != "win32" and kernel32 is None:
        raise HelperPlatformError("Win32 file attribute API is unavailable.")

    k32 = kernel32 if kernel32 is not None else ctypes.WinDLL("kernel32", use_last_error=True)
    err_fn = get_last_error_fn if get_last_error_fn is not None else ctypes.get_last_error

    try:
        get_attrs = k32.GetFileAttributesW  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("GetFileAttributesW API is unavailable.") from exc

    if kernel32 is None:
        get_attrs.argtypes = [ctypes.c_wchar_p]
        get_attrs.restype = ctypes.c_uint32

    attrs = get_attrs(str(path))
    if attrs == INVALID_FILE_ATTRIBUTES:
        err = int(err_fn())
        if allow_missing and err in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
            return False
        raise UnsafeRuntimeDirectoryError(
            f"Failed to inspect file attributes for '{path}' (Win32 error {err})."
        )
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def validate_dacl_entries(
    dir_path: Path,
    owner_sid: str,
    dacl_protected: bool,
    aces: list[DaclAceInfo] | None,
) -> None:
    """Strictly validate directory owner, protected DACL flag, and explicit FullControl ACEs."""
    if owner_sid not in ALLOWED_RUNTIME_SIDS:
        raise UnsafeRuntimeDirectoryError(
            f"Unsafe owner '{owner_sid}' on '{dir_path}' (expected SYSTEM or Administrators)."
        )
    if not dacl_protected:
        raise UnsafeRuntimeDirectoryError(
            f"Directory '{dir_path}' DACL is not protected against inheritance."
        )
    if aces is None or len(aces) == 0:
        raise UnsafeRuntimeDirectoryError(
            f"Directory '{dir_path}' has a missing or empty DACL."
        )

    seen_full_control_sids: set[str] = set()
    for ace in aces:
        if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE:
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected ACE type {ace.ace_type} on '{dir_path}'."
            )
        if ace.sid not in ALLOWED_RUNTIME_SIDS:
            raise UnsafeRuntimeDirectoryError(
                f"Unauthorized SID '{ace.sid}' found in DACL of '{dir_path}'."
            )
        if ace.sid in seen_full_control_sids:
            raise UnsafeRuntimeDirectoryError(
                f"Duplicate or conflicting ACE found for '{ace.sid}' on '{dir_path}'."
            )
        if ace.ace_flags & INHERITED_ACE:
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected inherited ACE for '{ace.sid}' on '{dir_path}'."
            )
        if ace.ace_flags & INHERIT_ONLY_ACE:
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected INHERIT_ONLY_ACE for '{ace.sid}' on '{dir_path}'."
            )
        if ace.ace_flags & NO_PROPAGATE_INHERIT_ACE:
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected NO_PROPAGATE_INHERIT_ACE for '{ace.sid}' on '{dir_path}'."
            )
        if (ace.ace_flags & REQUIRED_INHERIT_FLAGS) != REQUIRED_INHERIT_FLAGS:
            raise UnsafeRuntimeDirectoryError(
                f"ACE for '{ace.sid}' on '{dir_path}' is missing OI|CI inheritance flags."
            )
        if ace.ace_flags != REQUIRED_INHERIT_FLAGS:
            raise UnsafeRuntimeDirectoryError(
                f"Unsupported ACE flags ({ace.ace_flags:#x}) for '{ace.sid}' on '{dir_path}'."
            )

        if ace.mask not in (FILE_ALL_ACCESS, GENERIC_ALL, FILE_ALL_ACCESS | GENERIC_ALL):
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected or incomplete permission mask ({ace.mask:#x}) for '{ace.sid}' on '{dir_path}'."
            )
        seen_full_control_sids.add(ace.sid)

    if seen_full_control_sids != ALLOWED_RUNTIME_SIDS:
        missing = sorted(ALLOWED_RUNTIME_SIDS - seen_full_control_sids)
        raise UnsafeRuntimeDirectoryError(
            f"Directory '{dir_path}' is missing FullControl ACE(s) for: {', '.join(missing)}."
        )


def _validate_directory_handle(dir_path: Path, kernel32: object, advapi32: object) -> None:
    """Open `dir_path` with `FILE_FLAG_OPEN_REPARSE_POINT` and validate attributes/owner/DACL."""
    kernel32.CreateFileW.argtypes = [  # type: ignore[attr-defined]
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p  # type: ignore[attr-defined]

    handle = kernel32.CreateFileW(  # type: ignore[attr-defined]
        str(dir_path),
        READ_CONTROL | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise UnsafeRuntimeDirectoryError(
            f"Unable to open directory handle for '{dir_path}' (error {ctypes.get_last_error()})."
        )

    sec_desc = ctypes.c_void_p()
    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        kernel32.GetFileInformationByHandle.argtypes = [  # type: ignore[attr-defined]
            ctypes.c_void_p,
            ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
        ]
        kernel32.GetFileInformationByHandle.restype = ctypes.c_int  # type: ignore[attr-defined]
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):  # type: ignore[attr-defined]
            raise UnsafeRuntimeDirectoryError(
                f"GetFileInformationByHandle failed on '{dir_path}' (error {ctypes.get_last_error()})."
            )
        if not (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY):
            raise UnsafeRuntimeDirectoryError(f"Path '{dir_path}' is not a directory.")
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise UnsafeRuntimeDirectoryError(
                f"Security violation: '{dir_path}' is a reparse point / junction / symlink."
            )

        owner_sid = ctypes.c_void_p()
        dacl_ptr = ctypes.c_void_p()
        advapi32.GetSecurityInfo.argtypes = [  # type: ignore[attr-defined]
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetSecurityInfo.restype = ctypes.c_uint32  # type: ignore[attr-defined]
        rc = advapi32.GetSecurityInfo(  # type: ignore[attr-defined]
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sec_desc),
        )
        if rc != 0:
            raise UnsafeRuntimeDirectoryError(
                f"GetSecurityInfo failed on '{dir_path}' (error {rc})."
            )

        owner_str = _sid_pointer_to_string(advapi32, kernel32, owner_sid)
        if not dacl_ptr.value:
            raise UnsafeRuntimeDirectoryError(f"Directory '{dir_path}' has a NULL DACL.")

        control = ctypes.c_uint16(0)
        revision = ctypes.c_uint32(0)
        advapi32.GetSecurityDescriptorControl.argtypes = [  # type: ignore[attr-defined]
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint16),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int  # type: ignore[attr-defined]
        if not advapi32.GetSecurityDescriptorControl(  # type: ignore[attr-defined]
            sec_desc, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise UnsafeRuntimeDirectoryError("Failed to read security descriptor control flags.")

        acl_info = _ACL_SIZE_INFORMATION()
        advapi32.GetAclInformation.argtypes = [  # type: ignore[attr-defined]
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        advapi32.GetAclInformation.restype = ctypes.c_int  # type: ignore[attr-defined]
        if not advapi32.GetAclInformation(  # type: ignore[attr-defined]
            dacl_ptr, ctypes.byref(acl_info), ctypes.sizeof(acl_info), 2
        ):
            raise UnsafeRuntimeDirectoryError("GetAclInformation failed.")

        advapi32.GetAce.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]  # type: ignore[attr-defined]
        advapi32.GetAce.restype = ctypes.c_int  # type: ignore[attr-defined]
        parsed_aces: list[DaclAceInfo] = []
        for ace_idx in range(acl_info.AceCount):
            ace_ptr = ctypes.c_void_p()
            if not advapi32.GetAce(dacl_ptr, ace_idx, ctypes.byref(ace_ptr)):  # type: ignore[attr-defined]
                raise UnsafeRuntimeDirectoryError("GetAce failed while inspecting DACL.")
            ace_hdr = ctypes.cast(ace_ptr, ctypes.POINTER(_ACCESS_ALLOWED_ACE)).contents
            if ace_hdr.AceType != ACCESS_ALLOWED_ACE_TYPE:
                raise UnsafeRuntimeDirectoryError(
                    f"Unexpected ACE type {ace_hdr.AceType} on '{dir_path}'."
                )
            sid_addr = ctypes.c_void_p(ace_ptr.value + 8)
            ace_sid_str = _sid_pointer_to_string(advapi32, kernel32, sid_addr)
            parsed_aces.append(
                DaclAceInfo(
                    ace_type=ace_hdr.AceType,
                    ace_flags=ace_hdr.AceFlags,
                    mask=ace_hdr.Mask,
                    sid=ace_sid_str,
                )
            )

        validate_dacl_entries(
            dir_path=dir_path,
            owner_sid=owner_str,
            dacl_protected=bool(control.value & SE_DACL_PROTECTED),
            aces=parsed_aces,
        )
    finally:
        if sec_desc.value:
            kernel32.LocalFree(sec_desc)  # type: ignore[attr-defined]
        kernel32.CloseHandle(handle)  # type: ignore[attr-defined]


def validate_existing_protected_directory(
    dir_path: Path,
    *,
    win32_ops: object | None = None,
) -> None:
    """Validate an already-existing protected directory without creating it."""
    if win32_ops is not None:
        fn = getattr(win32_ops, "validate_existing_protected_directory", None)
        if fn is not None:
            fn(dir_path)
            return
        win32_ops.ensure_protected_directory(dir_path)  # type: ignore[attr-defined]
        return

    _default_win32_check()
    if not dir_path.exists():
        raise UnsafeRuntimeDirectoryError(f"Protected directory '{dir_path}' does not exist.")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    _validate_directory_handle(dir_path, kernel32, advapi32)


def ensure_protected_directory(
    dir_path: Path,
    *,
    win32_ops: object | None = None,
) -> None:
    """Create `dir_path` atomically with protected SDDL or validate existing handle strictly."""
    if win32_ops is not None:
        win32_ops.ensure_protected_directory(dir_path)  # type: ignore[attr-defined]
        return

    _default_win32_check()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    sd_ptr = ctypes.c_void_p()
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        RUNTIME_DIR_SDDL, 1, ctypes.byref(sd_ptr), None
    ):
        raise UnsafeRuntimeDirectoryError(
            f"Failed to construct protected SDDL (error {ctypes.get_last_error()})."
        )

    try:
        sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd_ptr, 0)
        kernel32.CreateDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(_SECURITY_ATTRIBUTES)]
        kernel32.CreateDirectoryW.restype = ctypes.c_int

        created = kernel32.CreateDirectoryW(str(dir_path), ctypes.byref(sa))
        if not created:
            err = ctypes.get_last_error()
            if err != ERROR_ALREADY_EXISTS:
                raise UnsafeRuntimeDirectoryError(
                    f"CreateDirectoryW failed for '{dir_path}' (Win32 error {err})."
                )
    finally:
        if sd_ptr.value:
            kernel32.LocalFree(sd_ptr)

    _validate_directory_handle(dir_path, kernel32, advapi32)


# Official Windows Known Folder GUIDs (KnownFolders.h) — never trust ProgramFiles/ProgramData env vars.
FOLDERID_PROGRAM_FILES = "{905E63B6-C1BF-494E-B29C-65B732D3D21A}"
FOLDERID_PROGRAM_FILES_X64 = "{6D809377-6AF0-444B-8957-A3773F02200E}"
FOLDERID_PROGRAM_FILES_X86 = "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"
FOLDERID_PROGRAM_DATA = "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}"


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def resolve_known_folder_path(
    folder_id_guid: str,
    *,
    label: str,
    shell32: object | None = None,
    ole32: object | None = None,
    kernel32: object | None = None,
    allow_missing: bool = False,
) -> Path:
    """Resolve a Windows Known Folder via `SHGetKnownFolderPath` and validate fail-closed.

    Never falls back to environment variables (`ProgramFiles`, `ProgramData`, etc.).
    """
    if sys.platform != "win32" and shell32 is None:
        raise HelperPlatformError(f"SHGetKnownFolderPath unavailable for {label} on non-Windows host.")

    sh = shell32 if shell32 is not None else ctypes.WinDLL("shell32", use_last_error=True)
    ol = ole32 if ole32 is not None else ctypes.WinDLL("ole32", use_last_error=True)
    if isinstance(sh, ctypes.WinDLL):
        sh.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        sh.SHGetKnownFolderPath.restype = ctypes.c_int32
    if isinstance(ol, ctypes.WinDLL):
        ol.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ol.CoTaskMemFree.restype = None

    raw_bytes = uuid.UUID(folder_id_guid).bytes_le
    guid = _GUID.from_buffer_copy(raw_bytes)
    path_ptr = ctypes.c_void_p()
    try:
        hr = int(sh.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path_ptr)))  # type: ignore[attr-defined]
    except Exception as exc:
        raise HelperPlatformError(
            f"SHGetKnownFolderPath failed for {label} ({type(exc).__name__})."
        ) from exc

    if hr != 0 or not path_ptr.value:
        if path_ptr.value:
            ol.CoTaskMemFree(path_ptr)  # type: ignore[attr-defined]
        raise HelperPlatformError(f"SHGetKnownFolderPath failed for {label} (HRESULT {hr:#x}).")

    try:
        raw_path = ctypes.wstring_at(path_ptr.value)
    finally:
        ol.CoTaskMemFree(path_ptr)  # type: ignore[attr-defined]

    if (
        not raw_path
        or "\x00" in raw_path
        or "\r" in raw_path
        or "\n" in raw_path
        or raw_path.startswith("\\\\")
        or (len(raw_path) > 2 and ":" in raw_path[2:])
    ):
        raise UnsafeRuntimeDirectoryError(f"Known folder {label} returned an invalid path.")
    resolved = Path(raw_path)
    if not resolved.is_absolute() or ".." in resolved.parts:
        raise UnsafeRuntimeDirectoryError(f"Known folder {label} returned a non-absolute or traversal path.")
    if not allow_missing and (not resolved.exists() or not resolved.is_dir()):
        raise UnsafeRuntimeDirectoryError(f"Known folder {label} path does not exist or is not a directory.")
    if sys.platform == "win32" or kernel32 is not None:
        if is_reparse_point(resolved, allow_missing=allow_missing, kernel32=kernel32):
            raise UnsafeRuntimeDirectoryError(f"Known folder {label} path '{resolved}' is a reparse point.")
    return resolved


def get_trusted_program_data_root() -> Path:
    """Resolve `ProgramData` authoritatively via `SHGetKnownFolderPath` (fail-closed)."""
    return resolve_known_folder_path(FOLDERID_PROGRAM_DATA, label="ProgramData")


def get_trusted_program_files_root() -> Path:
    """Resolve `ProgramFiles` authoritatively via `SHGetKnownFolderPath` (fail-closed)."""
    return resolve_known_folder_path(FOLDERID_PROGRAM_FILES, label="ProgramFiles")


def get_trusted_program_files_roots() -> tuple[Path, ...]:
    """Resolve authoritative Program Files directories via `SHGetKnownFolderPath`."""
    primary = get_trusted_program_files_root()
    candidates: list[Path] = [primary]
    seen: set[str] = {os.path.normcase(str(primary))}
    for guid, label in (
        (FOLDERID_PROGRAM_FILES_X64, "ProgramFilesX64"),
        (FOLDERID_PROGRAM_FILES_X86, "ProgramFilesX86"),
    ):
        try:
            extra = resolve_known_folder_path(guid, label=label, allow_missing=False)
        except HelperError:
            continue
        norm = os.path.normcase(str(extra))
        if norm not in seen:
            seen.add(norm)
            candidates.append(extra)
    return tuple(candidates)


def ensure_secure_runtime_hierarchy(
    program_data_root: Path | None = None,
    *,
    win32_ops: object | None = None,
) -> Path:
    """Safely create and validate `C:\\ProgramData\\MyTunnel\\runtime` component by component."""
    root = program_data_root if program_data_root is not None else get_trusted_program_data_root()
    if not root.exists() or not root.is_dir():
        raise UnsafeRuntimeDirectoryError(f"ProgramData base path '{root}' does not exist.")
    if win32_ops is None:
        if is_reparse_point(root, allow_missing=False):
            raise UnsafeRuntimeDirectoryError(f"ProgramData base '{root}' is a reparse point.")
    elif getattr(win32_ops, "is_reparse_point", None) and win32_ops.is_reparse_point(root):  # type: ignore[attr-defined]
        raise UnsafeRuntimeDirectoryError(f"ProgramData base '{root}' is a reparse point.")

    app_dir = root / "MyTunnel"
    runtime_dir = app_dir / "runtime"
    ensure_protected_directory(app_dir, win32_ops=win32_ops)
    ensure_protected_directory(runtime_dir, win32_ops=win32_ops)
    return runtime_dir


# --- Machine-Scoped DPAPI Helpers -------------------------------------------


def protect_runtime_config(
    config_bytes: bytes,
    tunnel_name: str,
    protect_fn: Callable[[bytes, str, bool], bytes] | None = None,
) -> bytes:
    """Encrypt validated config bytes with `CRYPTPROTECT_LOCAL_MACHINE` and `szDataDescr=tunnel_name`."""
    safe_name = validate_tunnel_name(tunnel_name)
    text = config_bytes.decode("utf-8", errors="strict")
    validate_config_safety(text)

    if protect_fn is not None:
        return protect_fn(config_bytes, safe_name, True)

    _default_win32_check()

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    src = (ctypes.c_ubyte * len(config_bytes)).from_buffer_copy(config_bytes)
    in_blob = DATA_BLOB(len(config_bytes), src)
    out_blob = DATA_BLOB()

    flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        safe_name,
        None,
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    ):
        raise HelperError(
            f"Machine-scoped DPAPI encryption failed (Win32 error {ctypes.get_last_error()}).",
            exit_code=EXIT_PLATFORM_UNAVAILABLE,
        )

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


# --- Handle-Based Runtime File Operations & Authoritative Cleanup -----------


def _normalize_win32_final_path(raw_path: str) -> str:
    if raw_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_path[8:]
    if raw_path.startswith("\\\\?\\"):
        return raw_path[4:]
    return raw_path


def _resolve_kernel32(kernel32: object | None = None) -> tuple[object, Callable[[], int]]:
    if kernel32 is not None:
        return kernel32, getattr(kernel32, "get_last_error", ctypes.get_last_error)
    _default_win32_check()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    return k32, ctypes.get_last_error


def _configure_file_kernel32_api(k32: object) -> None:
    """Bind Win32 API signatures on real `kernel32` WinDLL without mutating mock methods."""
    if not isinstance(k32, ctypes.WinDLL):
        return
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.GetFileType.argtypes = [ctypes.c_void_p]
    k32.GetFileType.restype = ctypes.c_uint32
    k32.GetFileInformationByHandle.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    k32.GetFileInformationByHandle.restype = ctypes.c_int
    k32.GetFinalPathNameByHandleW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    k32.GetFinalPathNameByHandleW.restype = ctypes.c_uint32
    k32.GetFileSizeEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int64)]
    k32.GetFileSizeEx.restype = ctypes.c_int
    k32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = ctypes.c_int
    k32.SetFileInformationByHandle.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    k32.SetFileInformationByHandle.restype = ctypes.c_int
    if hasattr(k32, "GetNamedPipeServerProcessId"):
        k32.GetNamedPipeServerProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        k32.GetNamedPipeServerProcessId.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int


def _open_and_validate_regular_file_handle(
    file_path: Path,
    *,
    desired_access: int,
    share_mode: int,
    allow_missing: bool,
    kernel32: object | None = None,
) -> tuple[object, _BY_HANDLE_FILE_INFORMATION] | None:
    """Open `file_path` without following reparse points and validate the opened handle."""
    k32, err_fn = _resolve_kernel32(kernel32)
    try:
        create_file = k32.CreateFileW  # type: ignore[attr-defined]
        get_file_type = k32.GetFileType  # type: ignore[attr-defined]
        get_info = k32.GetFileInformationByHandle  # type: ignore[attr-defined]
        get_final_path = k32.GetFinalPathNameByHandleW  # type: ignore[attr-defined]
        close_handle = k32.CloseHandle  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("Required Win32 handle inspection APIs are unavailable.") from exc

    _configure_file_kernel32_api(k32)

    handle = create_file(
        str(file_path),
        desired_access,
        share_mode,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        err = int(err_fn())
        if allow_missing and err in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
            return None
        raise UnsafeRuntimeDirectoryError(
            f"Unable to safely open runtime file '{file_path}' (Win32 error {err})."
        )

    keep_open = False
    try:
        if get_file_type(handle) != FILE_TYPE_DISK:
            raise UnsafeRuntimeDirectoryError(
                f"Expected regular disk file at '{file_path}'."
            )

        info = _BY_HANDLE_FILE_INFORMATION()
        if not get_info(handle, ctypes.byref(info)):
            raise UnsafeRuntimeDirectoryError(
                f"GetFileInformationByHandle failed for '{file_path}' (Win32 error {err_fn()})."
            )
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise UnsafeRuntimeDirectoryError(
                f"Security violation: '{file_path}' is a reparse point / junction / symlink."
            )
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY:
            raise UnsafeRuntimeDirectoryError(
                f"Expected regular file at '{file_path}', found directory."
            )
        if info.nNumberOfLinks != 1:
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected link count ({info.nNumberOfLinks}) on '{file_path}'."
            )

        buf = ctypes.create_unicode_buffer(1024)
        final_len = int(get_final_path(handle, buf, len(buf), VOLUME_NAME_DOS))
        if final_len == 0 or final_len >= len(buf):
            raise UnsafeRuntimeDirectoryError(
                f"GetFinalPathNameByHandleW failed for '{file_path}' (Win32 error {err_fn()})."
            )
        resolved_handle_path = _normalize_win32_final_path(buf.value)
        expected_resolved_path = str(file_path.parent.resolve() / file_path.name)
        if os.path.normcase(resolved_handle_path) != os.path.normcase(expected_resolved_path):
            raise UnsafeRuntimeDirectoryError(
                f"Handle final path mismatch for '{file_path}' (possible path substitution)."
            )

        keep_open = True
        return handle, info
    finally:
        if not keep_open:
            close_handle(handle)


def assert_safe_regular_file(
    file_path: Path,
    *,
    allow_missing: bool = False,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> bool:
    """Validate via non-reparse Win32 handle that `file_path` is a safe regular file."""
    if win32_ops is not None:
        if getattr(win32_ops, "is_reparse_point", None) and win32_ops.is_reparse_point(file_path):  # type: ignore[attr-defined]
            raise UnsafeRuntimeDirectoryError(f"Refusing reparse point / symlink '{file_path}'.")
        custom_check = getattr(win32_ops, "assert_safe_regular_file", None)
        if custom_check is not None:
            return bool(custom_check(file_path, allow_missing=allow_missing))

    opened = _open_and_validate_regular_file_handle(
        file_path,
        desired_access=FILE_READ_ATTRIBUTES | READ_CONTROL,
        share_mode=FILE_SHARE_READ,
        allow_missing=allow_missing,
        kernel32=kernel32,
    )
    if opened is None:
        return False
    handle, _ = opened
    k32, _ = _resolve_kernel32(kernel32)
    try:
        return True
    finally:
        k32.CloseHandle(handle)  # type: ignore[attr-defined]


def read_safe_regular_file_bytes(
    file_path: Path,
    *,
    max_bytes: int = MAX_RUNTIME_FILE_BYTES,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> bytes:
    """Open, validate without following reparse points, and read from the locked handle."""
    if win32_ops is not None:
        if getattr(win32_ops, "is_reparse_point", None) and win32_ops.is_reparse_point(file_path):  # type: ignore[attr-defined]
            raise UnsafeRuntimeDirectoryError(f"Refusing reparse point / symlink '{file_path}'.")
        custom_read = getattr(win32_ops, "read_safe_regular_file_bytes", None)
        if custom_read is not None:
            return bytes(custom_read(file_path, max_bytes=max_bytes))

    k32, err_fn = _resolve_kernel32(kernel32)
    try:
        get_size = k32.GetFileSizeEx  # type: ignore[attr-defined]
        read_file = k32.ReadFile  # type: ignore[attr-defined]
        close_handle = k32.CloseHandle  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("Required Win32 file read APIs are unavailable.") from exc

    opened = _open_and_validate_regular_file_handle(
        file_path,
        desired_access=GENERIC_READ | FILE_READ_ATTRIBUTES | READ_CONTROL,
        share_mode=FILE_SHARE_READ,
        allow_missing=False,
        kernel32=k32,
    )
    assert opened is not None
    handle, _ = opened
    try:
        size_out = ctypes.c_int64(0)
        if not get_size(handle, ctypes.byref(size_out)):
            raise UnsafeRuntimeDirectoryError(
                f"GetFileSizeEx failed for '{file_path}' (Win32 error {err_fn()})."
            )
        file_size = int(size_out.value)
        if file_size < 0 or file_size > max_bytes:
            raise UnsafeRuntimeDirectoryError(
                f"Runtime file '{file_path}' size ({file_size}) exceeds allowed cap ({max_bytes})."
            )
        chunks: list[bytes] = []
        total = 0
        chunk_buf = (ctypes.c_ubyte * 16384)()
        bytes_read = ctypes.c_uint32(0)
        while True:
            if not read_file(handle, chunk_buf, len(chunk_buf), ctypes.byref(bytes_read), None):
                raise UnsafeRuntimeDirectoryError(
                    f"ReadFile failed for '{file_path}' (Win32 error {err_fn()})."
                )
            n = int(bytes_read.value)
            if n == 0:
                break
            total += n
            if total > max_bytes:
                raise UnsafeRuntimeDirectoryError(
                    f"Runtime file '{file_path}' exceeded max read cap ({max_bytes})."
                )
            chunks.append(bytes(chunk_buf[:n]))
        return b"".join(chunks)
    finally:
        close_handle(handle)


def delete_safe_regular_file(
    file_path: Path,
    *,
    allow_missing: bool = False,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> bool:
    """Open exclusively, validate on handle, and unlink via `SetFileInformationByHandle`."""
    if win32_ops is not None:
        if getattr(win32_ops, "is_reparse_point", None) and win32_ops.is_reparse_point(file_path):  # type: ignore[attr-defined]
            raise UnsafeRuntimeDirectoryError(f"Refusing reparse point / symlink '{file_path}'.")
        custom_del = getattr(win32_ops, "delete_safe_regular_file", None)
        if custom_del is not None:
            return bool(custom_del(file_path, allow_missing=allow_missing))

    k32, err_fn = _resolve_kernel32(kernel32)
    try:
        set_info = k32.SetFileInformationByHandle  # type: ignore[attr-defined]
        close_handle = k32.CloseHandle  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("SetFileInformationByHandle API is unavailable.") from exc

    opened = _open_and_validate_regular_file_handle(
        file_path,
        desired_access=DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        share_mode=0,
        allow_missing=allow_missing,
        kernel32=k32,
    )
    if opened is None:
        return False

    handle, _ = opened
    try:
        disp = _FILE_DISPOSITION_INFO(DeleteFile=1)
        if not set_info(handle, FILE_DISPOSITION_INFO_CLASS, ctypes.byref(disp), ctypes.sizeof(disp)):
            raise HelperError(
                f"Failed to mark runtime file '{file_path}' for deletion (Win32 error {err_fn()}).",
                exit_code=EXIT_CLEANUP_FAILED,
            )
    finally:
        if not close_handle(handle):
            raise HelperError(
                f"Failed closing runtime file handle during deletion (Win32 error {err_fn()}).",
                exit_code=EXIT_CLEANUP_FAILED,
            )
    return True


def inspect_service_via_scm(
    service_name: str,
    *,
    advapi32: object | None = None,
) -> ServiceInspection:
    """Authoritatively inspect a Windows service through Win32 SCM APIs."""
    a32 = advapi32 if advapi32 is not None else ctypes.WinDLL("advapi32", use_last_error=True)
    if advapi32 is None:
        _default_win32_check()

    err_fn = getattr(a32, "get_last_error", ctypes.get_last_error)
    try:
        open_scm = a32.OpenSCManagerW  # type: ignore[attr-defined]
        open_svc = a32.OpenServiceW  # type: ignore[attr-defined]
        query_status_ex = a32.QueryServiceStatusEx  # type: ignore[attr-defined]
        query_config = a32.QueryServiceConfigW  # type: ignore[attr-defined]
        close_svc_handle = a32.CloseServiceHandle  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("Win32 SCM inspection APIs are unavailable.") from exc

    if isinstance(a32, ctypes.WinDLL):
        open_scm.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        open_scm.restype = ctypes.c_void_p
        open_svc.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
        open_svc.restype = ctypes.c_void_p
        query_status_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        query_status_ex.restype = ctypes.c_int
        query_config.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        query_config.restype = ctypes.c_int
        close_svc_handle.argtypes = [ctypes.c_void_p]
        close_svc_handle.restype = ctypes.c_int

    scm = open_scm(None, None, SC_MANAGER_CONNECT)
    if not scm:
        raise HelperPlatformError(f"OpenSCManagerW failed (Win32 error {err_fn()}).")

    svc = None
    try:
        svc = open_svc(scm, service_name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)
        if not svc:
            err = int(err_fn())
            if err == ERROR_SERVICE_DOES_NOT_EXIST:
                return ServiceInspection(
                    exists=False,
                    service_name=service_name,
                    state_code=0,
                    state_name="ABSENT",
                )
            raise HelperError(
                f"SCM OpenServiceW failed for service inspection (Win32 error {err}).",
                exit_code=EXIT_PLATFORM_UNAVAILABLE,
            )

        status = _SERVICE_STATUS_PROCESS()
        needed = ctypes.c_uint32(0)
        if not query_status_ex(
            svc,
            SC_STATUS_PROCESS_INFO,
            ctypes.byref(status),
            ctypes.sizeof(status),
            ctypes.byref(needed),
        ):
            raise HelperError(
                f"QueryServiceStatusEx failed (Win32 error {err_fn()}).",
                exit_code=EXIT_PLATFORM_UNAVAILABLE,
            )

        cfg_needed = ctypes.c_uint32(0)
        query_config(svc, None, 0, ctypes.byref(cfg_needed))
        binary_path = ""
        start_name = ""
        if cfg_needed.value > 0:
            cfg_buf = (ctypes.c_ubyte * cfg_needed.value)()
            if not query_config(svc, cfg_buf, cfg_needed.value, ctypes.byref(cfg_needed)):
                raise HelperError(
                    f"QueryServiceConfigW failed (Win32 error {err_fn()}).",
                    exit_code=EXIT_PLATFORM_UNAVAILABLE,
                )
            cfg = ctypes.cast(cfg_buf, ctypes.POINTER(_QUERY_SERVICE_CONFIGW)).contents
            binary_path = cfg.lpBinaryPathName or ""
            start_name = cfg.lpServiceStartName or ""

        state_code = int(status.dwCurrentState)
        return ServiceInspection(
            exists=True,
            service_name=service_name,
            state_code=state_code,
            state_name=_SERVICE_STATE_NAMES.get(state_code, f"STATE_{state_code}"),
            binary_path=binary_path,
            start_name=start_name,
        )
    finally:
        if svc:
            close_svc_handle(svc)
        close_svc_handle(scm)


def inspect_adapter_via_win32(
    tunnel_name: str,
    *,
    iphlpapi: object | None = None,
) -> AdapterInspection:
    """Authoritatively inspect Windows adapters via `iphlpapi!GetAdaptersAddresses`."""
    safe_name = validate_tunnel_name(tunnel_name)
    iph = iphlpapi if iphlpapi is not None else ctypes.WinDLL("iphlpapi", use_last_error=True)
    if iphlpapi is None:
        _default_win32_check()

    try:
        get_addrs = iph.GetAdaptersAddresses  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("GetAdaptersAddresses API is unavailable.") from exc

    if isinstance(iph, ctypes.WinDLL):
        get_addrs.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        get_addrs.restype = ctypes.c_uint32

    size = ctypes.c_uint32(0)
    rc = int(get_addrs(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES, None, None, ctypes.byref(size)))
    if rc == 0 and size.value == 0:
        return AdapterInspection(checked=True, present=False, detail="No adapters reported.")
    if rc != ERROR_BUFFER_OVERFLOW or size.value == 0:
        raise HelperPlatformError(f"GetAdaptersAddresses size probe failed (Win32 error {rc}).")

    buf = (ctypes.c_ubyte * size.value)()
    rc2 = int(get_addrs(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES, None, buf, ctypes.byref(size)))
    if rc2 != 0:
        raise HelperPlatformError(f"GetAdaptersAddresses read failed (Win32 error {rc2}).")

    ptr = ctypes.addressof(buf)
    while ptr:
        hdr = ctypes.cast(ptr, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_HDR)).contents
        fname = (hdr.FriendlyName or "").strip()
        desc = (hdr.Description or "").lower()
        if fname.lower() == safe_name.lower() and "wireguard" in desc:
            return AdapterInspection(
                checked=True,
                present=True,
                detail=f"WireGuard adapter '{safe_name}' is present.",
            )
        ptr = hdr.Next or 0

    return AdapterInspection(checked=True, present=False, detail="No matching WireGuard adapter found.")


def safe_delete_runtime_files(
    runtime_dir: Path,
    tunnel_name: str,
    *,
    service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
    adapter_inspector_fn: Callable[[str], AdapterInspection] | None = None,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> RuntimeCleanupResult:
    """Delete runtime `.conf.dpapi` and `.owner.json` ONLY after authoritative absence checks.

    Never accepts bare booleans as proof of removal; requires live/injected SCM service and
    adapter inspection probes to both succeed and independently confirm absence, then deletes
    via exclusive handle validation + `SetFileInformationByHandle(FileDispositionInfo)`.
    """
    safe_name = validate_tunnel_name(tunnel_name)
    validate_existing_protected_directory(runtime_dir, win32_ops=win32_ops)

    dpapi_path = resolve_contained_path(runtime_dir, f"{safe_name}.conf.dpapi")
    owner_path = resolve_contained_path(runtime_dir, f"{safe_name}.owner.json")
    expected_service_name = f"WireGuardTunnel${safe_name}"

    if service_inspector_fn is None or adapter_inspector_fn is None:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason="Authoritative service or adapter probe is missing; retaining runtime files.",
        )

    try:
        svc = service_inspector_fn(expected_service_name)
    except Exception as exc:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason=sanitize_detail(
                f"Authoritative service check failed ({type(exc).__name__}); retaining runtime files."
            ),
        )

    if not isinstance(svc, ServiceInspection) or (svc.service_name and svc.service_name != expected_service_name):
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason="Inconclusive service inspection result; retaining runtime files.",
        )
    if svc.exists is not False:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason=sanitize_detail(
                f"Service '{expected_service_name}' is still present ({svc.state_name}); retaining runtime files."
            ),
        )

    try:
        adapter = adapter_inspector_fn(safe_name)
    except Exception as exc:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason=sanitize_detail(
                f"Authoritative adapter check failed ({type(exc).__name__}); retaining runtime files."
            ),
        )

    if not isinstance(adapter, AdapterInspection) or not adapter.checked:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason="Adapter inspection was inconclusive; retaining runtime files.",
        )
    if adapter.present is not False:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason="WireGuard adapter is still present; retaining runtime files.",
        )

    try:
        for path in (dpapi_path, owner_path):
            delete_safe_regular_file(
                path,
                allow_missing=True,
                win32_ops=win32_ops,
                kernel32=kernel32,
            )
    except UnsafeRuntimeDirectoryError:
        raise
    except HelperError as exc:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason=sanitize_detail(str(exc)),
        )

    dpapi_remaining = assert_safe_regular_file(
        dpapi_path, allow_missing=True, win32_ops=win32_ops, kernel32=kernel32
    )
    owner_remaining = assert_safe_regular_file(
        owner_path, allow_missing=True, win32_ops=win32_ops, kernel32=kernel32
    )
    if dpapi_remaining or owner_remaining:
        return RuntimeCleanupResult(
            deleted=False,
            retained_path=str(dpapi_path),
            reason="Runtime files still exist after handle disposition.",
        )
    return RuntimeCleanupResult(
        deleted=True,
        retained_path="",
        reason="Runtime files removed via validated handles after confirmed service and adapter absence.",
    )


# --- Win32 SCM Ownership Verification Foundation ----------------------------


def parse_wireguard_tunnel_binary_path(binary_path: str) -> tuple[Path, Path] | None:
    """Parse `\"<wireguard.exe>\" /tunnelservice \"<config_path>\"` strictly."""
    if not binary_path or not binary_path.strip():
        return None
    try:
        tokens = shlex.split(binary_path, posix=False)
    except ValueError:
        return None
    if len(tokens) != 3:
        return None
    exe_token = tokens[0].strip('"')
    flag_token = tokens[1].strip('"')
    cfg_token = tokens[2].strip('"')
    if flag_token.lower() != "/tunnelservice":
        return None
    return Path(exe_token), Path(cfg_token)


def _verify_runtime_metadata_and_hash(
    runtime_dir: Path,
    safe_name: str,
    expected_service_name: str,
    *,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> tuple[bool, str]:
    """Validate handle-read `.owner.json` metadata against `.conf.dpapi` SHA-256."""
    expected_dpapi = resolve_contained_path(runtime_dir, f"{safe_name}.conf.dpapi")
    owner_path = resolve_contained_path(runtime_dir, f"{safe_name}.owner.json")
    try:
        owner_bytes = read_safe_regular_file_bytes(
            owner_path, win32_ops=win32_ops, kernel32=kernel32
        )
        dpapi_bytes = read_safe_regular_file_bytes(
            expected_dpapi, win32_ops=win32_ops, kernel32=kernel32
        )
    except HelperError as exc:
        return False, str(exc)

    try:
        owner_data = json.loads(owner_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, "Ownership metadata file is unreadable or corrupted."

    if not isinstance(owner_data, dict):
        return False, "Ownership metadata structure is invalid."

    recorded_hash = owner_data.get("runtime_dpapi_sha256")
    if (
        owner_data.get("managed_by") != "MyTunnel"
        or owner_data.get("tunnel_name") != safe_name
        or owner_data.get("service_name") != expected_service_name
        or not isinstance(recorded_hash, str)
        or not SHA256_HEX_RE.fullmatch(recorded_hash)
    ):
        return False, "Ownership metadata does not match target tunnel."

    actual_hash = hashlib.sha256(dpapi_bytes).hexdigest()
    if recorded_hash != actual_hash:
        return False, "Runtime DPAPI file hash does not match MyTunnel ownership record."

    return True, "Verified MyTunnel runtime ownership metadata."


def verify_orphaned_runtime_ownership(
    tunnel_name: str,
    runtime_dir: Path,
    *,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> tuple[bool, str, bool]:
    """Verify ownership metadata & DPAPI hash before cleaning orphaned runtime files.

    Returns `(verified_ok, reason, has_any_files)`. If neither `.conf.dpapi` nor
    `.owner.json` exists, returns `(True, ..., False)` cleanly. If either file exists
    without valid matching ownership metadata and hash, returns `(False, reason, True)`.
    """
    safe_name = validate_tunnel_name(tunnel_name)
    expected_service_name = f"WireGuardTunnel${safe_name}"

    try:
        validate_existing_protected_directory(runtime_dir, win32_ops=win32_ops)
    except UnsafeRuntimeDirectoryError as exc:
        return False, str(exc), True

    dpapi_path = resolve_contained_path(runtime_dir, f"{safe_name}.conf.dpapi")
    owner_path = resolve_contained_path(runtime_dir, f"{safe_name}.owner.json")
    try:
        has_dpapi = assert_safe_regular_file(
            dpapi_path, allow_missing=True, win32_ops=win32_ops, kernel32=kernel32
        )
        has_owner = assert_safe_regular_file(
            owner_path, allow_missing=True, win32_ops=win32_ops, kernel32=kernel32
        )
    except HelperError as exc:
        return False, str(exc), True

    if not has_dpapi and not has_owner:
        return True, "No orphaned runtime files present.", False

    ok, reason = _verify_runtime_metadata_and_hash(
        runtime_dir,
        safe_name,
        expected_service_name,
        win32_ops=win32_ops,
        kernel32=kernel32,
    )
    return ok, reason, True


def verify_service_ownership(
    tunnel_name: str,
    inspection: ServiceInspection,
    expected_wireguard_exe: Path,
    runtime_dir: Path,
    *,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> tuple[bool, str]:
    """Verify all 4 ownership factors + handle-validated protected runtime files."""
    safe_name = validate_tunnel_name(tunnel_name)
    expected_service_name = f"WireGuardTunnel${safe_name}"

    if not inspection.exists:
        return False, f"Service '{expected_service_name}' does not exist."
    if inspection.service_name != expected_service_name:
        return False, "Inspected SCM service name does not match target tunnel."

    parsed = parse_wireguard_tunnel_binary_path(inspection.binary_path)
    if parsed is None:
        return False, "Service binary path does not match WireGuard /tunnelservice format."

    exe_path, cfg_path = parsed
    if exe_path.resolve() != expected_wireguard_exe.resolve():
        return False, "Service executable path does not match verified WireGuard binary."

    try:
        validate_existing_protected_directory(runtime_dir, win32_ops=win32_ops)
    except UnsafeRuntimeDirectoryError as exc:
        return False, str(exc)

    expected_dpapi = resolve_contained_path(runtime_dir, f"{safe_name}.conf.dpapi")
    if (
        cfg_path.parent.resolve() != expected_dpapi.parent
        or os.path.normcase(cfg_path.name) != os.path.normcase(expected_dpapi.name)
    ):
        return False, "Service configuration path is outside MyTunnel's protected runtime directory."

    if inspection.start_name.lower() not in ("localsystem", r"nt authority\system"):
        return False, "Service account is not confirmed as LocalSystem."

    ok, reason = _verify_runtime_metadata_and_hash(
        runtime_dir,
        safe_name,
        expected_service_name,
        win32_ops=win32_ops,
        kernel32=kernel32,
    )
    if not ok:
        return False, reason
    return True, "Verified MyTunnel ownership."


# --- Hardened Named Pipe Client Framing -------------------------------------


def read_framed_pipe_message(read_exact_fn: Callable[[int], bytes]) -> bytes:
    """Read `[4B big-endian uint32 length][payload]` with strict size cap."""
    header = read_exact_fn(4)
    if len(header) != 4:
        raise HelperError("Incomplete named-pipe message header.", exit_code=EXIT_INVALID_REQUEST)
    msg_len = struct.unpack("!I", header)[0]
    if msg_len == 0 or msg_len > MAX_PIPE_PAYLOAD_BYTES:
        raise HelperError(
            f"Named-pipe payload size {msg_len} outside allowed range (1..{MAX_PIPE_PAYLOAD_BYTES}).",
            exit_code=EXIT_INVALID_REQUEST,
        )
    payload = read_exact_fn(msg_len)
    if len(payload) != msg_len:
        raise HelperError("Truncated named-pipe payload.", exit_code=EXIT_INVALID_REQUEST)
    return payload


def frame_pipe_message(payload: bytes) -> bytes:
    """Prefix a pipe message with a 4-byte big-endian length header."""
    if len(payload) > MAX_PIPE_PAYLOAD_BYTES:
        raise HelperError("Result payload exceeds maximum pipe frame size.", exit_code=EXIT_INVALID_REQUEST)
    return struct.pack("!I", len(payload)) + payload


def verify_named_pipe_server_pid(pipe_handle: int, expected_gui_pid: int, kernel32: object | None = None) -> None:
    """Verify the connected named-pipe server PID equals the expected GUI process ID."""
    if expected_gui_pid <= 0:
        raise HelperError("Invalid GUI PID specified.", exit_code=EXIT_INVALID_REQUEST)
    if sys.platform != "win32" and kernel32 is None:
        raise HelperPlatformError("Named-pipe PID verification requires Windows.")

    k32 = kernel32 if kernel32 is not None else ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        get_pid = k32.GetNamedPipeServerProcessId  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("GetNamedPipeServerProcessId API is unavailable on this host.") from exc

    if isinstance(k32, ctypes.WinDLL):
        get_pid.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        get_pid.restype = ctypes.c_int

    actual_pid = ctypes.c_uint32(0)
    if not get_pid(pipe_handle, ctypes.byref(actual_pid)):
        raise HelperError(
            f"GetNamedPipeServerProcessId failed (error {ctypes.get_last_error()}).",
            exit_code=EXIT_INVALID_REQUEST,
        )
    if actual_pid.value != expected_gui_pid:
        raise HelperError(
            "Named-pipe server PID mismatch (possible pipe spoofing rejected).",
            exit_code=EXIT_INVALID_REQUEST,
        )


# --- CLI Entrypoint & Step 3 IPC Orchestration ------------------------------


def _validate_wg_key_strict(value: str, label: str) -> str:
    cleaned = value.strip()
    if len(cleaned) != 44 or not cleaned.endswith("="):
        raise HelperError(f"{label} must be a valid 44-character base64 WireGuard key.", exit_code=EXIT_CONFIG_VALIDATION)
    try:
        raw = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise HelperError(f"{label} is not valid base64.", exit_code=EXIT_CONFIG_VALIDATION) from exc
    if len(raw) != 32:
        raise HelperError(f"{label} must decode to 32 bytes.", exit_code=EXIT_CONFIG_VALIDATION)
    return cleaned


def _validate_helper_cidr_list(raw: str, label: str) -> tuple[str, ...]:
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if not items:
        raise HelperError(f"{label} cannot be empty.", exit_code=EXIT_CONFIG_VALIDATION)
    for item in items:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise HelperError(f"{label} contains an invalid IP/CIDR entry.", exit_code=EXIT_CONFIG_VALIDATION) from exc
    return tuple(items)


def _validate_helper_endpoint(raw: str) -> str:
    endpoint = raw.strip()
    if not endpoint:
        raise HelperError("Peer Endpoint cannot be empty.", exit_code=EXIT_CONFIG_VALIDATION)
    if endpoint.startswith("["):
        end_bracket = endpoint.find("]")
        if end_bracket == -1 or not endpoint[end_bracket + 1 :].startswith(":"):
            raise HelperError("Peer Endpoint IPv6 format is invalid.", exit_code=EXIT_CONFIG_VALIDATION)
        host = endpoint[1:end_bracket]
        port_str = endpoint[end_bracket + 2 :]
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise HelperError("Peer Endpoint contains an invalid IPv6 address.", exit_code=EXIT_CONFIG_VALIDATION) from exc
    else:
        if ":" not in endpoint:
            raise HelperError("Peer Endpoint must include host:port.", exit_code=EXIT_CONFIG_VALIDATION)
        host, port_str = endpoint.rsplit(":", 1)
        host = host.strip()
        if not host or any(ch.isspace() for ch in host):
            raise HelperError("Peer Endpoint hostname/IP is invalid.", exit_code=EXIT_CONFIG_VALIDATION)
    try:
        port = int(port_str)
    except ValueError as exc:
        raise HelperError("Peer Endpoint port must be an integer.", exit_code=EXIT_CONFIG_VALIDATION) from exc
    if not (1 <= port <= 65535):
        raise HelperError("Peer Endpoint port must be between 1 and 65535.", exit_code=EXIT_CONFIG_VALIDATION)
    return endpoint


def validate_and_normalize_connect_config(raw_text: str) -> str:
    """Independently validate WireGuard config inside the elevated helper."""
    validate_config_safety(raw_text)
    raw_bytes = raw_text.encode("utf-8", errors="strict")
    if len(raw_bytes) > MAX_CONNECT_CONFIG_BYTES:
        raise HelperError(
            f"Configuration payload exceeds helper limit ({MAX_CONNECT_CONFIG_BYTES} bytes).",
            exit_code=EXIT_CONFIG_VALIDATION,
        )

    current_section: str | None = None
    interface_seen = 0
    interface_data: dict[str, str] = {}
    peers_data: list[dict[str, str]] = []

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            if sec == "interface":
                interface_seen += 1
                if interface_seen > 1:
                    raise HelperError("Only one [Interface] section is allowed.", exit_code=EXIT_CONFIG_VALIDATION)
                current_section = "interface"
            elif sec == "peer":
                peers_data.append({})
                current_section = "peer"
            else:
                raise HelperError(f"Unsupported section on line {line_no}.", exit_code=EXIT_CONFIG_VALIDATION)
            continue
        if current_section is None or "=" not in line:
            raise HelperError(f"Malformed configuration line {line_no}.", exit_code=EXIT_CONFIG_VALIDATION)
        raw_k, raw_v = line.split("=", 1)
        key = raw_k.strip()
        key_lower = key.lower()
        val = raw_v.strip()
        if key_lower in FORBIDDEN_DIRECTIVES:
            raise HelperError(f"Unsafe directive '{key}' is blocked.", exit_code=EXIT_CONFIG_VALIDATION)
        if current_section == "interface":
            if key_lower not in VALID_INTERFACE_KEYS or key_lower in interface_data:
                raise HelperError(f"Invalid or duplicate [Interface] directive on line {line_no}.", exit_code=EXIT_CONFIG_VALIDATION)
            interface_data[key_lower] = val
        else:
            if key_lower not in VALID_PEER_KEYS or key_lower in peers_data[-1]:
                raise HelperError(f"Invalid or duplicate [Peer] directive on line {line_no}.", exit_code=EXIT_CONFIG_VALIDATION)
            peers_data[-1][key_lower] = val

    if interface_seen != 1 or not peers_data:
        raise HelperError("Configuration must include [Interface] and at least one [Peer].", exit_code=EXIT_CONFIG_VALIDATION)
    if "privatekey" not in interface_data or "address" not in interface_data:
        raise HelperError("[Interface] must define PrivateKey and Address.", exit_code=EXIT_CONFIG_VALIDATION)

    priv = _validate_wg_key_strict(interface_data["privatekey"], "Interface PrivateKey")
    addrs = _validate_helper_cidr_list(interface_data["address"], "[Interface] Address")
    norm_lines = ["[Interface]", f"PrivateKey = {priv}", f"Address = {', '.join(addrs)}"]

    if "dns" in interface_data:
        dns_items = [item.strip() for item in interface_data["dns"].split(",") if item.strip()]
        if not dns_items:
            raise HelperError("DNS cannot be empty.", exit_code=EXIT_CONFIG_VALIDATION)
        for item in dns_items:
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise HelperError("DNS must contain valid IP addresses.", exit_code=EXIT_CONFIG_VALIDATION) from exc
        norm_lines.append(f"DNS = {', '.join(dns_items)}")
    if "mtu" in interface_data:
        try:
            mtu = int(interface_data["mtu"])
        except ValueError as exc:
            raise HelperError("MTU must be an integer.", exit_code=EXIT_CONFIG_VALIDATION) from exc
        if not (576 <= mtu <= 65535):
            raise HelperError("MTU out of valid range.", exit_code=EXIT_CONFIG_VALIDATION)
        norm_lines.append(f"MTU = {mtu}")
    if "listenport" in interface_data:
        try:
            lp = int(interface_data["listenport"])
        except ValueError as exc:
            raise HelperError("ListenPort must be an integer.", exit_code=EXIT_CONFIG_VALIDATION) from exc
        if not (1 <= lp <= 65535):
            raise HelperError("ListenPort out of valid range.", exit_code=EXIT_CONFIG_VALIDATION)
        norm_lines.append(f"ListenPort = {lp}")
    if "fwmark" in interface_data:
        norm_lines.append(f"FwMark = {interface_data['fwmark']}")

    for idx, peer in enumerate(peers_data, start=1):
        for req in ("publickey", "endpoint", "allowedips"):
            if req not in peer:
                raise HelperError(f"[Peer] #{idx} missing required {req}.", exit_code=EXIT_CONFIG_VALIDATION)
        pub = _validate_wg_key_strict(peer["publickey"], f"[Peer] #{idx} PublicKey")
        ep = _validate_helper_endpoint(peer["endpoint"])
        aips = _validate_helper_cidr_list(peer["allowedips"], f"[Peer] #{idx} AllowedIPs")
        norm_lines.extend(["", "[Peer]", f"PublicKey = {pub}"])
        if "presharedkey" in peer:
            psk = _validate_wg_key_strict(peer["presharedkey"], f"[Peer] #{idx} PresharedKey")
            norm_lines.append(f"PresharedKey = {psk}")
        norm_lines.extend([f"Endpoint = {ep}", f"AllowedIPs = {', '.join(aips)}"])
        if "persistentkeepalive" in peer:
            raw_ka = peer["persistentkeepalive"].strip()
            if raw_ka.lower() != "off":
                try:
                    ka = int(raw_ka)
                except ValueError as exc:
                    raise HelperError(f"[Peer] #{idx} PersistentKeepalive invalid.", exit_code=EXIT_CONFIG_VALIDATION) from exc
                if not (0 <= ka <= 65535):
                    raise HelperError(f"[Peer] #{idx} PersistentKeepalive out of range.", exit_code=EXIT_CONFIG_VALIDATION)
                norm_lines.append(f"PersistentKeepalive = {ka}")
            else:
                norm_lines.append("PersistentKeepalive = off")

    return "\n".join(norm_lines) + "\n"


def resolve_trusted_wireguard_exe(
    *,
    program_files_roots: tuple[Path, ...] | None = None,
    win32_ops: object | None = None,
    acl_check_fn: Callable[[Path], None] | None = None,
    exe_acl_check_fn: Callable[[Path], None] | None = None,
) -> Path:
    """Independently locate and ACL-verify `wireguard.exe` and its parent directories."""
    roots = program_files_roots if program_files_roots is not None else get_trusted_program_files_roots()

    candidates: list[Path] = []
    if sys.platform == "win32" and winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\WireGuardManager",
                0,
                winreg.KEY_READ,
            ) as key:
                raw_img, _ = winreg.QueryValueEx(key, "ImagePath")
                tokens = shlex.split(str(raw_img), posix=False)
                if tokens:
                    candidates.append(Path(tokens[0].strip('"')))
        except OSError:
            pass

    for pf_root in roots:
        candidates.append(pf_root / "WireGuard" / "wireguard.exe")

    for candidate in candidates:
        try:
            cand_parent = candidate.parent.resolve()
        except OSError:
            continue
        allowed_under_pf = any(
            cand_parent == (pf.resolve() / "WireGuard")
            and os.path.normcase(candidate.name) == "wireguard.exe"
            for pf in roots
        )
        if not allowed_under_pf:
            continue
        wg_dir = candidate.parent
        pf_parent = wg_dir.parent
        if win32_ops is not None and getattr(win32_ops, "is_reparse_point", None) is not None:
            if win32_ops.is_reparse_point(pf_parent) or win32_ops.is_reparse_point(wg_dir):  # type: ignore[attr-defined]
                raise UnsafeRuntimeDirectoryError(
                    f"WireGuard installation directory '{wg_dir}' is an unsafe reparse point."
                )
        elif sys.platform == "win32":
            if is_reparse_point(pf_parent, allow_missing=True) or is_reparse_point(
                wg_dir, allow_missing=True
            ):
                raise UnsafeRuntimeDirectoryError(
                    f"WireGuard installation directory '{wg_dir}' is an unsafe reparse point."
                )
        try:
            if win32_ops is None and sys.platform == "win32" and exe_acl_check_fn is None:
                # Single non-reparse handle checks regular disk file + owner + DACL (no TOCTOU).
                exists = _inspect_wireguard_exe_acl_win32(candidate, allow_missing=True)
            else:
                exists = assert_safe_regular_file(candidate, allow_missing=True, win32_ops=win32_ops)
            if exists:
                if win32_ops is None and sys.platform == "win32":
                    if is_reparse_point(pf_parent, allow_missing=False) or is_reparse_point(
                        wg_dir, allow_missing=False
                    ):
                        raise UnsafeRuntimeDirectoryError(
                            f"WireGuard parent directory chain for '{candidate}' is unsafe."
                        )
                if acl_check_fn is not None:
                    acl_check_fn(pf_parent)
                    acl_check_fn(wg_dir)
                elif sys.platform == "win32":
                    _inspect_wireguard_dir_acl_win32(pf_parent)
                    _inspect_wireguard_dir_acl_win32(wg_dir)
                else:
                    raise UnsafeRuntimeDirectoryError(
                        "WireGuard directory ACL verification requires Windows."
                    )
                if exe_acl_check_fn is not None:
                    exe_acl_check_fn(candidate)
                elif sys.platform != "win32":
                    raise UnsafeRuntimeDirectoryError(
                        "WireGuard executable ACL verification requires Windows."
                    )
                elif win32_ops is not None:
                    _inspect_wireguard_exe_acl_win32(candidate, allow_missing=False)
                return candidate
        except UnsafeRuntimeDirectoryError:
            raise

    raise HelperError(
        "Official wireguard.exe was not found in a protected Program Files directory.",
        exit_code=EXIT_SERVICE_INSTALL_FAILED,
    )


def validate_wireguard_install_dacl_entries(
    dir_path: Path,
    owner_sid: str,
    aces: list[DaclAceInfo] | None,
) -> None:
    """Validate that `Program Files\\WireGuard` cannot be modified by standard users.

    Allows Windows' standard Program Files inherited DACL (TrustedInstaller, SYSTEM,
    Administrators, inherit-only CREATOR OWNER, and read/execute-only Users / App Packages)
    while rejecting untrusted owners, empty DACLs, unauthorized allow SIDs, and any
    write/modify/delete/DACL-change permissions granted to non-privileged identities.
    """
    if owner_sid not in PRIVILEGED_WG_SIDS:
        raise UnsafeRuntimeDirectoryError(
            f"Unsafe owner '{owner_sid}' on WireGuard directory '{dir_path}'."
        )
    if not aces:
        raise UnsafeRuntimeDirectoryError(
            f"WireGuard directory '{dir_path}' has a missing or empty DACL."
        )
    for ace in aces:
        if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE:
            continue
        if ace.sid in PRIVILEGED_WG_SIDS:
            continue
        if ace.sid == CREATOR_OWNER_SID_STR:
            if not (ace.ace_flags & INHERIT_ONLY_ACE):
                raise UnsafeRuntimeDirectoryError(
                    f"CREATOR OWNER ACE on '{dir_path}' must be inherit-only."
                )
            continue
        if ace.sid in READ_ONLY_WG_SIDS:
            if ace.mask & WG_DISALLOWED_USER_WRITE_MASK:
                raise UnsafeRuntimeDirectoryError(
                    f"Non-privileged SID '{ace.sid}' has unsafe write rights on '{dir_path}'."
                )
            continue
        raise UnsafeRuntimeDirectoryError(
            f"Unauthorized allow SID '{ace.sid}' found on WireGuard directory '{dir_path}'."
        )


def validate_wireguard_executable_dacl_entries(
    exe_path: Path,
    owner_sid: str,
    aces: list[DaclAceInfo] | None,
) -> None:
    """Validate owner and DACL of `wireguard.exe` or `wg.exe` directly (fail-closed).

    Does not assume a protected parent directory guarantees a protected executable.
    Preserves legitimate Windows permissions for SYSTEM, Administrators, and
    TrustedInstaller, plus read/execute-only ACEs for Users / App Packages, while
    rejecting unexpected owners, NULL/empty DACLs, unknown ACE types or SIDs,
    effective CREATOR OWNER ACEs on files, and any write/modify/delete/WRITE_DAC/
    WRITE_OWNER/GENERIC_WRITE/GENERIC_ALL bit granted to untrusted identities.
    """
    if owner_sid not in PRIVILEGED_WG_SIDS:
        raise UnsafeRuntimeDirectoryError(
            f"Unsafe owner '{owner_sid}' on WireGuard executable '{exe_path}'."
        )
    if not aces:
        raise UnsafeRuntimeDirectoryError(
            f"WireGuard executable '{exe_path}' has a missing, NULL, or empty DACL."
        )
    for ace in aces:
        if ace.ace_type == 1:  # ACCESS_DENIED_ACE_TYPE restricts access only
            continue
        if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE:
            raise UnsafeRuntimeDirectoryError(
                f"Unexpected ACE type {ace.ace_type} on WireGuard executable '{exe_path}'."
            )
        if ace.sid in PRIVILEGED_WG_SIDS:
            continue
        if ace.sid == CREATOR_OWNER_SID_STR:
            if not (ace.ace_flags & INHERIT_ONLY_ACE):
                raise UnsafeRuntimeDirectoryError(
                    f"Effective CREATOR OWNER ACE rejected on WireGuard executable '{exe_path}'."
                )
            continue
        if ace.sid in READ_ONLY_WG_SIDS:
            if ace.mask & WG_DISALLOWED_USER_WRITE_MASK:
                raise UnsafeRuntimeDirectoryError(
                    f"Non-privileged SID '{ace.sid}' has unsafe write/modify/delete/ACL rights "
                    f"({ace.mask:#x}) on WireGuard executable '{exe_path}'."
                )
            continue
        raise UnsafeRuntimeDirectoryError(
            f"Unauthorized allow SID '{ace.sid}' found on WireGuard executable '{exe_path}'."
        )


def _read_handle_owner_and_dacl_aces(
    handle: object,
    target_path: Path,
    *,
    label: str,
    kernel32: object,
    advapi32: object,
) -> tuple[str, list[DaclAceInfo]]:
    """Read owner SID and DACL ACEs strictly from an already-opened Win32 handle."""
    if isinstance(kernel32, ctypes.WinDLL):
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
    if isinstance(advapi32, ctypes.WinDLL):
        advapi32.GetSecurityInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetSecurityInfo.restype = ctypes.c_uint32
        advapi32.GetAclInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        advapi32.GetAclInformation.restype = ctypes.c_int
        advapi32.GetAce.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetAce.restype = ctypes.c_int

    sec_desc = ctypes.c_void_p()
    owner_sid = ctypes.c_void_p()
    dacl_ptr = ctypes.c_void_p()
    rc = int(
        advapi32.GetSecurityInfo(  # type: ignore[attr-defined]
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sec_desc),
        )
    )
    if rc != 0:
        if sec_desc.value:
            kernel32.LocalFree(sec_desc)  # type: ignore[attr-defined]
        raise UnsafeRuntimeDirectoryError(f"GetSecurityInfo failed on {label} '{target_path}' (error {rc}).")

    try:
        if not owner_sid.value:
            raise UnsafeRuntimeDirectoryError(f"{label} '{target_path}' has a NULL owner SID.")
        owner_str = _sid_pointer_to_string(advapi32, kernel32, owner_sid)
        if not dacl_ptr.value:
            raise UnsafeRuntimeDirectoryError(f"{label} '{target_path}' has a NULL DACL.")

        acl_info = _ACL_SIZE_INFORMATION()
        if not advapi32.GetAclInformation(dacl_ptr, ctypes.byref(acl_info), ctypes.sizeof(acl_info), 2):  # type: ignore[attr-defined]
            raise UnsafeRuntimeDirectoryError(f"GetAclInformation failed on {label} '{target_path}'.")

        aces: list[DaclAceInfo] = []
        for idx in range(int(acl_info.AceCount)):
            ace_ptr = ctypes.c_void_p()
            if not advapi32.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)):  # type: ignore[attr-defined]
                raise UnsafeRuntimeDirectoryError(
                    f"GetAce failed while inspecting {label} '{target_path}' DACL."
                )
            ace_hdr = ctypes.cast(ace_ptr, ctypes.POINTER(_ACCESS_ALLOWED_ACE)).contents
            if ace_hdr.AceType in (ACCESS_ALLOWED_ACE_TYPE, 1):
                sid_str = _sid_pointer_to_string(advapi32, kernel32, ctypes.c_void_p(ace_ptr.value + 8))
                aces.append(DaclAceInfo(ace_hdr.AceType, ace_hdr.AceFlags, ace_hdr.Mask, sid_str))
            else:
                aces.append(DaclAceInfo(ace_hdr.AceType, ace_hdr.AceFlags, ace_hdr.Mask, ""))
        return owner_str, aces
    finally:
        if sec_desc.value:
            kernel32.LocalFree(sec_desc)  # type: ignore[attr-defined]


def _inspect_wireguard_exe_acl_win32(
    exe_path: Path,
    *,
    allow_missing: bool = False,
    kernel32: object | None = None,
    advapi32: object | None = None,
) -> bool:
    """Open `exe_path` without following reparse points and validate file type, owner, and DACL.

    All checks execute against the exact same opened handle (`share_mode=FILE_SHARE_READ`)
    to prevent TOCTOU replacement or write access between validation steps.
    """
    k32, _err_fn = _resolve_kernel32(kernel32)
    adv = advapi32 if advapi32 is not None else ctypes.WinDLL("advapi32", use_last_error=True)

    opened = _open_and_validate_regular_file_handle(
        exe_path,
        desired_access=READ_CONTROL | FILE_READ_ATTRIBUTES,
        share_mode=FILE_SHARE_READ,
        allow_missing=allow_missing,
        kernel32=k32,
    )
    if opened is None:
        return False

    handle, _info = opened
    try:
        owner_str, aces = _read_handle_owner_and_dacl_aces(
            handle,
            exe_path,
            label="WireGuard executable",
            kernel32=k32,
            advapi32=adv,
        )
        validate_wireguard_executable_dacl_entries(exe_path, owner_str, aces)
        return True
    finally:
        k32.CloseHandle(handle)  # type: ignore[attr-defined]


def _inspect_wireguard_dir_acl_win32(dir_path: Path) -> None:
    """Open handle to `dir_path` without following reparse points and validate its ACL."""
    _default_win32_check()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    _configure_file_kernel32_api(k32)

    handle = k32.CreateFileW(
        str(dir_path),
        READ_CONTROL | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise UnsafeRuntimeDirectoryError(
            f"Unable to open WireGuard directory '{dir_path}' (Win32 error {ctypes.get_last_error()})."
        )

    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise UnsafeRuntimeDirectoryError("GetFileInformationByHandle failed on WireGuard directory.")
        if not (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY):
            raise UnsafeRuntimeDirectoryError(f"WireGuard path '{dir_path}' is not a directory.")
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise UnsafeRuntimeDirectoryError(f"WireGuard directory '{dir_path}' is a reparse point.")

        owner_str, aces = _read_handle_owner_and_dacl_aces(
            handle,
            dir_path,
            label="WireGuard directory",
            kernel32=k32,
            advapi32=adv,
        )
        validate_wireguard_install_dacl_entries(dir_path, owner_str, aces)
    finally:
        k32.CloseHandle(handle)


def resolve_trusted_wg_exe(
    *,
    program_files_roots: tuple[Path, ...] | None = None,
    wireguard_exe_fn: Callable[[], Path] | None = None,
    win32_ops: object | None = None,
    acl_check_fn: Callable[[Path], None] | None = None,
    exe_acl_check_fn: Callable[[Path], None] | None = None,
) -> Path:
    """Resolve `wg.exe` strictly as the verified, ACL-checked sibling of protected `wireguard.exe`."""
    roots = program_files_roots if program_files_roots is not None else get_trusted_program_files_roots()

    try:
        wg_gui = (
            wireguard_exe_fn()
            if wireguard_exe_fn is not None
            else resolve_trusted_wireguard_exe(
                program_files_roots=roots,
                win32_ops=win32_ops,
                acl_check_fn=acl_check_fn,
                exe_acl_check_fn=exe_acl_check_fn,
            )
        )
    except UnsafeRuntimeDirectoryError:
        raise
    except HelperError as exc:
        raise HelperError(str(exc), exit_code=EXIT_WG_MISSING) from exc

    wg_gui_str = str(wg_gui)
    if not wg_gui_str or wg_gui_str.startswith("\\\\") or not wg_gui.is_absolute() or ".." in wg_gui.parts:
        raise UnsafeRuntimeDirectoryError("Verified wireguard.exe path is not a safe local absolute path.")

    wg_dir = wg_gui.parent
    wg_dir_resolved = wg_dir.resolve()
    contained_under_pf = any(
        wg_dir_resolved == (pf.resolve() / "WireGuard")
        and os.path.normcase(wg_gui.name) == "wireguard.exe"
        for pf in roots
    )
    if not contained_under_pf:
        raise UnsafeRuntimeDirectoryError(
            "Refusing wg.exe outside a protected Program Files\\WireGuard directory."
        )

    # Reject reparse points along the directory chain before trusting wg.exe
    pf_parent = wg_dir.parent
    if win32_ops is not None and getattr(win32_ops, "is_reparse_point", None) is not None:
        if win32_ops.is_reparse_point(pf_parent) or win32_ops.is_reparse_point(wg_dir):  # type: ignore[attr-defined]
            raise UnsafeRuntimeDirectoryError(
                f"WireGuard installation directory '{wg_dir}' is an unsafe reparse point."
            )
    elif sys.platform == "win32":
        if is_reparse_point(pf_parent, allow_missing=False) or is_reparse_point(wg_dir, allow_missing=False):
            raise UnsafeRuntimeDirectoryError(
                f"WireGuard installation directory '{wg_dir}' is an unsafe reparse point."
            )

    if acl_check_fn is not None:
        acl_check_fn(pf_parent)
        acl_check_fn(wg_dir)
    elif sys.platform == "win32":
        _inspect_wireguard_dir_acl_win32(pf_parent)
        _inspect_wireguard_dir_acl_win32(wg_dir)
    else:
        raise UnsafeRuntimeDirectoryError("WireGuard directory ACL verification requires Windows.")

    wg_cli = wg_dir / "wg.exe"
    if os.path.normcase(wg_cli.name) != "wg.exe" or wg_cli.parent.resolve() != wg_dir_resolved:
        raise UnsafeRuntimeDirectoryError("Resolved wg.exe path escaped WireGuard installation directory.")
    try:
        if win32_ops is None and sys.platform == "win32" and exe_acl_check_fn is None:
            # Single non-reparse handle checks regular disk file + owner + DACL (no TOCTOU).
            exists = _inspect_wireguard_exe_acl_win32(wg_cli, allow_missing=True)
        else:
            exists = assert_safe_regular_file(wg_cli, allow_missing=True, win32_ops=win32_ops)
            if exists:
                if exe_acl_check_fn is not None:
                    exe_acl_check_fn(wg_cli)
                elif sys.platform == "win32":
                    _inspect_wireguard_exe_acl_win32(wg_cli, allow_missing=False)
                else:
                    raise UnsafeRuntimeDirectoryError(
                        "WireGuard executable ACL verification requires Windows."
                    )
    except UnsafeRuntimeDirectoryError:
        raise
    if not exists:
        raise HelperError(
            "Official wg.exe was not found alongside verified wireguard.exe.",
            exit_code=EXIT_WG_MISSING,
        )
    return wg_cli


def write_safe_runtime_file(
    file_path: Path,
    data: bytes,
    *,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> None:
    """Safely replace `file_path` using non-reparse Win32 handle creation (`CREATE_NEW`)."""
    delete_safe_regular_file(file_path, allow_missing=True, win32_ops=win32_ops, kernel32=kernel32)

    if win32_ops is not None and getattr(win32_ops, "write_safe_runtime_file", None) is not None:
        win32_ops.write_safe_runtime_file(file_path, data)  # type: ignore[attr-defined]
        return

    k32, err_fn = _resolve_kernel32(kernel32)
    try:
        create_file = k32.CreateFileW  # type: ignore[attr-defined]
        get_file_type = k32.GetFileType  # type: ignore[attr-defined]
        get_info = k32.GetFileInformationByHandle  # type: ignore[attr-defined]
        get_final_path = k32.GetFinalPathNameByHandleW  # type: ignore[attr-defined]
        write_file = k32.WriteFile  # type: ignore[attr-defined]
        flush_file = k32.FlushFileBuffers  # type: ignore[attr-defined]
        close_handle = k32.CloseHandle  # type: ignore[attr-defined]
    except AttributeError as exc:
        raise HelperPlatformError("Required Win32 file write APIs are unavailable.") from exc

    if isinstance(k32, ctypes.WinDLL):
        _configure_file_kernel32_api(k32)
        write_file.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        write_file.restype = ctypes.c_int
        flush_file.argtypes = [ctypes.c_void_p]
        flush_file.restype = ctypes.c_int

    handle = create_file(
        str(file_path),
        GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        0,
        None,
        CREATE_NEW,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise UnsafeRuntimeDirectoryError(
            f"Unable to safely create runtime file '{file_path}' (Win32 error {err_fn()})."
        )

    try:
        if get_file_type(handle) != FILE_TYPE_DISK:
            raise UnsafeRuntimeDirectoryError(f"Expected regular disk file at '{file_path}'.")
        info = _BY_HANDLE_FILE_INFORMATION()
        if not get_info(handle, ctypes.byref(info)):
            raise UnsafeRuntimeDirectoryError(
                f"GetFileInformationByHandle failed after create (Win32 error {err_fn()})."
            )
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) or (
            info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY
        ):
            raise UnsafeRuntimeDirectoryError(
                f"Security violation: created path '{file_path}' is not a safe regular file."
            )
        buf = ctypes.create_unicode_buffer(1024)
        final_len = int(get_final_path(handle, buf, len(buf), VOLUME_NAME_DOS))
        if final_len == 0 or final_len >= len(buf):
            raise UnsafeRuntimeDirectoryError("GetFinalPathNameByHandleW failed after create.")
        resolved_handle_path = _normalize_win32_final_path(buf.value)
        expected_resolved_path = str(file_path.parent.resolve() / file_path.name)
        if os.path.normcase(resolved_handle_path) != os.path.normcase(expected_resolved_path):
            raise UnsafeRuntimeDirectoryError("Runtime file final path mismatch after create.")

        total = len(data)
        offset = 0
        while offset < total:
            chunk = data[offset : offset + 16384]
            c_buf = (ctypes.c_ubyte * len(chunk)).from_buffer_copy(chunk)
            written = ctypes.c_uint32(0)
            if not write_file(handle, c_buf, len(chunk), ctypes.byref(written), None) or written.value == 0:
                raise HelperError(
                    f"WriteFile failed on runtime file '{file_path}' (Win32 error {err_fn()}).",
                    exit_code=EXIT_SERVICE_INSTALL_FAILED,
                )
            offset += int(written.value)
        flush_file(handle)
    finally:
        close_handle(handle)


def _run_wireguard_exe(
    wireguard_exe: Path,
    args: list[str],
    *,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    timeout_s: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    runner = runner_fn or subprocess.run
    return runner(
        [str(wireguard_exe), *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )


def _safe_probe_adapter(
    adp_inspector: Callable[[str], AdapterInspection],
    safe_name: str,
) -> AdapterInspection:
    try:
        res = adp_inspector(safe_name)
        if isinstance(res, AdapterInspection):
            return res
    except Exception:
        pass
    return AdapterInspection(checked=False, present=False, detail="Adapter inspection failed.")


def execute_connect_operation(
    tunnel_name: str,
    config_bytes: bytes,
    *,
    program_data_root: Path | None = None,
    wireguard_exe_fn: Callable[[], Path] | None = None,
    service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
    adapter_inspector_fn: Callable[[str], AdapterInspection] | None = None,
    protect_fn: Callable[[bytes, str, bool], bytes] | None = None,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    win32_ops: object | None = None,
    kernel32: object | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    poll_attempts: int = 25,
) -> HelperResultPayload:
    """Validate config, write machine-DPAPI runtime blob, start service, and verify adapter."""
    safe_name = validate_tunnel_name(tunnel_name)
    raw_text = config_bytes.decode("utf-8", errors="strict")
    normalized_text = validate_and_normalize_connect_config(raw_text)
    normalized_bytes = normalized_text.encode("utf-8")

    wg_exe = (wireguard_exe_fn or (lambda: resolve_trusted_wireguard_exe(win32_ops=win32_ops)))()
    svc_inspector = service_inspector_fn or inspect_service_via_scm
    adp_inspector = adapter_inspector_fn or inspect_adapter_via_win32
    expected_service = f"WireGuardTunnel${safe_name}"

    runtime_dir = ensure_secure_runtime_hierarchy(program_data_root=program_data_root, win32_ops=win32_ops)
    dpapi_path = resolve_contained_path(runtime_dir, f"{safe_name}.conf.dpapi")
    owner_path = resolve_contained_path(runtime_dir, f"{safe_name}.owner.json")

    # Collision check before touching existing services or runtime files
    existing_svc = svc_inspector(expected_service)
    if existing_svc.exists:
        owned, _reason = verify_service_ownership(
            safe_name, existing_svc, wg_exe, runtime_dir, win32_ops=win32_ops, kernel32=kernel32
        )
        if not owned:
            return HelperResultPayload(
                outcome="not_owned",
                success=False,
                tunnel_name=safe_name,
                service_state=existing_svc.state_name,
                adapter_present=False,
                runtime_file_retained=False,
                exit_code=EXIT_SERVICE_COLLISION,
                detail="An external WireGuard tunnel service already uses this tunnel name.",
            ).sanitized()
        return HelperResultPayload(
            outcome="service_install_failed",
            success=False,
            tunnel_name=safe_name,
            service_state=existing_svc.state_name,
            runtime_file_retained=assert_safe_regular_file(dpapi_path, allow_missing=True, win32_ops=win32_ops, kernel32=kernel32),
            retained_path=str(dpapi_path),
            exit_code=EXIT_SERVICE_COLLISION,
            detail="A MyTunnel service with this name is already active; disconnect first.",
        ).sanitized()

    existing_adp = _safe_probe_adapter(adp_inspector, safe_name)
    if not existing_adp.checked or existing_adp.present:
        return HelperResultPayload(
            outcome="not_owned",
            success=False,
            tunnel_name=safe_name,
            service_state="ABSENT",
            adapter_present=bool(existing_adp.checked and existing_adp.present),
            adapter_checked=bool(existing_adp.checked),
            exit_code=EXIT_SERVICE_COLLISION,
            detail="A conflicting WireGuard adapter already exists or adapter check was inconclusive.",
        ).sanitized()

    protected_blob = protect_runtime_config(normalized_bytes, safe_name, protect_fn=protect_fn)
    dpapi_hash = hashlib.sha256(protected_blob).hexdigest()
    owner_meta = json.dumps(
        {
            "managed_by": "MyTunnel",
            "tunnel_name": safe_name,
            "service_name": expected_service,
            "runtime_dpapi_sha256": dpapi_hash,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    write_safe_runtime_file(dpapi_path, protected_blob, win32_ops=win32_ops, kernel32=kernel32)
    write_safe_runtime_file(owner_path, owner_meta, win32_ops=win32_ops, kernel32=kernel32)

    try:
        proc = _run_wireguard_exe(
            wg_exe,
            ["/installtunnelservice", str(dpapi_path)],
            runner_fn=runner_fn,
            timeout_s=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        cleanup = safe_delete_runtime_files(
            runtime_dir,
            safe_name,
            service_inspector_fn=svc_inspector,
            adapter_inspector_fn=adp_inspector,
            win32_ops=win32_ops,
            kernel32=kernel32,
        )
        return HelperResultPayload(
            outcome="service_install_failed",
            success=False,
            tunnel_name=safe_name,
            service_state="ABSENT",
            adapter_present=False,
            runtime_file_retained=not cleanup.deleted,
            retained_path=cleanup.retained_path,
            exit_code=EXIT_SERVICE_INSTALL_FAILED,
            detail=f"Failed launching WireGuard tunnel service ({type(exc).__name__}).",
        ).sanitized()

    if proc.returncode != 0:
        cleanup = safe_delete_runtime_files(
            runtime_dir,
            safe_name,
            service_inspector_fn=svc_inspector,
            adapter_inspector_fn=adp_inspector,
            win32_ops=win32_ops,
            kernel32=kernel32,
        )
        return HelperResultPayload(
            outcome="service_install_failed",
            success=False,
            tunnel_name=safe_name,
            service_state="ABSENT",
            adapter_present=False,
            runtime_file_retained=not cleanup.deleted,
            retained_path=cleanup.retained_path,
            exit_code=EXIT_SERVICE_INSTALL_FAILED,
            detail=f"WireGuard rejected /installtunnelservice (exit code {proc.returncode}).",
        ).sanitized()

    svc_state = ServiceInspection(exists=False, service_name=expected_service)
    for _ in range(max(1, poll_attempts)):
        svc_state = svc_inspector(expected_service)
        if svc_state.exists and svc_state.state_code == SERVICE_RUNNING:
            break
        sleep_fn(0.2)

    if not svc_state.exists or svc_state.state_code != SERVICE_RUNNING:
        if svc_state.exists:
            owned, _ = verify_service_ownership(
                safe_name, svc_state, wg_exe, runtime_dir, win32_ops=win32_ops, kernel32=kernel32
            )
            if owned:
                _run_wireguard_exe(wg_exe, ["/uninstalltunnelservice", safe_name], runner_fn=runner_fn, timeout_s=15.0)
        cleanup = safe_delete_runtime_files(
            runtime_dir,
            safe_name,
            service_inspector_fn=svc_inspector,
            adapter_inspector_fn=adp_inspector,
            win32_ops=win32_ops,
            kernel32=kernel32,
        )
        return HelperResultPayload(
            outcome="service_install_failed",
            success=False,
            tunnel_name=safe_name,
            service_state=svc_state.state_name if svc_state.exists else "ABSENT",
            adapter_present=False,
            runtime_file_retained=not cleanup.deleted,
            retained_path=cleanup.retained_path,
            exit_code=EXIT_SERVICE_START_TIMEOUT,
            detail="WireGuard tunnel service did not reach RUNNING state.",
        ).sanitized()

    adp_state = AdapterInspection(checked=False, present=False)
    for _ in range(max(1, poll_attempts)):
        adp_state = _safe_probe_adapter(adp_inspector, safe_name)
        if adp_state.checked and adp_state.present:
            break
        sleep_fn(0.2)

    if not adp_state.checked or not adp_state.present:
        # Roll back started service so half-open tunnel does not linger
        owned, _ = verify_service_ownership(
            safe_name, svc_state, wg_exe, runtime_dir, win32_ops=win32_ops, kernel32=kernel32
        )
        if owned:
            _run_wireguard_exe(wg_exe, ["/uninstalltunnelservice", safe_name], runner_fn=runner_fn, timeout_s=15.0)
            for _ in range(max(1, poll_attempts)):
                if not svc_inspector(expected_service).exists:
                    break
                sleep_fn(0.2)
        cleanup = safe_delete_runtime_files(
            runtime_dir,
            safe_name,
            service_inspector_fn=svc_inspector,
            adapter_inspector_fn=adp_inspector,
            win32_ops=win32_ops,
            kernel32=kernel32,
        )
        final_svc = svc_inspector(expected_service)
        return HelperResultPayload(
            outcome="adapter_detection_failed",
            success=False,
            tunnel_name=safe_name,
            service_state=final_svc.state_name if final_svc.exists else "ABSENT",
            adapter_present=False,
            adapter_checked=bool(adp_state.checked),
            runtime_file_retained=not cleanup.deleted,
            retained_path=cleanup.retained_path,
            exit_code=EXIT_ADAPTER_NOT_FOUND,
            detail="Tunnel service started but the Wintun adapter did not become present.",
        ).sanitized()

    return HelperResultPayload(
        outcome="connect_ok",
        success=True,
        tunnel_name=safe_name,
        service_state="RUNNING",
        adapter_present=True,
        adapter_checked=True,
        runtime_file_retained=True,
        retained_path=str(dpapi_path),
        exit_code=EXIT_SUCCESS,
        detail="WireGuard tunnel service is RUNNING and adapter is verified (handshake unchecked).",
    ).sanitized()


def execute_disconnect_operation(
    tunnel_name: str,
    *,
    program_data_root: Path | None = None,
    wireguard_exe_fn: Callable[[], Path] | None = None,
    service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
    adapter_inspector_fn: Callable[[str], AdapterInspection] | None = None,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    win32_ops: object | None = None,
    kernel32: object | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    poll_attempts: int = 25,
) -> HelperResultPayload:
    """Verify MyTunnel ownership, uninstall service, confirm absence, then clean runtime files."""
    safe_name = validate_tunnel_name(tunnel_name)
    wg_exe = (wireguard_exe_fn or (lambda: resolve_trusted_wireguard_exe(win32_ops=win32_ops)))()
    svc_inspector = service_inspector_fn or inspect_service_via_scm
    adp_inspector = adapter_inspector_fn or inspect_adapter_via_win32
    expected_service = f"WireGuardTunnel${safe_name}"

    root = program_data_root if program_data_root is not None else get_trusted_program_data_root()
    runtime_dir = root / "MyTunnel" / "runtime"
    dpapi_path = runtime_dir / f"{safe_name}.conf.dpapi"

    svc_state = svc_inspector(expected_service)
    if svc_state.exists:
        owned, reason = verify_service_ownership(
            safe_name, svc_state, wg_exe, runtime_dir, win32_ops=win32_ops, kernel32=kernel32
        )
        if not owned:
            cur_adp = _safe_probe_adapter(adp_inspector, safe_name)
            return HelperResultPayload(
                outcome="not_owned",
                success=False,
                tunnel_name=safe_name,
                service_state=svc_state.state_name,
                adapter_present=bool(cur_adp.checked and cur_adp.present),
                adapter_checked=cur_adp.checked,
                runtime_file_retained=False,
                exit_code=EXIT_NOT_OWNED_BY_MYTUNNEL,
                detail=reason,
            ).sanitized()

        try:
            proc = _run_wireguard_exe(
                wg_exe,
                ["/uninstalltunnelservice", safe_name],
                runner_fn=runner_fn,
                timeout_s=15.0,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            cur_adp = _safe_probe_adapter(adp_inspector, safe_name)
            return HelperResultPayload(
                outcome="service_remove_failed",
                success=False,
                tunnel_name=safe_name,
                service_state=svc_state.state_name,
                adapter_present=bool(cur_adp.checked and cur_adp.present),
                adapter_checked=cur_adp.checked,
                runtime_file_retained=True,
                retained_path=str(dpapi_path),
                exit_code=EXIT_SERVICE_REMOVE_FAILED,
                detail=f"Failed invoking WireGuard /uninstalltunnelservice ({type(exc).__name__}).",
            ).sanitized()
        if proc.returncode != 0:
            cur_adp = _safe_probe_adapter(adp_inspector, safe_name)
            return HelperResultPayload(
                outcome="service_remove_failed",
                success=False,
                tunnel_name=safe_name,
                service_state=svc_state.state_name,
                adapter_present=bool(cur_adp.checked and cur_adp.present),
                adapter_checked=cur_adp.checked,
                runtime_file_retained=True,
                retained_path=str(dpapi_path),
                exit_code=EXIT_SERVICE_REMOVE_FAILED,
                detail=f"WireGuard /uninstalltunnelservice failed (exit {proc.returncode}).",
            ).sanitized()

        for _ in range(max(1, poll_attempts)):
            svc_state = svc_inspector(expected_service)
            if not svc_state.exists:
                break
            sleep_fn(0.2)

        if svc_state.exists:
            cur_adp = _safe_probe_adapter(adp_inspector, safe_name)
            return HelperResultPayload(
                outcome="service_remove_failed",
                success=False,
                tunnel_name=safe_name,
                service_state=svc_state.state_name,
                adapter_present=bool(cur_adp.checked and cur_adp.present),
                adapter_checked=cur_adp.checked,
                runtime_file_retained=True,
                retained_path=str(dpapi_path),
                exit_code=EXIT_SERVICE_REMOVE_FAILED,
                detail="Service remained present after uninstall; runtime configuration retained.",
            ).sanitized()

    # Wait briefly for Wintun adapter removal before cleanup
    adp_state = _safe_probe_adapter(adp_inspector, safe_name)
    for _ in range(max(1, poll_attempts)):
        if adp_state.checked and not adp_state.present:
            break
        sleep_fn(0.2)
        adp_state = _safe_probe_adapter(adp_inspector, safe_name)

    if not adp_state.checked or adp_state.present:
        return HelperResultPayload(
            outcome="cleanup_failed",
            success=False,
            tunnel_name=safe_name,
            service_state="ABSENT",
            adapter_present=bool(adp_state.checked and adp_state.present),
            adapter_checked=adp_state.checked,
            runtime_file_retained=True,
            retained_path=str(dpapi_path),
            exit_code=EXIT_CLEANUP_FAILED,
            detail="WireGuard adapter remained present or unchecked; runtime files retained.",
        ).sanitized()

    # Check if runtime_dir exists cleanly without treating reparse points as absent
    dir_exists = runtime_dir.exists() or (
        win32_ops is not None and getattr(win32_ops, "validate_existing_protected_directory", None) is not None
    )
    if not dir_exists and sys.platform == "win32" and win32_ops is None:
        if is_reparse_point(root / "MyTunnel", allow_missing=True) or is_reparse_point(runtime_dir, allow_missing=True):
            raise UnsafeRuntimeDirectoryError(f"Runtime path '{runtime_dir}' is an unsafe reparse point.")

    if dir_exists:
        orphan_ok, orphan_reason, has_any_files = verify_orphaned_runtime_ownership(
            safe_name,
            runtime_dir,
            win32_ops=win32_ops,
            kernel32=kernel32,
        )
        dpapi_path = resolve_contained_path(runtime_dir, f"{safe_name}.conf.dpapi")
        if not orphan_ok:
            return HelperResultPayload(
                outcome="cleanup_failed",
                success=False,
                tunnel_name=safe_name,
                service_state="ABSENT",
                adapter_present=False,
                adapter_checked=True,
                runtime_file_retained=True,
                retained_path=str(dpapi_path),
                exit_code=EXIT_CLEANUP_FAILED,
                detail=orphan_reason,
            ).sanitized()

        if has_any_files:
            cleanup = safe_delete_runtime_files(
                runtime_dir,
                safe_name,
                service_inspector_fn=svc_inspector,
                adapter_inspector_fn=adp_inspector,
                win32_ops=win32_ops,
                kernel32=kernel32,
            )
            if not cleanup.deleted:
                return HelperResultPayload(
                    outcome="cleanup_failed",
                    success=False,
                    tunnel_name=safe_name,
                    service_state="ABSENT",
                    adapter_present=False,
                    adapter_checked=True,
                    runtime_file_retained=True,
                    retained_path=cleanup.retained_path,
                    exit_code=EXIT_CLEANUP_FAILED,
                    detail=cleanup.reason,
                ).sanitized()

    return HelperResultPayload(
        outcome="disconnect_ok",
        success=True,
        tunnel_name=safe_name,
        service_state="ABSENT",
        adapter_present=False,
        adapter_checked=True,
        runtime_file_retained=False,
        retained_path="",
        exit_code=EXIT_SUCCESS,
        detail="Tunnel service removed and runtime files cleaned up.",
    ).sanitized()


def execute_status_operation(
    tunnel_name: str,
    *,
    service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
    adapter_inspector_fn: Callable[[str], AdapterInspection] | None = None,
) -> HelperResultPayload:
    """Inspect current SCM service state and Windows adapter presence."""
    safe_name = validate_tunnel_name(tunnel_name)
    svc_inspector = service_inspector_fn or inspect_service_via_scm
    adp_inspector = adapter_inspector_fn or inspect_adapter_via_win32
    expected_service = f"WireGuardTunnel${safe_name}"

    try:
        svc = svc_inspector(expected_service)
        service_state = svc.state_name if svc.exists else "ABSENT"
        svc_ok = True
    except Exception:
        service_state = "Unknown"
        svc_ok = False

    adp = _safe_probe_adapter(adp_inspector, safe_name)
    adapter_checked = bool(adp.checked)
    adapter_present = bool(adp.checked and adp.present)
    return HelperResultPayload(
        outcome="status_ok",
        success=bool(svc_ok and adapter_checked),
        tunnel_name=safe_name,
        service_state=service_state,
        adapter_present=adapter_present,
        adapter_checked=adapter_checked,
        runtime_file_retained=False,
        exit_code=EXIT_SUCCESS if (svc_ok and adapter_checked) else EXIT_ADAPTER_NOT_FOUND,
        detail=(
            f"Service={service_state}, AdapterChecked={adapter_checked}, "
            f"AdapterPresent={adapter_present} (handshake unchecked)."
        ),
    ).sanitized()


def process_ipc_request_bytes(
    raw_bytes: bytes,
    *,
    connect_fn: Callable[[str, bytes], HelperResultPayload] | None = None,
    disconnect_fn: Callable[[str], HelperResultPayload] | None = None,
    status_fn: Callable[[str], HelperResultPayload] | None = None,
) -> bytes:
    """Parse, authenticate-check, and dispatch a versioned JSON IPC request frame."""
    try:
        req = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise HelperError("Malformed UTF-8 JSON IPC request.", exit_code=EXIT_INVALID_REQUEST) from exc

    if not isinstance(req, dict) or set(req.keys()) != REQUIRED_REQUEST_KEYS:
        raise HelperError("IPC request does not match required field schema.", exit_code=EXIT_INVALID_REQUEST)

    version = req.get("version")
    request_id = req.get("request_id")
    session_token = req.get("session_token")
    operation = req.get("operation")
    tunnel_name = req.get("tunnel_name")
    payload = req.get("payload")

    if version != PROTOCOL_VERSION:
        raise HelperError("Unsupported IPC protocol version.", exit_code=EXIT_INVALID_REQUEST)
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise HelperError("Invalid IPC request_id.", exit_code=EXIT_INVALID_REQUEST)
    if not isinstance(session_token, str) or not SESSION_TOKEN_RE.fullmatch(session_token):
        raise HelperError("Invalid IPC session_token format.", exit_code=EXIT_INVALID_REQUEST)
    if not isinstance(operation, str) or operation not in ALLOWED_IPC_OPERATIONS:
        raise HelperError("Unsupported IPC operation.", exit_code=EXIT_INVALID_REQUEST)
    safe_tunnel = validate_tunnel_name(str(tunnel_name) if isinstance(tunnel_name, str) else "")
    if not isinstance(payload, dict):
        raise HelperError("IPC payload must be a JSON object.", exit_code=EXIT_INVALID_REQUEST)

    try:
        if operation == "CONNECT":
            if set(payload.keys()) != {"config_b64"} or not isinstance(payload.get("config_b64"), str):
                raise HelperError("CONNECT payload must contain only base64 config_b64.", exit_code=EXIT_INVALID_REQUEST)
            try:
                cfg_bytes = base64.b64decode(payload["config_b64"].encode("ascii"), validate=True)
            except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
                raise HelperError("CONNECT config_b64 is invalid base64.", exit_code=EXIT_CONFIG_VALIDATION) from exc
            fn_c = connect_fn or (lambda t, b: execute_connect_operation(t, b))
            res = fn_c(safe_tunnel, cfg_bytes).sanitized()
        elif operation == "DISCONNECT":
            if payload:
                raise HelperError("DISCONNECT payload must be empty.", exit_code=EXIT_INVALID_REQUEST)
            fn_d = disconnect_fn or (lambda t: execute_disconnect_operation(t))
            res = fn_d(safe_tunnel).sanitized()
        else:
            if payload:
                raise HelperError("STATUS payload must be empty.", exit_code=EXIT_INVALID_REQUEST)
            fn_s = status_fn or (lambda t: execute_status_operation(t))
            res = fn_s(safe_tunnel).sanitized()
    except HelperError as exc:
        outcome = "runtime_dir_unsafe" if exc.exit_code == EXIT_RUNTIME_DIR_UNSAFE else (
            "service_install_failed" if operation == "CONNECT" else "cleanup_failed"
        )
        res = HelperResultPayload(
            outcome=outcome,
            success=False,
            tunnel_name=safe_tunnel,
            exit_code=exc.exit_code,
            detail=sanitize_detail(str(exc)),
        ).sanitized()

    resp_obj = {
        "version": PROTOCOL_VERSION,
        "request_id": request_id,
        "session_token": session_token,
        **asdict(res),
    }
    return json.dumps(resp_obj, separators=(",", ":")).encode("utf-8")


def _fail_fast_unresolved_io(exit_code: int, message: str) -> None:
    """Flush a sanitized diagnostic and exit via `os._exit` without releasing pinned I/O memory.

    Windows API lifecycle reasoning:
    When an asynchronous `ReadFile`/`WriteFile` IRP cannot be proven complete within
    the bounded cancellation window, `CloseHandle(pipe_handle)` sends `IRP_MJ_CLEANUP`
    but does NOT synchronously establish that the kernel or filter stack has finished
    writing into `OVERLAPPED` (`Internal`/`InternalHigh` / `IO_STATUS_BLOCK`), `buf`, or
    `ov.hEvent`. Continuing normal Python execution or triggering interpreter shutdown
    (`SystemExit` -> `Py_FinalizeEx()`) could collect globals and free those buffers while
    user-mode memory is still active. Pinning `(ov, buf, event_handle)` and calling
    `os._exit(exit_code)` bypasses Python GC and `Py_FinalizeEx()`, preventing any
    subsequent user-mode execution or premature deallocation until Windows process exit
    tears down threads, I/O, and the virtual address space together.
    """
    try:
        print(sanitize_detail(message), file=sys.stderr, flush=True)
    except Exception:
        pass
    os._exit(exit_code)


def _cancel_and_await_overlapped(
    k32: object,
    err_fn: Callable[[], int],
    handle: object,
    ov: _OVERLAPPED,
    event_handle: object,
    *,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
) -> tuple[bool, int | None, int | None]:
    """Request `CancelIoEx` and await bounded completion while `ov` and buffer stay alive.

    Returns `(completed, completion_err, cancel_api_err)`:
    - `completed` is `True` only when `WaitForSingleObject` returns `WAIT_OBJECT_0` and
      `GetOverlappedResult(..., 0)` establishes completion (never `ERROR_IO_INCOMPLETE`).
    - `completion_err` is the kernel completion code (`0`, `ERROR_OPERATION_ABORTED`, etc.)
      or `None` if `WaitForSingleObject` did not signal `WAIT_OBJECT_0`.
    - `cancel_api_err` preserves the original `CancelIoEx` error whenever `CancelIoEx`
      failed (`!= ERROR_NOT_FOUND`), or `ERROR_NOT_FOUND` if completion remained unconfirmed.
    """
    xfer = ctypes.c_uint32(0)
    cancel_ok = bool(k32.CancelIoEx(handle, ctypes.byref(ov)))  # type: ignore[attr-defined]
    raw_cancel_err = 0 if cancel_ok else int(err_fn())
    bounded_wait_ms = max(1, int(cancel_wait_ms))

    # Even if CancelIoEx failed (including errors other than ERROR_NOT_FOUND), use the
    # configured bounded wait rather than a zero-time poll: the pending IRP may still
    # reach completion cleanly or with ERROR_OPERATION_ABORTED within `cancel_wait_ms`.
    wait_rc = int(k32.WaitForSingleObject(event_handle, bounded_wait_ms))  # type: ignore[attr-defined]
    cancel_api_err: int | None = None if (cancel_ok or raw_cancel_err == ERROR_NOT_FOUND) else raw_cancel_err

    if wait_rc != WAIT_OBJECT_0:
        unresolved_err = None if cancel_ok else raw_cancel_err
        return False, None, unresolved_err

    if k32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(xfer), 0):  # type: ignore[attr-defined]
        return True, 0, cancel_api_err

    comp_err = int(err_fn())
    if comp_err == ERROR_IO_INCOMPLETE:
        unresolved_err = None if cancel_ok else raw_cancel_err
        return False, comp_err, unresolved_err
    return True, comp_err, cancel_api_err


def _perform_overlapped_io_chunk(
    k32: object,
    err_fn: Callable[[], int],
    handle: object,
    event_handle: object,
    *,
    op_label: str,
    buf: object,
    size: int,
    issue_fn: Callable[[object, int, object, object], bool],
    deadline: float,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object]] | None = None,
) -> int:
    """Issue a single bounded overlapped ReadFile/WriteFile step and drain on timeout."""
    rem_ms = int((deadline - time.monotonic()) * 1000)
    if rem_ms <= 0:
        raise HelperError(f"Timed out during IPC {op_label}.", exit_code=EXIT_INVALID_REQUEST)

    k32.ResetEvent(event_handle)  # type: ignore[attr-defined]
    ov = _OVERLAPPED()
    ov.hEvent = event_handle
    xfer = ctypes.c_uint32(0)

    if issue_fn(buf, size, ctypes.byref(xfer), ctypes.byref(ov)):
        return int(xfer.value)

    err = int(err_fn())
    if err != ERROR_IO_PENDING:
        raise HelperError(
            f"Named-pipe {op_label} failed (Win32 error {err}).",
            exit_code=EXIT_INVALID_REQUEST,
        )

    wait_rc = int(k32.WaitForSingleObject(event_handle, max(1, rem_ms)))  # type: ignore[attr-defined]
    if wait_rc == WAIT_OBJECT_0:
        if k32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(xfer), 0):  # type: ignore[attr-defined]
            return int(xfer.value)
        comp_err = int(err_fn())
        if comp_err != ERROR_IO_INCOMPLETE:
            raise HelperError(
                f"Named-pipe overlapped {op_label} failed (Win32 error {comp_err}).",
                exit_code=EXIT_INVALID_REQUEST,
            )
        trigger_reason = f"Named-pipe overlapped {op_label} remained incomplete after event signal"
    elif wait_rc == WAIT_TIMEOUT:
        trigger_reason = f"Timed out waiting for IPC {op_label}"
    else:
        trigger_reason = f"Named-pipe {op_label} wait failed ({wait_rc})"

    # Pending I/O is still potentially active; keep ov & buf alive across cancel + completion wait.
    completed, comp_err, cancel_err = _cancel_and_await_overlapped(
        k32,
        err_fn,
        handle,
        ov,
        event_handle,
        cancel_wait_ms=cancel_wait_ms,
    )
    if not completed:
        if retained_pending_ios is not None:
            retained_pending_ios.append((ov, buf))
        parts = [trigger_reason]
        if cancel_err is not None:
            parts.append(f"CancelIoEx failed (Win32 error {cancel_err})")
        if comp_err == ERROR_IO_INCOMPLETE:
            parts.append(
                f"pending {op_label} remained incomplete (ERROR_IO_INCOMPLETE); completion not established"
            )
        else:
            parts.append(
                f"pending {op_label} completion could not be confirmed within {max(1, int(cancel_wait_ms))} ms timeout"
            )
        raise UnresolvedOverlappedIoError("; ".join(parts) + ".")

    if cancel_err is not None:
        if comp_err == 0:
            raise HelperError(
                f"{trigger_reason}; CancelIoEx failed (Win32 error {cancel_err}), "
                f"but pending {op_label} completed cleanly.",
                exit_code=EXIT_INVALID_REQUEST,
            )
        if comp_err == ERROR_OPERATION_ABORTED:
            raise HelperError(
                f"{trigger_reason}; CancelIoEx failed (Win32 error {cancel_err}), "
                f"and pending {op_label} completed with ERROR_OPERATION_ABORTED.",
                exit_code=EXIT_INVALID_REQUEST,
            )
        raise HelperError(
            f"{trigger_reason}; CancelIoEx failed (Win32 error {cancel_err}), "
            f"and pending {op_label} completed with unexpected Win32 error {comp_err}.",
            exit_code=EXIT_INVALID_REQUEST,
        )

    if comp_err == ERROR_OPERATION_ABORTED:
        raise HelperError(
            f"{trigger_reason} (pending {op_label} cancelled with ERROR_OPERATION_ABORTED).",
            exit_code=EXIT_INVALID_REQUEST,
        )
    if comp_err == 0:
        raise HelperError(
            f"{trigger_reason} (pending {op_label} completed during cancellation).",
            exit_code=EXIT_INVALID_REQUEST,
        )
    raise HelperError(
        f"{trigger_reason}; pending {op_label} completed with unexpected Win32 error {comp_err}.",
        exit_code=EXIT_INVALID_REQUEST,
    )


def _overlapped_pipe_read_exact(
    k32: object,
    err_fn: Callable[[], int],
    handle: object,
    event_handle: object,
    n: int,
    deadline: float,
    *,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object]] | None = None,
) -> bytes:
    """Read `n` bytes via bounded Win32 overlapped I/O, draining cancelled ops safely."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        buf = (ctypes.c_ubyte * remaining)()
        got = _perform_overlapped_io_chunk(
            k32,
            err_fn,
            handle,
            event_handle,
            op_label="read",
            buf=buf,
            size=remaining,
            issue_fn=lambda b, sz, x_ref, ov_ref: bool(
                k32.ReadFile(handle, b, sz, x_ref, ov_ref)  # type: ignore[attr-defined]
            ),
            deadline=deadline,
            cancel_wait_ms=cancel_wait_ms,
            retained_pending_ios=retained_pending_ios,
        )
        if got <= 0:
            raise HelperError("Named pipe closed before complete frame was received.", exit_code=EXIT_INVALID_REQUEST)
        chunks.append(bytes(buf[:got]))
        remaining -= got
    return b"".join(chunks)


def _overlapped_pipe_write_all(
    k32: object,
    err_fn: Callable[[], int],
    handle: object,
    event_handle: object,
    data: bytes,
    deadline: float,
    *,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object]] | None = None,
) -> None:
    """Write framed response bytes via bounded Win32 overlapped I/O, draining cancellations."""
    offset = 0
    while offset < len(data):
        chunk = data[offset : offset + 16384]
        c_buf = (ctypes.c_ubyte * len(chunk)).from_buffer_copy(chunk)
        wrote = _perform_overlapped_io_chunk(
            k32,
            err_fn,
            handle,
            event_handle,
            op_label="write",
            buf=c_buf,
            size=len(chunk),
            issue_fn=lambda b, sz, x_ref, ov_ref: bool(
                k32.WriteFile(handle, b, sz, x_ref, ov_ref)  # type: ignore[attr-defined]
            ),
            deadline=deadline,
            cancel_wait_ms=cancel_wait_ms,
            retained_pending_ios=retained_pending_ios,
        )
        if wrote <= 0:
            raise HelperError("Named-pipe write transferred zero bytes.", exit_code=EXIT_INVALID_REQUEST)
        if wrote > len(chunk):
            raise HelperError("Named-pipe write reported invalid transfer size.", exit_code=EXIT_INVALID_REQUEST)
        offset += wrote


def _execute_ipc_handle_exchange(
    handle: object,
    gui_pid: int,
    *,
    kernel32: object,
    process_request_fn: Callable[[bytes], bytes] = process_ipc_request_bytes,
    io_timeout_s: float = DEFAULT_IPC_TIMEOUT_S,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object]] | None = None,
    unresolved_terminal_fn: Callable[[int, str], None] | None = _fail_fast_unresolved_io,
) -> HelperResultPayload:
    """Verify server PID, read framed request with timeout, dispatch, and clean handles."""
    err_fn = getattr(kernel32, "get_last_error", ctypes.get_last_error)
    event_handle = None
    pending_ios: list[tuple[object, object]] = [] if retained_pending_ios is None else retained_pending_ios
    unresolved_exc: UnresolvedOverlappedIoError | None = None
    try:
        verify_named_pipe_server_pid(handle, gui_pid, kernel32=kernel32)  # type: ignore[arg-type]
        event_handle = kernel32.CreateEventW(None, 1, 0, None)  # type: ignore[attr-defined]
        if not event_handle:
            raise HelperPlatformError("CreateEventW failed for helper pipe I/O.")

        read_deadline = time.monotonic() + io_timeout_s
        req_bytes = read_framed_pipe_message(
            lambda n: _overlapped_pipe_read_exact(
                kernel32,
                err_fn,
                handle,
                event_handle,
                n,
                read_deadline,
                cancel_wait_ms=cancel_wait_ms,
                retained_pending_ios=pending_ios,
            )
        )
        resp_bytes = process_request_fn(req_bytes)
        framed_resp = frame_pipe_message(resp_bytes)

        write_deadline = time.monotonic() + io_timeout_s
        _overlapped_pipe_write_all(
            kernel32,
            err_fn,
            handle,
            event_handle,
            framed_resp,
            write_deadline,
            cancel_wait_ms=cancel_wait_ms,
            retained_pending_ios=pending_ios,
        )

        parsed = json.loads(resp_bytes.decode("utf-8"))
        return HelperResultPayload(
            outcome=str(parsed.get("outcome", "invalid_outcome")),
            success=bool(parsed.get("success", False)),
            tunnel_name=str(parsed.get("tunnel_name", "")),
            service_state=str(parsed.get("service_state", "Unknown")),
            adapter_present=bool(parsed.get("adapter_present", False)),
            adapter_checked=bool(parsed.get("adapter_checked", False)),
            runtime_file_retained=bool(parsed.get("runtime_file_retained", False)),
            retained_path=str(parsed.get("retained_path", "")),
            exit_code=int(parsed.get("exit_code", EXIT_INVALID_REQUEST)),
            detail=str(parsed.get("detail", "")),
        ).sanitized()
    except UnresolvedOverlappedIoError as exc:
        unresolved_exc = exc
        raise
    finally:
        # Pin unresolved overlapped structures/buffers + hEvent in process-lifetime
        # storage BEFORE closing the pipe handle, and NEVER clear `pending_ios`.
        # `CloseHandle(handle)` sends IRP_MJ_CLEANUP but is NOT synchronous proof
        # that an unresolved async IRP has completed in the kernel.
        if pending_ios:
            for ov_item, buf_item in pending_ios:
                _UNRESOLVED_OVERLAPPED_RETAINED.append((ov_item, buf_item, event_handle))
        try:
            kernel32.CloseHandle(handle)  # type: ignore[attr-defined]
        finally:
            if pending_ios:
                detail = (
                    str(unresolved_exc)
                    if unresolved_exc is not None
                    else "Unresolved pending named-pipe overlapped I/O; terminating without releasing buffers."
                )
                if unresolved_terminal_fn is not None:
                    unresolved_terminal_fn(EXIT_UNRESOLVED_IPC_IO, detail)
            else:
                if event_handle:
                    kernel32.CloseHandle(event_handle)  # type: ignore[attr-defined]


def run_ipc_client(pipe_name: str, gui_pid: int, *, io_timeout_s: float = DEFAULT_IPC_TIMEOUT_S) -> HelperResultPayload:
    """Connect to GUI named-pipe server via overlapped handle, verify PID, exchange frame."""
    _default_win32_check()
    safe_pipe = validate_pipe_name(pipe_name)
    if gui_pid <= 0:
        raise HelperError("Valid --gui-pid is required for IPC mode.", exit_code=EXIT_INVALID_REQUEST)

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_file_kernel32_api(k32)
    k32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.WriteFile.restype = ctypes.c_int
    k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    k32.CreateEventW.restype = ctypes.c_void_p
    k32.ResetEvent.argtypes = [ctypes.c_void_p]
    k32.ResetEvent.restype = ctypes.c_int
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.GetOverlappedResult.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_int,
    ]
    k32.GetOverlappedResult.restype = ctypes.c_int
    k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OVERLAPPED)]
    k32.CancelIoEx.restype = ctypes.c_int

    handle = k32.CreateFileW(
        safe_pipe,
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise HelperError(
            f"Unable to open GUI named pipe (Win32 error {ctypes.get_last_error()}).",
            exit_code=EXIT_INVALID_REQUEST,
        )

    return _execute_ipc_handle_exchange(
        handle,
        gui_pid,
        kernel32=k32,
        io_timeout_s=io_timeout_s,
    )


# --- Persistent Read-Only Telemetry IPC Session (Milestone 4, Step 2) -------


def validate_raw_telemetry_output(
    text: str,
    *,
    label: str,
    max_bytes: int = MAX_WG_STDOUT_BYTES,
) -> str:
    """Validate transport safety of raw `wg.exe` output without scrubbing peer keys.

    Does NOT duplicate `core/connection_monitor.py` parsing logic; enforces only
    strict ASCII, byte cap, and rejection of NUL or unsupported control characters.
    """
    if not isinstance(text, str):
        raise HelperError(f"Invalid {label} output type.", exit_code=EXIT_TELEMETRY_COMMAND_FAILED)
    try:
        raw = text.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise HelperError(
            f"{label} output contained non-ASCII bytes.",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        ) from exc
    if len(raw) > max_bytes:
        raise HelperError(
            f"{label} output exceeded {max_bytes} byte safety limit.",
            exit_code=EXIT_TELEMETRY_OUTPUT_LIMIT,
        )
    for b in raw:
        if b < 0x20 and b not in (9, 10, 13):
            raise HelperError(
                f"{label} output contained disallowed control character.",
                exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
            )
        if b == 0x7F:
            raise HelperError(
                f"{label} output contained disallowed DEL character.",
                exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
            )
    return text


@dataclass(frozen=True)
class TelemetryResultPayload:
    """Response payload for persistent read-only telemetry IPC sessions.

    Raw `latest_handshakes` and `transfer` are never passed through `sanitize_detail()`
    so peer public keys survive intact for GUI-side `ConnectionMonitor` parsing, and
    are strictly emptied on every outcome other than successful `telemetry_ok`.
    """

    outcome: str
    success: bool
    tunnel_name: str = ""
    service_state: str = "Unknown"
    latest_handshakes: str = ""
    transfer: str = ""
    exit_code: int = 0
    detail: str = ""

    def sanitized(self) -> TelemetryResultPayload:
        clean_outcome = self.outcome.strip()
        if clean_outcome not in ALLOWED_TELEMETRY_OUTCOMES:
            clean_outcome = "session_rejected"

        clean_tunnel = ""
        if self.tunnel_name:
            clean_tunnel = (
                self.tunnel_name
                if SAFE_TUNNEL_NAME_RE.fullmatch(self.tunnel_name)
                else ""
            )

        raw_state = sanitize_detail(self.service_state).strip()
        clean_state = raw_state if SAFE_STATE_RE.fullmatch(raw_state) else "Unknown"

        clean_success = bool(self.success)
        if clean_outcome == "telemetry_ok" and clean_success:
            hs_val = validate_raw_telemetry_output(self.latest_handshakes, label="latest-handshakes")
            tr_val = validate_raw_telemetry_output(self.transfer, label="transfer")
        else:
            hs_val = ""
            tr_val = ""
            if clean_outcome == "telemetry_ok":
                clean_outcome = "command_failed"

        return TelemetryResultPayload(
            outcome=clean_outcome,
            success=clean_success,
            tunnel_name=clean_tunnel,
            service_state=clean_state,
            latest_handshakes=hs_val,
            transfer=tr_val,
            exit_code=int(self.exit_code),
            detail=sanitize_detail(self.detail.replace("\r", " ").replace("\n", " ")),
        )


def build_telemetry_wg_command(wg_exe: Path, tunnel_name: str, subcommand: str) -> list[str]:
    """Construct one of the two hard-coded read-only `wg.exe` command vectors."""
    safe_name = validate_tunnel_name(tunnel_name)
    if subcommand not in ALLOWED_WG_SUBCOMMANDS:
        raise HelperError(
            "Disallowed wg.exe telemetry subcommand.",
            exit_code=EXIT_TELEMETRY_REJECTED,
        )
    exe_str = str(wg_exe)
    if (
        not exe_str
        or exe_str.startswith("\\\\")
        or not wg_exe.is_absolute()
        or ".." in wg_exe.parts
        or os.path.normcase(wg_exe.name) != "wg.exe"
    ):
        raise HelperError(
            "Invalid wg.exe executable path for telemetry.",
            exit_code=EXIT_WG_MISSING,
        )
    return [exe_str, "show", safe_name, subcommand]


def _build_minimal_wg_env() -> dict[str, str]:
    """Build minimal controlled Windows environment containing only SystemRoot/WINDIR/System32 PATH."""
    if sys.platform == "win32":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetWindowsDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
            k32.GetWindowsDirectoryW.restype = ctypes.c_uint32
            buf = ctypes.create_unicode_buffer(512)
            n = int(k32.GetWindowsDirectoryW(buf, len(buf)))
        except Exception as exc:
            raise HelperPlatformError(
                "Unable to determine authoritative Windows directory for wg.exe."
            ) from exc
        if not (0 < n < len(buf)):
            err = ctypes.get_last_error()
            raise HelperPlatformError(
                f"GetWindowsDirectoryW failed for wg.exe environment (Win32 error {err})."
            )
        sys_root = buf.value
    else:
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    if (
        not sys_root
        or sys_root.startswith("\\\\")
        or not Path(sys_root).is_absolute()
        or any(ch in sys_root for ch in (";", "\r", "\n", "\x00"))
    ):
        raise HelperPlatformError("Unable to determine safe SystemRoot for wg.exe.")
    return {
        "SystemRoot": sys_root,
        "WINDIR": sys_root,
        "PATH": os.path.join(sys_root, "System32"),
    }


def _is_subprocess_exited(proc: object) -> tuple[bool, str | None]:
    poll = getattr(proc, "poll", None)
    if poll is not None:
        try:
            return poll() is not None, None
        except Exception as exc:
            return False, type(exc).__name__
    return getattr(proc, "returncode", None) is not None, None


def _terminate_and_reap_process(
    proc: object,
    *,
    terminate_timeout_s: float = 0.5,
    kill_timeout_s: float = 1.0,
) -> None:
    """Terminate and reap a telemetry subprocess within bounded waits, or fail closed."""
    exited, last_err_type = _is_subprocess_exited(proc)
    if exited:
        return

    term_timeout = max(0.05, float(terminate_timeout_s))
    final_wait_timeout = max(0.05, float(kill_timeout_s))
    wait = getattr(proc, "wait", None)

    terminate = getattr(proc, "terminate", None)
    if terminate is not None:
        term_ok = False
        try:
            terminate()
            term_ok = True
        except Exception as exc:
            last_err_type = type(exc).__name__
            exited, poll_err = _is_subprocess_exited(proc)
            if exited:
                return
            if poll_err is not None:
                last_err_type = poll_err
        if term_ok and wait is not None:
            try:
                wait(timeout=term_timeout)
            except subprocess.TimeoutExpired:
                pass
            except Exception as exc:
                last_err_type = type(exc).__name__
            else:
                exited, poll_err = _is_subprocess_exited(proc)
                if exited:
                    return
                if poll_err is not None:
                    last_err_type = poll_err

    kill = getattr(proc, "kill", None)
    if kill is not None:
        try:
            kill()
        except Exception as exc:
            kill_err_type = type(exc).__name__
            exited, _poll_err = _is_subprocess_exited(proc)
            if exited:
                return
            raise HelperError(
                f"Failed killing wg.exe telemetry subprocess ({kill_err_type}); exit unconfirmed.",
                exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
            ) from exc

    if wait is not None:
        try:
            wait(timeout=final_wait_timeout)
        except subprocess.TimeoutExpired as exc:
            raise HelperError(
                "Timed out waiting for wg.exe telemetry subprocess exit after kill.",
                exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
            ) from exc
        except Exception as exc:
            raise HelperError(
                f"Failed reaping wg.exe telemetry subprocess ({type(exc).__name__}); exit unconfirmed.",
                exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
            ) from exc

    exited, poll_err = _is_subprocess_exited(proc)
    if exited:
        return
    err_hint = poll_err or last_err_type
    if err_hint:
        raise HelperError(
            f"wg.exe telemetry subprocess exit could not be confirmed ({err_hint}).",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        )
    raise HelperError(
        "wg.exe telemetry subprocess exit could not be confirmed.",
        exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
    )


def run_bounded_wg_telemetry_command(
    wg_exe: Path,
    tunnel_name: str,
    subcommand: str,
    *,
    timeout_s: float = WG_COMMAND_TIMEOUT_S,
    max_stdout_bytes: int = MAX_WG_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_WG_STDERR_BYTES,
    popen_fn: Callable[..., object] | None = None,
) -> str:
    """Execute one allowlisted `wg.exe` command with concurrent bounded byte capture."""
    cmd = build_telemetry_wg_command(wg_exe, tunnel_name, subcommand)
    env = _build_minimal_wg_env()
    opener = popen_fn or subprocess.Popen

    try:
        proc = opener(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(wg_exe.parent),
            env=env,
            creationflags=CREATE_NO_WINDOW,
        )
    except OSError as exc:
        raise HelperError(
            f"Failed executing wg.exe telemetry command ({type(exc).__name__}).",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        ) from exc

    stdout_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    overflow_event = threading.Event()
    overflow_source: list[str] = []
    reader_err: list[Exception] = []
    lock = threading.Lock()

    def _drain_stream(stream: object, *, is_stdout: bool, limit: int) -> None:
        nonlocal stdout_len, stderr_len
        if stream is None:
            return
        read_fn = getattr(stream, "read", None)
        if read_fn is None:
            return
        try:
            while not overflow_event.is_set():
                chunk = read_fn(4096)
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray)):
                    raise HelperError(
                        "wg.exe telemetry stream returned non-bytes data.",
                        exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
                    )
                with lock:
                    if is_stdout:
                        stdout_len += len(chunk)
                        if stdout_len > limit:
                            overflow_source.append("stdout")
                            overflow_event.set()
                            break
                        stdout_chunks.append(bytes(chunk))
                    else:
                        stderr_len += len(chunk)
                        if stderr_len > limit:
                            overflow_source.append("stderr")
                            overflow_event.set()
                            break
                        # Discard stderr contents immediately; never retain or log raw stderr.
        except Exception as exc:
            with lock:
                reader_err.append(exc)
            overflow_event.set()

    out_stream = getattr(proc, "stdout", None)
    err_stream = getattr(proc, "stderr", None)
    t_out = threading.Thread(
        target=_drain_stream,
        args=(out_stream,),
        kwargs={"is_stdout": True, "limit": max_stdout_bytes},
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream,
        args=(err_stream,),
        kwargs={"is_stdout": False, "limit": max_stderr_bytes},
        daemon=True,
    )
    t_out.start()
    t_err.start()

    timed_out = False
    exited_normally = False
    reap_error: HelperError | None = None
    deadline = time.monotonic() + max(0.05, float(timeout_s))
    try:
        while True:
            if overflow_event.is_set():
                break
            rc = proc.poll()  # type: ignore[attr-defined]
            if rc is not None:
                exited_normally = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.01)
    finally:
        try:
            if timed_out or overflow_event.is_set() or not exited_normally:
                try:
                    _terminate_and_reap_process(proc)
                except HelperError as exc:
                    reap_error = exc
        finally:
            # Close pipes only after reader threads have been given a bounded chance to finish.
            t_out.join(timeout=0.5)
            t_err.join(timeout=0.5)
            for stream in (out_stream, err_stream):
                if stream is not None:
                    close_fn = getattr(stream, "close", None)
                    if close_fn is not None:
                        try:
                            close_fn()
                        except Exception:
                            pass
            if t_out.is_alive():
                t_out.join(timeout=0.25)
            if t_err.is_alive():
                t_err.join(timeout=0.25)

    if reap_error is not None:
        raise reap_error
    if timed_out:
        raise HelperError(
            "wg.exe telemetry command timed out.",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        )
    if overflow_source:
        raise HelperError(
            f"wg.exe telemetry {overflow_source[0]} exceeded safety limit.",
            exit_code=EXIT_TELEMETRY_OUTPUT_LIMIT,
        )
    if reader_err:
        raise HelperError(
            "Failed reading wg.exe telemetry output stream.",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        )

    final_rc = getattr(proc, "returncode", None)
    if final_rc is None:
        final_rc = proc.poll()  # type: ignore[attr-defined]
    if final_rc is None:
        raise HelperError(
            "wg.exe telemetry subprocess exit could not be confirmed.",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        )
    if final_rc != 0:
        raise HelperError(
            f"wg.exe telemetry command failed (exit code {final_rc}).",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        )

    raw_stdout = b"".join(stdout_chunks)
    if len(raw_stdout) > max_stdout_bytes:
        raise HelperError(
            f"wg.exe telemetry stdout exceeded {max_stdout_bytes} byte safety limit.",
            exit_code=EXIT_TELEMETRY_OUTPUT_LIMIT,
        )
    try:
        text = raw_stdout.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise HelperError(
            "wg.exe telemetry output contained non-ASCII bytes.",
            exit_code=EXIT_TELEMETRY_COMMAND_FAILED,
        ) from exc
    return validate_raw_telemetry_output(text, label=subcommand, max_bytes=max_stdout_bytes)


class TelemetrySessionState:
    """Per-connection authentication, tunnel-binding, and replay state."""

    def __init__(self) -> None:
        self.opened: bool = False
        self.closed: bool = False
        self.fatal_error: bool = False
        self.bound_token: str = ""
        self.bound_tunnel: str = ""
        self.last_seq: int = 0
        self._seen_ids: deque[str] = deque()
        self._seen_id_set: set[str] = set()

    def has_seen_request_id(self, request_id: str) -> bool:
        return request_id in self._seen_id_set

    def record_request_id(self, request_id: str) -> None:
        if request_id in self._seen_id_set:
            return
        if len(self._seen_ids) >= TELEMETRY_MAX_REPLAY_IDS:
            oldest = self._seen_ids.popleft()
            self._seen_id_set.discard(oldest)
        self._seen_ids.append(request_id)
        self._seen_id_set.add(request_id)


def _verify_owned_running_tunnel(
    safe_tunnel: str,
    *,
    program_data_root: Path | None = None,
    wireguard_exe_fn: Callable[[], Path] | None = None,
    service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> tuple[TelemetryResultPayload | None, str]:
    """Return `(failure_payload_or_None, service_state)` verifying RUNNING + MyTunnel ownership."""
    svc_inspector = service_inspector_fn or inspect_service_via_scm
    expected_service = f"WireGuardTunnel${safe_tunnel}"
    try:
        wg_exe = (
            wireguard_exe_fn()
            if wireguard_exe_fn is not None
            else resolve_trusted_wireguard_exe(win32_ops=win32_ops)
        )
    except HelperError as exc:
        return (
            TelemetryResultPayload(
                outcome="wg_missing",
                success=False,
                tunnel_name=safe_tunnel,
                service_state="Unknown",
                exit_code=EXIT_WG_MISSING,
                detail=str(exc),
            ).sanitized(),
            "Unknown",
        )

    try:
        svc = svc_inspector(expected_service)
    except Exception:
        return (
            TelemetryResultPayload(
                outcome="service_absent",
                success=False,
                tunnel_name=safe_tunnel,
                service_state="Unknown",
                exit_code=EXIT_TELEMETRY_REJECTED,
                detail="Unable to inspect WireGuard tunnel service state.",
            ).sanitized(),
            "Unknown",
        )

    if not svc.exists:
        return (
            TelemetryResultPayload(
                outcome="service_absent",
                success=False,
                tunnel_name=safe_tunnel,
                service_state="ABSENT",
                exit_code=EXIT_TELEMETRY_REJECTED,
                detail="Target WireGuard tunnel service does not exist.",
            ).sanitized(),
            "ABSENT",
        )

    root = program_data_root if program_data_root is not None else get_trusted_program_data_root()
    runtime_dir = root / "MyTunnel" / "runtime"
    owned, reason = verify_service_ownership(
        safe_tunnel,
        svc,
        wg_exe,
        runtime_dir,
        win32_ops=win32_ops,
        kernel32=kernel32,
    )
    if not owned:
        return (
            TelemetryResultPayload(
                outcome="not_owned",
                success=False,
                tunnel_name=safe_tunnel,
                service_state=svc.state_name,
                exit_code=EXIT_NOT_OWNED_BY_MYTUNNEL,
                detail=reason,
            ).sanitized(),
            svc.state_name,
        )

    if svc.state_code != SERVICE_RUNNING:
        return (
            TelemetryResultPayload(
                outcome="service_absent",
                success=False,
                tunnel_name=safe_tunnel,
                service_state=svc.state_name,
                exit_code=EXIT_TELEMETRY_REJECTED,
                detail=f"Tunnel service is not RUNNING (state: {svc.state_name}).",
            ).sanitized(),
            svc.state_name,
        )
    return None, svc.state_name


def _encode_telemetry_response(
    request_id: str,
    session_token: str,
    seq: int,
    payload: TelemetryResultPayload,
) -> bytes:
    clean = payload.sanitized()
    obj = {
        "version": PROTOCOL_VERSION,
        "request_id": request_id,
        "session_token": session_token,
        "seq": seq,
        **asdict(clean),
    }
    encoded = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_PIPE_PAYLOAD_BYTES:
        fallback = TelemetryResultPayload(
            outcome="output_limit_exceeded",
            success=False,
            tunnel_name=clean.tunnel_name,
            service_state=clean.service_state,
            exit_code=EXIT_TELEMETRY_OUTPUT_LIMIT,
            detail="Serialized telemetry IPC response exceeded maximum frame size.",
        ).sanitized()
        obj = {
            "version": PROTOCOL_VERSION,
            "request_id": request_id,
            "session_token": session_token,
            "seq": seq,
            **asdict(fallback),
        }
        encoded = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return encoded


def process_telemetry_request_bytes(
    raw_bytes: bytes,
    session: TelemetrySessionState,
    *,
    program_data_root: Path | None = None,
    wireguard_exe_fn: Callable[[], Path] | None = None,
    wg_exe_fn: Callable[[], Path] | None = None,
    service_inspector_fn: Callable[[str], ServiceInspection] | None = None,
    wg_runner_fn: Callable[[Path, str, str], str] | None = None,
    win32_ops: object | None = None,
    kernel32: object | None = None,
) -> bytes:
    """Authenticate and dispatch one read-only telemetry session request."""
    try:
        req = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError):
        session.fatal_error = True
        return _encode_telemetry_response(
            "0" * 32,
            "0" * 64,
            0,
            TelemetryResultPayload(
                outcome="session_rejected",
                success=False,
                exit_code=EXIT_TELEMETRY_REJECTED,
                detail="Malformed UTF-8 JSON telemetry request.",
            ),
        )

    if not isinstance(req, dict) or set(req.keys()) != REQUIRED_TELEMETRY_REQUEST_KEYS:
        session.fatal_error = True
        return _encode_telemetry_response(
            "0" * 32,
            "0" * 64,
            0,
            TelemetryResultPayload(
                outcome="session_rejected",
                success=False,
                exit_code=EXIT_TELEMETRY_REJECTED,
                detail="Telemetry request schema does not match allowed keys.",
            ),
        )

    version = req.get("version")
    request_id = req.get("request_id")
    session_token = req.get("session_token")
    seq = req.get("seq")
    operation = req.get("operation")
    tunnel_name = req.get("tunnel_name")
    payload = req.get("payload")

    echo_req_id = request_id if isinstance(request_id, str) and REQUEST_ID_RE.fullmatch(request_id) else "0" * 32
    echo_token = session_token if isinstance(session_token, str) and SESSION_TOKEN_RE.fullmatch(session_token) else "0" * 64
    echo_seq = seq if type(seq) is int and seq >= 0 else 0

    def _reject(msg: str, *, fatal: bool = True, outcome: str = "session_rejected", code: int = EXIT_TELEMETRY_REJECTED) -> bytes:
        if fatal:
            session.fatal_error = True
        return _encode_telemetry_response(
            echo_req_id,
            session.bound_token if session.opened else echo_token,
            echo_seq,
            TelemetryResultPayload(
                outcome=outcome,
                success=False,
                tunnel_name=session.bound_tunnel if session.opened else "",
                exit_code=code,
                detail=msg,
            ),
        )

    if version != PROTOCOL_VERSION:
        return _reject("Unsupported telemetry protocol version.")
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        return _reject("Invalid telemetry request_id format.")
    if not isinstance(session_token, str) or not SESSION_TOKEN_RE.fullmatch(session_token):
        return _reject("Invalid telemetry session_token format.")
    if type(seq) is not int or seq <= 0:
        return _reject("Telemetry sequence number must be a positive integer.")
    if not isinstance(operation, str) or operation not in ALLOWED_TELEMETRY_OPERATIONS:
        return _reject("Unsupported telemetry operation.")
    if not isinstance(payload, dict) or payload:
        return _reject("Telemetry request payload must be an empty object.")
    try:
        safe_tunnel = validate_tunnel_name(tunnel_name if isinstance(tunnel_name, str) else "")
    except HelperError:
        return _reject("Invalid tunnel_name in telemetry request.")

    if operation == "OPEN_SESSION":
        if session.opened or session.closed:
            return _reject("Telemetry session is already open or closed.")
        if seq != 1:
            return _reject("OPEN_SESSION must use sequence number 1.")
        failure, svc_state = _verify_owned_running_tunnel(
            safe_tunnel,
            program_data_root=program_data_root,
            wireguard_exe_fn=wireguard_exe_fn,
            service_inspector_fn=service_inspector_fn,
            win32_ops=win32_ops,
            kernel32=kernel32,
        )
        if failure is not None:
            session.fatal_error = True
            return _encode_telemetry_response(request_id, session_token, seq, failure)
        session.opened = True
        session.bound_token = session_token
        session.bound_tunnel = safe_tunnel
        session.last_seq = 1
        session.record_request_id(request_id)
        return _encode_telemetry_response(
            request_id,
            session.bound_token,
            seq,
            TelemetryResultPayload(
                outcome="session_opened",
                success=True,
                tunnel_name=safe_tunnel,
                service_state=svc_state,
                exit_code=EXIT_SUCCESS,
                detail="Read-only telemetry session opened and bound.",
            ),
        )

    # All post-OPEN operations require valid bound session token, tunnel, monotonic seq, fresh request_id
    if not session.opened or session.closed:
        return _reject("Telemetry session is not open.")
    if not secrets.compare_digest(session_token, session.bound_token):
        return _reject("Telemetry session_token mismatch.")
    if safe_tunnel != session.bound_tunnel:
        return _reject("Telemetry request tunnel_name does not match bound session tunnel.")
    if seq <= session.last_seq:
        return _reject("Telemetry sequence number is out of order or replayed.")
    if session.has_seen_request_id(request_id):
        return _reject("Duplicate telemetry request_id (replay rejected).")

    session.last_seq = seq
    session.record_request_id(request_id)

    if operation == "CLOSE_SESSION":
        session.closed = True
        return _encode_telemetry_response(
            request_id,
            session.bound_token,
            seq,
            TelemetryResultPayload(
                outcome="session_closed",
                success=True,
                tunnel_name=session.bound_tunnel,
                service_state="Unknown",
                exit_code=EXIT_SUCCESS,
                detail="Telemetry session closed (tunnel left untouched).",
            ),
        )

    # POLL_TELEMETRY: recheck RUNNING + 4-factor MyTunnel ownership before every poll
    failure, svc_state = _verify_owned_running_tunnel(
        session.bound_tunnel,
        program_data_root=program_data_root,
        wireguard_exe_fn=wireguard_exe_fn,
        service_inspector_fn=service_inspector_fn,
        win32_ops=win32_ops,
        kernel32=kernel32,
    )
    if failure is not None:
        session.fatal_error = True
        return _encode_telemetry_response(request_id, session.bound_token, seq, failure)

    try:
        wg_cli = (
            wg_exe_fn()
            if wg_exe_fn is not None
            else resolve_trusted_wg_exe(wireguard_exe_fn=wireguard_exe_fn, win32_ops=win32_ops)
        )
    except HelperError as exc:
        session.fatal_error = True
        return _encode_telemetry_response(
            request_id,
            session.bound_token,
            seq,
            TelemetryResultPayload(
                outcome="wg_missing",
                success=False,
                tunnel_name=session.bound_tunnel,
                service_state=svc_state,
                exit_code=EXIT_WG_MISSING,
                detail=str(exc),
            ),
        )

    runner = wg_runner_fn or run_bounded_wg_telemetry_command
    try:
        hs_raw = runner(wg_cli, session.bound_tunnel, "latest-handshakes")
        tr_raw = runner(wg_cli, session.bound_tunnel, "transfer")
        return _encode_telemetry_response(
            request_id,
            session.bound_token,
            seq,
            TelemetryResultPayload(
                outcome="telemetry_ok",
                success=True,
                tunnel_name=session.bound_tunnel,
                service_state=svc_state,
                latest_handshakes=hs_raw,
                transfer=tr_raw,
                exit_code=EXIT_SUCCESS,
                detail="Telemetry captured.",
            ),
        )
    except HelperError as exc:
        outcome = (
            "output_limit_exceeded"
            if exc.exit_code == EXIT_TELEMETRY_OUTPUT_LIMIT
            else "command_failed"
        )
        return _encode_telemetry_response(
            request_id,
            session.bound_token,
            seq,
            TelemetryResultPayload(
                outcome=outcome,
                success=False,
                tunnel_name=session.bound_tunnel,
                service_state=svc_state,
                exit_code=exc.exit_code,
                detail=str(exc),
            ),
        )


def _wait_for_io_or_gui_exit(
    k32: object,
    event_handle: object,
    gui_proc_handle: object | None,
    timeout_ms: int,
) -> tuple[int, bool]:
    """Wait on overlapped event and optional GUI process handle; returns `(wait_rc, gui_exited)`."""
    bounded = max(1, int(timeout_ms))
    if gui_proc_handle:
        handles = (ctypes.c_void_p * 2)(event_handle, gui_proc_handle)
        rc = int(k32.WaitForMultipleObjects(2, handles, 0, bounded))  # type: ignore[attr-defined]
        if rc == WAIT_OBJECT_0 + 1:
            return rc, True
        return rc, False
    rc = int(k32.WaitForSingleObject(event_handle, bounded))  # type: ignore[attr-defined]
    return rc, False


def _read_exact_telemetry_frame(
    k32: object,
    err_fn: Callable[[], int],
    pipe_handle: object,
    event_handle: object,
    gui_proc_handle: object | None,
    n: int,
    deadline: float,
    *,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object]] | None = None,
) -> bytes | None:
    """Read `n` bytes returning `None` cleanly if pipe disconnects or GUI process exits."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        rem_ms = int((deadline - time.monotonic()) * 1000)
        if rem_ms <= 0:
            raise HelperError("Timed out waiting for telemetry IPC request.", exit_code=EXIT_TELEMETRY_REJECTED)
        k32.ResetEvent(event_handle)  # type: ignore[attr-defined]
        ov = _OVERLAPPED()
        ov.hEvent = event_handle
        buf = (ctypes.c_ubyte * remaining)()
        xfer = ctypes.c_uint32(0)
        if k32.ReadFile(pipe_handle, buf, remaining, ctypes.byref(xfer), ctypes.byref(ov)):  # type: ignore[attr-defined]
            got = int(xfer.value)
        else:
            err = int(err_fn())
            if err in (ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
                return None
            if err != ERROR_IO_PENDING:
                raise HelperError(f"Telemetry pipe read failed (Win32 error {err}).", exit_code=EXIT_INVALID_REQUEST)
            wait_rc, gui_exited = _wait_for_io_or_gui_exit(k32, event_handle, gui_proc_handle, rem_ms)
            if wait_rc == WAIT_OBJECT_0:
                if k32.GetOverlappedResult(pipe_handle, ctypes.byref(ov), ctypes.byref(xfer), 0):  # type: ignore[attr-defined]
                    got = int(xfer.value)
                else:
                    comp_err = int(err_fn())
                    if comp_err in (ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
                        return None
                    if comp_err != ERROR_IO_INCOMPLETE:
                        raise HelperError(
                            f"Telemetry overlapped read failed (Win32 error {comp_err}).",
                            exit_code=EXIT_INVALID_REQUEST,
                        )
                    completed, _ce, _ae = _cancel_and_await_overlapped(
                        k32, err_fn, pipe_handle, ov, event_handle, cancel_wait_ms=cancel_wait_ms
                    )
                    if not completed:
                        if retained_pending_ios is not None:
                            retained_pending_ios.append((ov, buf))
                        raise UnresolvedOverlappedIoError("Unresolved telemetry pipe read after ERROR_IO_INCOMPLETE.")
                    raise HelperError("Telemetry pipe read cancelled after incomplete signal.", exit_code=EXIT_INVALID_REQUEST)
            else:
                completed, _ce, _ae = _cancel_and_await_overlapped(
                    k32, err_fn, pipe_handle, ov, event_handle, cancel_wait_ms=cancel_wait_ms
                )
                if not completed:
                    if retained_pending_ios is not None:
                        retained_pending_ios.append((ov, buf))
                    raise UnresolvedOverlappedIoError("Unresolved telemetry pipe read during cancellation.")
                if gui_exited:
                    return None
                if wait_rc == WAIT_TIMEOUT:
                    raise HelperError("Telemetry IPC idle/open timeout expired.", exit_code=EXIT_SUCCESS)
                raise HelperError(f"Telemetry pipe wait failed ({wait_rc}).", exit_code=EXIT_INVALID_REQUEST)
        if got <= 0:
            return None
        if got > remaining:
            raise HelperError("Telemetry pipe read reported invalid transfer size.", exit_code=EXIT_INVALID_REQUEST)
        chunks.append(bytes(buf[:got]))
        remaining -= got
    return b"".join(chunks)


def _execute_telemetry_ipc_loop(
    handle: object,
    gui_pid: int,
    *,
    kernel32: object,
    request_handler_fn: Callable[[bytes, TelemetrySessionState], bytes] = process_telemetry_request_bytes,
    open_timeout_s: float = TELEMETRY_OPEN_TIMEOUT_S,
    idle_timeout_s: float = TELEMETRY_IDLE_TIMEOUT_S,
    max_lifetime_s: float = TELEMETRY_MAX_LIFETIME_S,
    io_timeout_s: float = DEFAULT_IPC_TIMEOUT_S,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object]] | None = None,
    unresolved_terminal_fn: Callable[[int, str], None] | None = _fail_fast_unresolved_io,
    time_fn: Callable[[], float] = time.monotonic,
) -> HelperResultPayload:
    """Serve multiple read-only telemetry frames over one authenticated named pipe."""
    err_fn = getattr(kernel32, "get_last_error", ctypes.get_last_error)
    event_handle = None
    gui_proc_handle = None
    pending_ios: list[tuple[object, object]] = [] if retained_pending_ios is None else retained_pending_ios
    unresolved_exc: UnresolvedOverlappedIoError | None = None
    session = TelemetrySessionState()
    start_time = time_fn()
    session_deadline = start_time + max(0.1, float(max_lifetime_s))

    try:
        verify_named_pipe_server_pid(handle, gui_pid, kernel32=kernel32)  # type: ignore[arg-type]
        open_proc = getattr(kernel32, "OpenProcess", None)
        if open_proc is not None:
            candidate_proc = open_proc(PROCESS_SYNCHRONIZE, 0, int(gui_pid))
            if candidate_proc:
                # Re-verify pipe server PID immediately after OpenProcess to mitigate PID reuse races.
                try:
                    verify_named_pipe_server_pid(handle, gui_pid, kernel32=kernel32)  # type: ignore[arg-type]
                    gui_proc_handle = candidate_proc
                except Exception:
                    kernel32.CloseHandle(candidate_proc)  # type: ignore[attr-defined]
                    raise

        event_handle = kernel32.CreateEventW(None, 1, 0, None)  # type: ignore[attr-defined]
        if not event_handle:
            raise HelperPlatformError("CreateEventW failed for telemetry pipe I/O.")

        while True:
            now = time_fn()
            if now >= session_deadline:
                return HelperResultPayload(
                    outcome="session_closed",
                    success=True,
                    tunnel_name=session.bound_tunnel,
                    exit_code=EXIT_SUCCESS,
                    detail="Telemetry session reached maximum lifetime (tunnel left untouched).",
                ).sanitized()
            wait_s = open_timeout_s if not session.opened else idle_timeout_s
            read_deadline = min(session_deadline, now + max(0.05, float(wait_s)))

            header = _read_exact_telemetry_frame(
                kernel32,
                err_fn,
                handle,
                event_handle,
                gui_proc_handle,
                4,
                read_deadline,
                cancel_wait_ms=cancel_wait_ms,
                retained_pending_ios=pending_ios,
            )
            if header is None:
                return HelperResultPayload(
                    outcome="session_closed",
                    success=True,
                    tunnel_name=session.bound_tunnel,
                    exit_code=EXIT_SUCCESS,
                    detail="Telemetry pipe closed or GUI exited (tunnel left untouched).",
                ).sanitized()

            msg_len = struct.unpack("!I", header)[0]
            if msg_len == 0 or msg_len > MAX_PIPE_PAYLOAD_BYTES:
                session.fatal_error = True
                break
            body_deadline = min(session_deadline, time_fn() + max(0.05, float(io_timeout_s)))
            req_bytes = _read_exact_telemetry_frame(
                kernel32,
                err_fn,
                handle,
                event_handle,
                gui_proc_handle,
                msg_len,
                body_deadline,
                cancel_wait_ms=cancel_wait_ms,
                retained_pending_ios=pending_ios,
            )
            if req_bytes is None:
                return HelperResultPayload(
                    outcome="session_closed",
                    success=True,
                    tunnel_name=session.bound_tunnel,
                    exit_code=EXIT_SUCCESS,
                    detail="Telemetry pipe closed mid-frame (tunnel left untouched).",
                ).sanitized()

            resp_bytes = request_handler_fn(req_bytes, session)
            framed_resp = frame_pipe_message(resp_bytes)
            write_deadline = time_fn() + max(0.05, float(io_timeout_s))
            _overlapped_pipe_write_all(
                kernel32,
                err_fn,
                handle,
                event_handle,
                framed_resp,
                write_deadline,
                cancel_wait_ms=cancel_wait_ms,
                retained_pending_ios=pending_ios,
            )
            if session.closed or session.fatal_error:
                return HelperResultPayload(
                    outcome="session_closed" if session.closed else "session_rejected",
                    success=bool(session.closed),
                    tunnel_name=session.bound_tunnel,
                    exit_code=EXIT_SUCCESS if session.closed else EXIT_TELEMETRY_REJECTED,
                    detail=(
                        "Telemetry session closed cleanly (tunnel left untouched)."
                        if session.closed
                        else "Telemetry session terminated after rejected request."
                    ),
                ).sanitized()

        return HelperResultPayload(
            outcome="session_rejected",
            success=False,
            tunnel_name=session.bound_tunnel,
            exit_code=EXIT_TELEMETRY_REJECTED,
            detail="Telemetry request frame exceeded size bounds.",
        ).sanitized()
    except HelperError as exc:
        if exc.exit_code == EXIT_SUCCESS:
            return HelperResultPayload(
                outcome="session_closed",
                success=True,
                tunnel_name=session.bound_tunnel,
                exit_code=EXIT_SUCCESS,
                detail=str(exc),
            ).sanitized()
        raise
    except UnresolvedOverlappedIoError as exc:
        unresolved_exc = exc
        raise
    finally:
        if pending_ios:
            for ov_item, buf_item in pending_ios:
                _UNRESOLVED_OVERLAPPED_RETAINED.append((ov_item, buf_item, event_handle))
        if gui_proc_handle:
            try:
                kernel32.CloseHandle(gui_proc_handle)  # type: ignore[attr-defined]
            except Exception:
                pass
        try:
            kernel32.CloseHandle(handle)  # type: ignore[attr-defined]
        finally:
            if pending_ios:
                detail = (
                    str(unresolved_exc)
                    if unresolved_exc is not None
                    else "Unresolved pending telemetry overlapped I/O; exiting fast."
                )
                if unresolved_terminal_fn is not None:
                    unresolved_terminal_fn(EXIT_UNRESOLVED_IPC_IO, detail)
            elif event_handle:
                kernel32.CloseHandle(event_handle)  # type: ignore[attr-defined]


def run_telemetry_ipc_client(
    pipe_name: str,
    gui_pid: int,
    *,
    open_timeout_s: float = TELEMETRY_OPEN_TIMEOUT_S,
    idle_timeout_s: float = TELEMETRY_IDLE_TIMEOUT_S,
    max_lifetime_s: float = TELEMETRY_MAX_LIFETIME_S,
) -> HelperResultPayload:
    """Connect to GUI telemetry pipe and serve read-only `wg.exe` requests until session ends."""
    _default_win32_check()
    safe_pipe = validate_telemetry_pipe_name(pipe_name)
    if gui_pid <= 0:
        raise HelperError("Valid --gui-pid is required for telemetry-ipc mode.", exit_code=EXIT_INVALID_REQUEST)

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_file_kernel32_api(k32)
    k32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.WriteFile.restype = ctypes.c_int
    k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    k32.CreateEventW.restype = ctypes.c_void_p
    k32.ResetEvent.argtypes = [ctypes.c_void_p]
    k32.ResetEvent.restype = ctypes.c_int
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.WaitForMultipleObjects.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_int,
        ctypes.c_uint32,
    ]
    k32.WaitForMultipleObjects.restype = ctypes.c_uint32
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.GetOverlappedResult.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_int,
    ]
    k32.GetOverlappedResult.restype = ctypes.c_int
    k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OVERLAPPED)]
    k32.CancelIoEx.restype = ctypes.c_int

    handle = k32.CreateFileW(
        safe_pipe,
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise HelperError(
            f"Unable to open GUI telemetry named pipe (Win32 error {ctypes.get_last_error()}).",
            exit_code=EXIT_INVALID_REQUEST,
        )

    return _execute_telemetry_ipc_loop(
        handle,
        gui_pid,
        kernel32=k32,
        open_timeout_s=open_timeout_s,
        idle_timeout_s=idle_timeout_s,
        max_lifetime_s=max_lifetime_s,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MyTunnel Protected Helper")
    parser.add_argument(
        "--action",
        required=True,
        choices=("validate-environment", "ipc", "telemetry-ipc", "connect", "disconnect"),
        help="Privileged operation to perform.",
    )
    parser.add_argument("--tunnel", default="", help="Sanitized WireGuard tunnel name.")
    parser.add_argument("--pipe", default="", help="Hardened IPC named pipe path.")
    parser.add_argument("--gui-pid", type=int, default=0, help="Parent GUI process ID.")
    return parser.parse_args(argv)


def run_helper(args: argparse.Namespace) -> HelperResultPayload:
    """Execute authenticated IPC operations or explicit validation checks."""
    if sys.platform == "win32":
        harden_process_dll_search()

    if args.action == "telemetry-ipc":
        if not args.pipe or args.gui_pid <= 0:
            raise HelperError(
                "Telemetry IPC mode requires valid --pipe and --gui-pid.",
                exit_code=EXIT_INVALID_REQUEST,
            )
        validate_telemetry_pipe_name(args.pipe)
        return run_telemetry_ipc_client(args.pipe, args.gui_pid)

    if args.pipe:
        validate_pipe_name(args.pipe)

    if args.action == "ipc":
        if not args.pipe or args.gui_pid <= 0:
            raise HelperError(
                "IPC mode requires valid --pipe and --gui-pid.",
                exit_code=EXIT_INVALID_REQUEST,
            )
        return run_ipc_client(args.pipe, args.gui_pid)

    safe_name = validate_tunnel_name(args.tunnel)
    if args.action == "validate-environment":
        runtime_dir = ensure_secure_runtime_hierarchy()
        return HelperResultPayload(
            outcome="environment_ok",
            success=True,
            tunnel_name=safe_name,
            exit_code=EXIT_SUCCESS,
            detail=f"Runtime directory verified at {runtime_dir}.",
        ).sanitized()

    return HelperResultPayload(
        outcome="not_implemented",
        success=False,
        tunnel_name=safe_name,
        exit_code=EXIT_NOT_IMPLEMENTED,
        detail="Authenticated named-pipe IPC session (--action ipc) is required for Connect/Disconnect.",
    ).sanitized()


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        result = run_helper(args)
        if _UNRESOLVED_OVERLAPPED_RETAINED:
            _fail_fast_unresolved_io(
                EXIT_UNRESOLVED_IPC_IO,
                "Cannot return normally with unresolved pending overlapped I/O.",
            )
        return result.exit_code
    except UnresolvedOverlappedIoError as exc:
        _fail_fast_unresolved_io(exc.exit_code, str(exc))
        return exc.exit_code
    except HelperError as exc:
        if _UNRESOLVED_OVERLAPPED_RETAINED:
            _fail_fast_unresolved_io(EXIT_UNRESOLVED_IPC_IO, str(exc))
        print(sanitize_detail(str(exc)), file=sys.stderr)
        return exc.exit_code
    except SystemExit as exc:
        if _UNRESOLVED_OVERLAPPED_RETAINED:
            _fail_fast_unresolved_io(
                EXIT_UNRESOLVED_IPC_IO,
                "Cannot finalize normally with unresolved pending overlapped I/O.",
            )
        return int(exc.code) if isinstance(exc.code, int) else EXIT_INVALID_REQUEST
    except Exception as exc:
        if _UNRESOLVED_OVERLAPPED_RETAINED:
            _fail_fast_unresolved_io(
                EXIT_UNRESOLVED_IPC_IO,
                f"Unexpected helper error with unresolved pending I/O: {type(exc).__name__}",
            )
        print(sanitize_detail(f"Unexpected helper error: {type(exc).__name__}"), file=sys.stderr)
        return EXIT_INVALID_REQUEST


if __name__ == "__main__":
    raise SystemExit(main())
