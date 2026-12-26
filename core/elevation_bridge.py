"""Protected Elevation Bridge for MyTunnel (Milestone 3, Step 3).

Coordinates secure, non-admin-to-elevated communication between the GUI process
and the protected elevated helper installed under `C:\\Program Files\\MyTunnel\\`:

1. Installation & Integrity Verification:
   - Never launches helper code from the writable project workspace.
   - Verifies local rooted containment inside `%ProgramFiles%`, checks the
     entire path chain for reparse points (fail-closed), inspects directory
     owner/protected DACL (`SYSTEM` + `Administrators` FullControl; optional
     `Users` strictly ReadAndExecute), validates `install_manifest.json` from
     that protected directory, checks `python313._pth` isolation, and verifies
     every installed binary/helper SHA-256 before launching anything.

2. Hardened Versioned IPC Protocol (`1.0`):
   - Creates a single-instance duplex named pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`
     and `PIPE_REJECT_REMOTE_CLIENTS`) restricted to current user, `SYSTEM`,
     and `Administrators`.
   - Launches exact `C:\\Program Files\\MyTunnel\\mytunnel_launcher.exe`
     (`--action ipc --pipe "..." --gui-pid <pid>`) via Win32
     `ShellExecuteExW("runas")` directly (no shell / `shell=False` equivalent),
     zero secrets/tokens in CLI arguments or environment variables, no fallback
     to `runtime_py\\python.exe`, and clean UAC-cancel handling.
   - Verifies connected pipe client PID matches `GetProcessId(hProcess)`, sends a
     length-prefixed `BridgeRequest` carrying a random 128-bit `request_id` and
     256-bit `session_token`, validates strict timeouts via overlapped Win32 I/O,
     and verifies response schema + constant-time `session_token` match.
"""

from __future__ import annotations

import atexit
import base64
import binascii
import ctypes
import hashlib
import json
import logging
import os
import re
import secrets
import struct
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from core.elevated_helper import (
    ACCESS_ALLOWED_ACE_TYPE,
    ADMIN_SID_STR,
    ALLOWED_RUNTIME_SIDS,
    ALLOWED_TELEMETRY_OPERATIONS,
    ALLOWED_TELEMETRY_OUTCOMES,
    CANCEL_COMPLETION_TIMEOUT_MS,
    CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION,
    DaclAceInfo,
    ERROR_IO_INCOMPLETE,
    ERROR_NOT_FOUND,
    ERROR_OPERATION_ABORTED,
    EXIT_CONFIG_VALIDATION,
    EXIT_INVALID_REQUEST,
    EXIT_SERVICE_INSTALL_FAILED,
    EXIT_UNRESOLVED_IPC_IO,
    FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES,
    GENERIC_ALL,
    INHERITED_ACE,
    INHERIT_ONLY_ACE,
    INVALID_HANDLE_VALUE,
    MAX_CONNECT_CONFIG_BYTES,
    MAX_PIPE_PAYLOAD_BYTES,
    MAX_WG_STDOUT_BYTES,
    NO_PROPAGATE_INHERIT_ACE,
    OBJECT_INHERIT_ACE,
    OPEN_EXISTING,
    OWNER_SECURITY_INFORMATION,
    PROTOCOL_VERSION,
    READ_CONTROL,
    REQUIRED_INHERIT_FLAGS,
    REQUIRED_TELEMETRY_REQUEST_KEYS,
    SAFE_OUTCOME_RE,
    SAFE_PIPE_NAME_RE,
    SAFE_STATE_RE,
    SAFE_TUNNEL_NAME_RE,
    SE_DACL_PROTECTED,
    SE_FILE_OBJECT,
    SHA256_HEX_RE,
    SYSTEM_SID_STR,
    TELEMETRY_PIPE_NAME_RE,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT,
    HelperError,
    UnsafeRuntimeDirectoryError,
    _ACCESS_ALLOWED_ACE,
    _ACL_SIZE_INFORMATION,
    _BY_HANDLE_FILE_INFORMATION,
    _open_and_validate_regular_file_handle,
    _sid_pointer_to_string,
    frame_pipe_message,
    get_trusted_program_files_root,
    is_reparse_point,
    read_framed_pipe_message,
    read_safe_regular_file_bytes,
    sanitize_detail,
    validate_raw_telemetry_output,
    validate_tunnel_name,
)
from models.connection import HelperOperationResult, HelperOutcome

if sys.platform == "win32":
    from ctypes import wintypes
else:  # pragma: no cover
    wintypes = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# --- Protocol & Security Constants ------------------------------------------

ALLOWED_OPERATIONS = frozenset({"CONNECT", "DISCONNECT", "STATUS"})
ALLOWED_RESPONSE_OUTCOMES = frozenset(
    {
        "connect_ok",
        "disconnect_ok",
        "status_ok",
        "service_install_failed",
        "adapter_detection_failed",
        "uac_cancelled",
        "cleanup_failed",
        "service_remove_failed",
        "not_owned",
        "runtime_dir_unsafe",
        "helper_invalid",
    }
)
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SESSION_TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_REQUEST_KEYS = frozenset({"version", "request_id", "session_token", "operation", "tunnel_name", "payload"})
REQUIRED_RESPONSE_KEYS = frozenset(
    {
        "version",
        "request_id",
        "session_token",
        "outcome",
        "success",
        "tunnel_name",
        "service_state",
        "adapter_present",
        "adapter_checked",
        "runtime_file_retained",
        "retained_path",
        "exit_code",
        "detail",
    }
)

USERS_SID_STR = "S-1-5-32-545"
ALLOWED_INSTALL_SIDS = frozenset({*ALLOWED_RUNTIME_SIDS, USERS_SID_STR})
USERS_READ_EXECUTE_MASK = 0x001200A9  # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE (incl. SYNCHRONIZE)
SE_DACL_PRESENT = 0x0004
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800

LAUNCHER_FILENAME = "mytunnel_launcher.exe"
CONTROL_ACTION = "ipc"
TELEMETRY_ACTION = "telemetry-ipc"
MAX_MANIFEST_FILE_BYTES = 2_097_152
MAX_INSTALLED_FILE_BYTES = 33_554_432  # Accommodates CPython 3.13 DLLs (~6 MiB) with strict cap

# Win32 IPC / Process constants
PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008

ERROR_IO_PENDING = 997
ERROR_PIPE_CONNECTED = 535
ERROR_CANCELLED = 1223
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF
INFINITE_TIMEOUT_DEFAULT_CONNECT_S = 35.0
DEFAULT_IO_TIMEOUT_S = 15.0
DEFAULT_TELEMETRY_IO_TIMEOUT_S = 10.0
DEFAULT_TELEMETRY_CLOSE_WAIT_MS = 2_000
REQUIRED_TELEMETRY_RESPONSE_KEYS = frozenset(
    {
        "version",
        "request_id",
        "session_token",
        "seq",
        "outcome",
        "success",
        "tunnel_name",
        "service_state",
        "latest_handshakes",
        "transfer",
        "exit_code",
        "detail",
    }
)

SEE_MASK_NOCLOSEPROCESS = 0x00000040
SEE_MASK_FLAG_NO_UI = 0x00000400
SW_HIDE = 0
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1


# --- Typed Exceptions & Models ----------------------------------------------


class BridgeError(Exception):
    """Sanitized failure raised by the elevation bridge."""

    def __init__(
        self,
        message: str,
        *,
        outcome: HelperOutcome = HelperOutcome.HELPER_INVALID,
        exit_code: int = EXIT_INVALID_REQUEST,
    ) -> None:
        super().__init__(sanitize_detail(message))
        self.outcome = outcome
        self.exit_code = exit_code


class HelperNotInstalledError(BridgeError):
    """Raised when the protected helper is not present at its official path."""


class HelperIntegrityError(BridgeError):
    """Raised when helper manifest, hash, or runtime isolation verification fails."""


class UnsafeHelperPathError(BridgeError):
    """Raised when helper directories fail ACL, containment, or reparse checks."""


class ElevationCancelledError(BridgeError):
    """Raised when the user cancels the UAC prompt or elevation is refused."""

    def __init__(self, message: str = "Administrator elevation was cancelled by the user.") -> None:
        super().__init__(message, outcome=HelperOutcome.UAC_CANCELLED, exit_code=ERROR_CANCELLED)


class BridgeTimeoutError(BridgeError):
    """Raised when named-pipe connection or helper I/O exceeds its timeout."""

    def __init__(
        self,
        message: str = "Timed out waiting for elevated helper response.",
        *,
        outcome: HelperOutcome = HelperOutcome.SERVICE_INSTALL_FAILED,
        exit_code: int = EXIT_SERVICE_INSTALL_FAILED,
    ) -> None:
        super().__init__(message, outcome=outcome, exit_code=exit_code)


class BridgeUnresolvedIoError(BridgeTimeoutError):
    """Raised when overlapped I/O cancellation could not confirm kernel completion."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            outcome=HelperOutcome.SERVICE_INSTALL_FAILED,
            exit_code=EXIT_UNRESOLVED_IPC_IO,
        )


class BridgeProtocolError(BridgeError):
    """Raised when a request or response violates protocol schema or authentication."""


_UNRESOLVED_IO_LOCK = threading.Lock()
# Process-lifetime quarantine list holding `(ov, buf, event_handle, pipe_handle)` tuples
# for any GUI-side overlapped pipe operation whose completion could not be confirmed.
# Entries are intentionally never cleared or closed while Python runs, and an atexit guard
# terminates via `os._exit` before `Py_FinalizeEx()` teardown can release them.
_UNRESOLVED_OVERLAPPED_RETAINED: list[tuple[object, object | None, object, object]] = []
_UNRESOLVED_ATEXIT_REGISTERED = False


def _atexit_bailout_if_unresolved_io() -> None:
    """Exit before Py_FinalizeEx global cleanup if unresolved overlapped I/O was quarantined."""
    with _UNRESOLVED_IO_LOCK:
        has_unresolved = bool(_UNRESOLVED_OVERLAPPED_RETAINED)
    if has_unresolved:
        try:
            print(
                "MyTunnel bridge exiting fast to preserve unconfirmed overlapped I/O buffers.",
                file=sys.stderr,
                flush=True,
            )
        except Exception:
            pass
        os._exit(EXIT_UNRESOLVED_IPC_IO)


def _quarantine_unresolved_overlapped_io(
    ov: object,
    buf: object | None,
    event_handle: object,
    pipe_handle: object,
) -> None:
    """Retain unresolved OVERLAPPED/buffer/handles for the remainder of process lifetime."""
    global _UNRESOLVED_ATEXIT_REGISTERED
    with _UNRESOLVED_IO_LOCK:
        _UNRESOLVED_OVERLAPPED_RETAINED.append((ov, buf, event_handle, pipe_handle))
        if not _UNRESOLVED_ATEXIT_REGISTERED:
            atexit.register(_atexit_bailout_if_unresolved_io)
            _UNRESOLVED_ATEXIT_REGISTERED = True


@dataclass(frozen=True)
class ProtectedInstallationInfo:
    """Verified metadata describing the installed elevated helper under Program Files."""

    install_root: Path
    helper_path: Path
    python_exe: Path
    manifest_path: Path
    helper_sha256: str
    verified_file_count: int
    launcher_exe: Path | None = None
    launcher_sha256: str | None = None


@dataclass(frozen=True)
class BridgeRequest:
    """Strict, versioned request transmitted over the local authenticated pipe."""

    version: str
    request_id: str
    session_token: str
    operation: str
    tunnel_name: str
    payload: dict[str, object]

    def to_json_bytes(self) -> bytes:
        validate_bridge_request_fields(
            version=self.version,
            request_id=self.request_id,
            session_token=self.session_token,
            operation=self.operation,
            tunnel_name=self.tunnel_name,
            payload=self.payload,
        )
        raw = json.dumps(asdict(self), separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_PIPE_PAYLOAD_BYTES:
            raise BridgeProtocolError(
                f"IPC request size ({len(raw)} bytes) exceeds limit ({MAX_PIPE_PAYLOAD_BYTES} bytes).",
                exit_code=EXIT_INVALID_REQUEST,
            )
        return raw


@dataclass(frozen=True)
class BridgeResponse:
    """Validated, sanitized response received from the elevated helper."""

    version: str
    request_id: str
    session_token: str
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

    def to_helper_operation_result(self) -> HelperOperationResult:
        """Convert IPC response to domain `HelperOperationResult` safely."""
        try:
            mapped = HelperOutcome(self.outcome)
        except ValueError:
            mapped = HelperOutcome.SERVICE_INSTALL_FAILED if not self.success else HelperOutcome.CONNECT_OK
        return HelperOperationResult(
            outcome=mapped,
            success=self.success,
            tunnel_name=self.tunnel_name,
            service_state=self.service_state,
            adapter_present=bool(self.adapter_checked and self.adapter_present),
            runtime_file_retained=self.runtime_file_retained,
            retained_path=self.retained_path,
            exit_code=self.exit_code,
            detail=self.detail,
        )


# --- Protocol Validation Helpers --------------------------------------------


def validate_bridge_request_fields(
    *,
    version: object,
    request_id: object,
    session_token: object,
    operation: object,
    tunnel_name: object,
    payload: object,
) -> None:
    """Strictly validate request fields and allowlists without echoing secrets."""
    if version != PROTOCOL_VERSION:
        raise BridgeProtocolError("Unsupported IPC protocol version.")
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise BridgeProtocolError("Invalid IPC request_id format.")
    if not isinstance(session_token, str) or not SESSION_TOKEN_RE.fullmatch(session_token):
        raise BridgeProtocolError("Invalid IPC session_token format (must be 256-bit hex).")
    if not isinstance(operation, str) or operation not in ALLOWED_OPERATIONS:
        raise BridgeProtocolError("Unsupported IPC operation.")
    if not isinstance(tunnel_name, str) or not SAFE_TUNNEL_NAME_RE.fullmatch(tunnel_name):
        raise BridgeProtocolError("Invalid tunnel_name in IPC request.")
    if not isinstance(payload, dict):
        raise BridgeProtocolError("IPC payload must be a JSON object.")

    if operation == "CONNECT":
        if set(payload.keys()) != {"config_b64"}:
            raise BridgeProtocolError("CONNECT payload must contain only 'config_b64'.")
        cfg_b64 = payload.get("config_b64")
        if not isinstance(cfg_b64, str) or not cfg_b64:
            raise BridgeProtocolError("CONNECT payload 'config_b64' must be a non-empty string.")
        try:
            decoded = base64.b64decode(cfg_b64.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise BridgeProtocolError("CONNECT payload 'config_b64' is not valid base64.", exit_code=EXIT_CONFIG_VALIDATION) from exc
        if len(decoded) == 0 or len(decoded) > MAX_CONNECT_CONFIG_BYTES:
            raise BridgeProtocolError(
                f"CONNECT configuration size must be 1..{MAX_CONNECT_CONFIG_BYTES} bytes.",
                exit_code=EXIT_CONFIG_VALIDATION,
            )
    else:
        if payload:
            raise BridgeProtocolError(f"{operation} payload must be an empty object.")


def build_bridge_request(
    operation: str,
    tunnel_name: str,
    *,
    config_bytes: bytes | None = None,
    request_id: str | None = None,
    session_token: str | None = None,
) -> BridgeRequest:
    """Build a cryptographically bound IPC request for the helper."""
    safe_tunnel = validate_tunnel_name(tunnel_name)
    req_id = request_id if request_id is not None else secrets.token_hex(16)
    token = session_token if session_token is not None else secrets.token_hex(32)

    if operation == "CONNECT":
        if not isinstance(config_bytes, (bytes, bytearray)) or len(config_bytes) == 0:
            raise BridgeProtocolError("CONNECT requires non-empty configuration bytes.", exit_code=EXIT_CONFIG_VALIDATION)
        if len(config_bytes) > MAX_CONNECT_CONFIG_BYTES:
            raise BridgeProtocolError(
                f"Configuration exceeds maximum IPC payload cap ({MAX_CONNECT_CONFIG_BYTES} bytes).",
                exit_code=EXIT_CONFIG_VALIDATION,
            )
        try:
            bytes(config_bytes).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise BridgeProtocolError("Configuration bytes must be valid UTF-8.", exit_code=EXIT_CONFIG_VALIDATION) from exc
        payload: dict[str, object] = {"config_b64": base64.b64encode(bytes(config_bytes)).decode("ascii")}
    elif operation in ("DISCONNECT", "STATUS"):
        if config_bytes is not None:
            raise BridgeProtocolError(f"{operation} must not include configuration bytes.")
        payload = {}
    else:
        raise BridgeProtocolError("Unsupported IPC operation.")

    req = BridgeRequest(
        version=PROTOCOL_VERSION,
        request_id=req_id,
        session_token=token,
        operation=operation,
        tunnel_name=safe_tunnel,
        payload=payload,
    )
    req.to_json_bytes()
    return req


def parse_and_validate_bridge_response(
    raw_bytes: bytes,
    *,
    expected_request_id: str,
    expected_session_token: str,
) -> BridgeResponse:
    """Strictly parse, authenticate, and sanitize an IPC response from the helper."""
    if not raw_bytes or len(raw_bytes) > MAX_PIPE_PAYLOAD_BYTES:
        raise BridgeProtocolError("IPC response size is empty or exceeds maximum frame cap.")

    try:
        data = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BridgeProtocolError("Malformed JSON in IPC response.") from exc

    if not isinstance(data, dict) or set(data.keys()) != REQUIRED_RESPONSE_KEYS:
        raise BridgeProtocolError("IPC response schema does not match allowed keys.")

    if data.get("version") != PROTOCOL_VERSION:
        raise BridgeProtocolError("Mismatched protocol version in IPC response.")

    resp_req_id = data.get("request_id")
    if not isinstance(resp_req_id, str) or resp_req_id != expected_request_id:
        raise BridgeProtocolError("IPC response request_id mismatch.")

    resp_token = data.get("session_token")
    if not isinstance(resp_token, str) or not secrets.compare_digest(resp_token, expected_session_token):
        raise BridgeProtocolError("IPC response session_token authentication failed.")

    outcome = data.get("outcome")
    if not isinstance(outcome, str) or outcome not in ALLOWED_RESPONSE_OUTCOMES or not SAFE_OUTCOME_RE.fullmatch(outcome):
        raise BridgeProtocolError("Unsupported or invalid outcome code in IPC response.")

    success = data.get("success")
    adapter_present = data.get("adapter_present")
    adapter_checked = data.get("adapter_checked")
    runtime_retained = data.get("runtime_file_retained")
    exit_code = data.get("exit_code")
    if (
        not isinstance(success, bool)
        or not isinstance(adapter_present, bool)
        or not isinstance(adapter_checked, bool)
        or not isinstance(runtime_retained, bool)
    ):
        raise BridgeProtocolError("Invalid boolean field types in IPC response.")
    if type(exit_code) is not int:
        raise BridgeProtocolError("Invalid integer exit_code in IPC response.")

    tunnel_val = data.get("tunnel_name")
    if not isinstance(tunnel_val, str) or (tunnel_val and not SAFE_TUNNEL_NAME_RE.fullmatch(tunnel_val)):
        tunnel_val = ""

    raw_state = sanitize_detail(str(data.get("service_state", "Unknown"))).strip()
    clean_state = raw_state if SAFE_STATE_RE.fullmatch(raw_state) else "Unknown"

    retained_path_val = data.get("retained_path")
    detail_val = data.get("detail")
    if not isinstance(retained_path_val, str) or not isinstance(detail_val, str):
        raise BridgeProtocolError("Invalid string field types in IPC response.")

    return BridgeResponse(
        version=PROTOCOL_VERSION,
        request_id=resp_req_id,
        session_token=resp_token,
        outcome=outcome,
        success=success,
        tunnel_name=tunnel_val,
        service_state=clean_state,
        adapter_present=bool(adapter_checked and adapter_present),
        adapter_checked=adapter_checked,
        runtime_file_retained=runtime_retained,
        retained_path=sanitize_detail(retained_path_val),
        exit_code=exit_code,
        detail=sanitize_detail(detail_val),
    )


# --- Protected Installation Path, ACL, and Manifest Verification ------------


def validate_install_dacl_entries(
    dir_path: Path,
    owner_sid: str,
    dacl_protected: bool,
    aces: list[DaclAceInfo] | None,
) -> None:
    """Verify `C:\\Program Files\\MyTunnel` DACL allows write only by SYSTEM/Admins."""
    if owner_sid not in ALLOWED_RUNTIME_SIDS:
        raise UnsafeHelperPathError(
            f"Unsafe helper directory owner '{owner_sid}' (expected SYSTEM or Administrators)."
        )
    if not dacl_protected:
        raise UnsafeHelperPathError(
            f"Protected helper directory '{dir_path}' must block inherited permissions."
        )
    if not aces:
        raise UnsafeHelperPathError(f"Protected helper directory '{dir_path}' has an empty DACL.")

    seen_sids: set[str] = set()
    has_system_full = False
    has_admin_full = False

    for ace in aces:
        if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE:
            raise UnsafeHelperPathError(f"Unexpected ACE type {ace.ace_type} on helper directory.")
        if ace.sid not in ALLOWED_INSTALL_SIDS:
            raise UnsafeHelperPathError(f"Unauthorized SID '{ace.sid}' on helper directory.")
        if ace.sid in seen_sids:
            raise UnsafeHelperPathError(f"Duplicate or conflicting ACE for '{ace.sid}' on helper directory.")
        seen_sids.add(ace.sid)

        if ace.ace_flags & (INHERITED_ACE | INHERIT_ONLY_ACE | NO_PROPAGATE_INHERIT_ACE):
            raise UnsafeHelperPathError(f"Unsupported inheritance/inherited ACE flags for '{ace.sid}'.")
        if ace.ace_flags != REQUIRED_INHERIT_FLAGS:
            raise UnsafeHelperPathError(f"ACE flags ({ace.ace_flags:#x}) must be exact OI|CI on '{ace.sid}'.")

        if ace.sid in ALLOWED_RUNTIME_SIDS:
            if ace.mask not in (FILE_ALL_ACCESS, GENERIC_ALL, FILE_ALL_ACCESS | GENERIC_ALL):
                raise UnsafeHelperPathError(f"Incomplete permissions ({ace.mask:#x}) for '{ace.sid}'.")
            if ace.sid == SYSTEM_SID_STR:
                has_system_full = True
            if ace.sid == ADMIN_SID_STR:
                has_admin_full = True
        else:
            if (ace.mask & ~USERS_READ_EXECUTE_MASK) != 0 or (ace.mask & 0x000200A9) != 0x000200A9:
                raise UnsafeHelperPathError(f"Unsafe writable/excessive mask ({ace.mask:#x}) for Users.")

    if not has_system_full or not has_admin_full:
        raise UnsafeHelperPathError("Helper directory is missing SYSTEM or Administrators FullControl.")


def validate_pe64_executable_bytes(data: bytes, *, label: str = LAUNCHER_FILENAME) -> None:
    """Validate that `data` is a well-formed Windows AMD64 PE32+ image."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 128:
        raise HelperIntegrityError(f"Binary '{label}' is too small to be a valid PE32+ executable.")
    if data[0:2] != b"MZ":
        raise HelperIntegrityError(f"Binary '{label}' is missing MZ DOS signature.")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset <= 0 or pe_offset + 26 > len(data):
        raise HelperIntegrityError(f"Binary '{label}' has an invalid PE header offset.")
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise HelperIntegrityError(f"Binary '{label}' is missing PE signature.")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    if machine != 0x8664:
        raise HelperIntegrityError(f"Binary '{label}' is not AMD64 (machine {machine:#06x}).")
    opt_magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
    if opt_magic != 0x020B:
        raise HelperIntegrityError(f"Binary '{label}' is not PE32+ (magic {opt_magic:#06x}).")


def validate_protected_file_dacl_entries(
    file_path: Path,
    owner_sid: str,
    dacl_present: bool,
    aces: list[DaclAceInfo] | None,
) -> None:
    """Verify protected file DACL matches native launcher `ACL_PROFILE_PROTECTED_FILE`."""
    if owner_sid not in ALLOWED_RUNTIME_SIDS:
        raise UnsafeHelperPathError(
            f"Unsafe protected file owner '{owner_sid}' on '{file_path}' (expected SYSTEM or Administrators)."
        )
    if not dacl_present:
        raise UnsafeHelperPathError(f"Protected file '{file_path}' has no DACL present.")
    if not aces:
        raise UnsafeHelperPathError(f"Protected file '{file_path}' has a NULL or empty DACL.")

    seen_sids: set[str] = set()
    has_system_full = False
    has_admin_full = False

    for ace in aces:
        if ace.ace_type != ACCESS_ALLOWED_ACE_TYPE:
            raise UnsafeHelperPathError(f"Unexpected ACE type {ace.ace_type} on protected file '{file_path}'.")
        if ace.sid not in ALLOWED_INSTALL_SIDS:
            raise UnsafeHelperPathError(f"Unauthorized SID '{ace.sid}' on protected file '{file_path}'.")
        if ace.sid in seen_sids:
            raise UnsafeHelperPathError(f"Duplicate or conflicting ACE for '{ace.sid}' on protected file '{file_path}'.")
        seen_sids.add(ace.sid)

        if ace.ace_flags not in (0, INHERITED_ACE):
            raise UnsafeHelperPathError(
                f"Disallowed ACE flags ({ace.ace_flags:#x}) for '{ace.sid}' on protected file '{file_path}'."
            )

        if ace.sid in ALLOWED_RUNTIME_SIDS:
            if ace.mask not in (FILE_ALL_ACCESS, GENERIC_ALL, FILE_ALL_ACCESS | GENERIC_ALL):
                raise UnsafeHelperPathError(
                    f"Incomplete permissions ({ace.mask:#x}) for '{ace.sid}' on protected file '{file_path}'."
                )
            if ace.sid == SYSTEM_SID_STR:
                has_system_full = True
            if ace.sid == ADMIN_SID_STR:
                has_admin_full = True
        else:
            if (ace.mask & ~USERS_READ_EXECUTE_MASK) != 0 or (ace.mask & 0x000200A9) != 0x000200A9:
                raise UnsafeHelperPathError(
                    f"Unsafe writable/excessive mask ({ace.mask:#x}) for Users on protected file '{file_path}'."
                )

    if not has_system_full or not has_admin_full:
        raise UnsafeHelperPathError(
            f"Protected file '{file_path}' is missing SYSTEM or Administrators FullControl."
        )


def _normalize_required_sha256_pin(value: str | None, *, label: str) -> str:
    if not isinstance(value, str):
        raise HelperIntegrityError(
            f"Elevation bridge requires an independently trusted {label} SHA-256 pin."
        )
    candidate = value.strip().lower()
    if not SHA256_HEX_RE.fullmatch(candidate):
        raise HelperIntegrityError(f"Invalid {label} format (expected 64-character hex SHA-256).")
    return candidate


def _validate_launcher_path(
    install_root: Path,
    launcher_exe: Path | None,
    *,
    require_exact_default_root: bool = False,
) -> Path:
    """Validate that `launcher_exe` is strictly `<install_root>\\mytunnel_launcher.exe`."""
    if launcher_exe is None:
        raise HelperIntegrityError(
            f"Protected native launcher '{LAUNCHER_FILENAME}' is missing from installation metadata."
        )
    root_str = str(install_root)
    launcher_str = str(launcher_exe)
    if (
        not root_str
        or not launcher_str
        or root_str.startswith("\\\\")
        or launcher_str.startswith("\\\\")
        or not install_root.is_absolute()
        or not launcher_exe.is_absolute()
        or ".." in install_root.parts
        or ".." in launcher_exe.parts
    ):
        raise UnsafeHelperPathError("Protected launcher path contains disallowed path components.")
    if (len(root_str) > 2 and ":" in root_str[2:]) or (len(launcher_str) > 2 and ":" in launcher_str[2:]):
        raise UnsafeHelperPathError("Protected launcher path must not contain alternate data stream colons.")
    if launcher_exe.name != LAUNCHER_FILENAME:
        raise UnsafeHelperPathError(
            f"Refusing non-launcher executable '{launcher_exe.name}'; exact '{LAUNCHER_FILENAME}' is required."
        )

    norm_expected = os.path.normcase(os.path.abspath(install_root / LAUNCHER_FILENAME))
    norm_actual = os.path.normcase(os.path.abspath(launcher_exe))
    if norm_actual != norm_expected:
        raise UnsafeHelperPathError(
            f"Refusing substituted launcher path outside '{install_root / LAUNCHER_FILENAME}'."
        )

    if require_exact_default_root:
        try:
            trusted_pf = get_trusted_program_files_root()
        except HelperError as exc:
            raise UnsafeHelperPathError(str(exc)) from exc
        default_launcher = Path(os.path.abspath(trusted_pf)) / "MyTunnel" / LAUNCHER_FILENAME
        if norm_actual != os.path.normcase(os.path.abspath(default_launcher)):
            raise UnsafeHelperPathError(
                f"Production launch requires exact protected path '{default_launcher}'."
            )

    return Path(os.path.abspath(launcher_exe))


def build_native_launcher_parameters(action: str, pipe_name: str, gui_pid: int) -> str:
    """Build strict CLI arguments matching `native/mytunnel_launcher.c:parse_strict_args`."""
    if action == CONTROL_ACTION:
        if not SAFE_PIPE_NAME_RE.fullmatch(pipe_name):
            raise BridgeProtocolError("Control pipe name failed exact namespace validation.")
    elif action == TELEMETRY_ACTION:
        if not TELEMETRY_PIPE_NAME_RE.fullmatch(pipe_name):
            raise BridgeProtocolError("Telemetry pipe name failed exact namespace validation.")
    else:
        raise BridgeProtocolError("Unsupported native launcher IPC action.")

    if type(gui_pid) is not int or gui_pid < 1 or gui_pid > 0xFFFFFFFF:
        raise BridgeProtocolError("GUI PID must be a positive 32-bit integer.")

    return f'--action {action} --pipe "{pipe_name}" --gui-pid {gui_pid}'


def _read_handle_owner_and_dacl(
    handle: object,
    advapi32: object,
    kernel32: object,
    *,
    label: str,
) -> tuple[str, int, list[DaclAceInfo]]:
    """Read owner SID, control flags, and parsed ACCESS_ALLOWED ACEs from an open handle."""
    owner_sid = ctypes.c_void_p()
    dacl_ptr = ctypes.c_void_p()
    sec_desc = ctypes.c_void_p()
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
        raise UnsafeHelperPathError(f"GetSecurityInfo failed on {label} (error {rc}).")

    try:
        owner_str = _sid_pointer_to_string(advapi32, kernel32, owner_sid)
        if not dacl_ptr.value:
            raise UnsafeHelperPathError(f"{label} has a NULL DACL.")

        control = ctypes.c_uint16(0)
        revision = ctypes.c_uint32(0)
        advapi32.GetSecurityDescriptorControl.argtypes = [  # type: ignore[attr-defined]
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint16),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int  # type: ignore[attr-defined]
        if not advapi32.GetSecurityDescriptorControl(sec_desc, ctypes.byref(control), ctypes.byref(revision)):  # type: ignore[attr-defined]
            raise UnsafeHelperPathError(f"Failed reading {label} security descriptor flags.")

        acl_info = _ACL_SIZE_INFORMATION()
        advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]  # type: ignore[attr-defined]
        advapi32.GetAclInformation.restype = ctypes.c_int  # type: ignore[attr-defined]
        if not advapi32.GetAclInformation(dacl_ptr, ctypes.byref(acl_info), ctypes.sizeof(acl_info), 2):  # type: ignore[attr-defined]
            raise UnsafeHelperPathError(f"GetAclInformation failed on {label}.")

        advapi32.GetAce.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]  # type: ignore[attr-defined]
        advapi32.GetAce.restype = ctypes.c_int  # type: ignore[attr-defined]
        parsed_aces: list[DaclAceInfo] = []
        for idx in range(acl_info.AceCount):
            ace_ptr = ctypes.c_void_p()
            if not advapi32.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)):  # type: ignore[attr-defined]
                raise UnsafeHelperPathError(f"GetAce failed while inspecting {label} DACL.")
            ace_hdr = ctypes.cast(ace_ptr, ctypes.POINTER(_ACCESS_ALLOWED_ACE)).contents
            if ace_hdr.AceType != ACCESS_ALLOWED_ACE_TYPE:
                raise UnsafeHelperPathError(f"Unexpected ACE type {ace_hdr.AceType} on {label}.")
            sid_str = _sid_pointer_to_string(advapi32, kernel32, ctypes.c_void_p(ace_ptr.value + 8))
            parsed_aces.append(
                DaclAceInfo(
                    ace_type=ace_hdr.AceType,
                    ace_flags=ace_hdr.AceFlags,
                    mask=ace_hdr.Mask,
                    sid=sid_str,
                )
            )
        return owner_str, int(control.value), parsed_aces
    finally:
        if sec_desc.value:
            kernel32.LocalFree(sec_desc)  # type: ignore[attr-defined]


def _inspect_protected_file_acl_win32(file_path: Path) -> None:
    """Open `file_path` without following reparse points and validate its owner/DACL on handle."""
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    try:
        opened = _open_and_validate_regular_file_handle(
            file_path,
            desired_access=READ_CONTROL | FILE_READ_ATTRIBUTES,
            share_mode=FILE_SHARE_READ,
            allow_missing=False,
            kernel32=kernel32,
        )
    except UnsafeRuntimeDirectoryError as exc:
        raise UnsafeHelperPathError(str(exc)) from exc
    if opened is None:
        raise UnsafeHelperPathError(f"Protected file '{file_path}' is missing.")
    handle, _ = opened
    try:
        owner_str, ctrl_flags, parsed_aces = _read_handle_owner_and_dacl(
            handle,
            advapi32,
            kernel32,
            label=f"protected file '{file_path.name}'",
        )
        validate_protected_file_dacl_entries(
            file_path=file_path,
            owner_sid=owner_str,
            dacl_present=bool(ctrl_flags & SE_DACL_PRESENT),
            aces=parsed_aces,
        )
    except UnsafeRuntimeDirectoryError as exc:
        raise UnsafeHelperPathError(str(exc)) from exc
    finally:
        kernel32.CloseHandle(handle)


def _inspect_install_directory_acl_win32(dir_path: Path) -> None:
    """Open handle to `dir_path` without following reparse points and validate its DACL."""
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)]
    kernel32.GetFileInformationByHandle.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    handle = kernel32.CreateFileW(
        str(dir_path),
        READ_CONTROL | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise UnsafeHelperPathError(
            f"Unable to open helper install directory '{dir_path}' (Win32 error {ctypes.get_last_error()})."
        )

    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise UnsafeHelperPathError("GetFileInformationByHandle failed on helper directory.")
        if not (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY):
            raise UnsafeHelperPathError(f"Helper install path '{dir_path}' is not a directory.")
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise UnsafeHelperPathError(f"Helper install directory '{dir_path}' is a reparse point.")

        owner_str, ctrl_flags, parsed_aces = _read_handle_owner_and_dacl(
            handle,
            advapi32,
            kernel32,
            label="helper directory",
        )
        validate_install_dacl_entries(
            dir_path=dir_path,
            owner_sid=owner_str,
            dacl_protected=bool(ctrl_flags & SE_DACL_PROTECTED),
            aces=parsed_aces,
        )
    except UnsafeRuntimeDirectoryError as exc:
        raise UnsafeHelperPathError(str(exc)) from exc
    finally:
        kernel32.CloseHandle(handle)


def _assert_safe_manifest_relpath(base_dir: Path, rel_str: str) -> Path:
    if not rel_str or rel_str.startswith(("/", "\\")) or ":" in rel_str or "\x00" in rel_str:
        raise HelperIntegrityError("Invalid relative path entry in install_manifest.json.")
    parts = rel_str.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise HelperIntegrityError("Traversal segment detected in install_manifest.json.")
    cur = base_dir
    try:
        for part in parts[:-1]:
            cur = cur / part
            if sys.platform == "win32" and is_reparse_point(cur, allow_missing=False):
                raise UnsafeHelperPathError(f"Reparse point detected along helper file path '{cur}'.")
        target = cur / parts[-1]
        if sys.platform == "win32" and is_reparse_point(target, allow_missing=False):
            raise UnsafeHelperPathError(f"Reparse point detected at helper file '{target}'.")
    except UnsafeRuntimeDirectoryError as exc:
        msg = str(exc)
        if "Win32 error 2)" in msg or "Win32 error 3)" in msg:
            raise HelperIntegrityError(f"Missing installed helper component '{rel_str}'.") from exc
        raise UnsafeHelperPathError(msg) from exc
    if target.parent.resolve() != cur.resolve():
        raise UnsafeHelperPathError("Manifest file resolved outside protected install directory.")
    return target


def verify_protected_helper_installation(
    *,
    install_root: Path | None = None,
    program_files_root: Path | None = None,
    expected_helper_sha256: str | None = None,
    expected_launcher_sha256: str | None = None,
    require_launcher: bool = False,
    acl_check_fn: Callable[[Path], None] | None = None,
    file_bytes_fn: Callable[[Path], bytes] | None = None,
) -> ProtectedInstallationInfo:
    """Verify the helper (and optionally/for launch, native launcher) under Program Files."""
    launcher_required = bool(require_launcher or expected_launcher_sha256 is not None)
    norm_launcher_pin: str | None = None
    if expected_launcher_sha256 is not None:
        norm_launcher_pin = _normalize_required_sha256_pin(
            expected_launcher_sha256,
            label="expected_launcher_sha256",
        )

    if program_files_root is not None:
        pf_raw = program_files_root
    else:
        try:
            pf_raw = get_trusted_program_files_root()
        except HelperError as exc:
            raise UnsafeHelperPathError(str(exc)) from exc
    pf_str = str(pf_raw)
    if not pf_str or pf_str.startswith("\\\\") or not pf_raw.is_absolute():
        raise UnsafeHelperPathError("Program Files root must be a local absolute drive path.")

    pf_norm = Path(os.path.abspath(pf_raw))
    target_root = install_root or (pf_norm / "MyTunnel")
    target_str = str(target_root)
    if not target_str or target_str.startswith("\\\\") or ".." in target_root.parts:
        raise UnsafeHelperPathError("Helper install_root contains disallowed path components.")

    norm_pf = os.path.normcase(str(pf_norm).rstrip("\\/"))
    norm_target = os.path.normcase(os.path.abspath(target_root).rstrip("\\/"))
    if norm_target == norm_pf or not norm_target.startswith(norm_pf + os.sep):
        raise UnsafeHelperPathError(
            "Refusing helper outside protected Program Files directory."
        )

    if not target_root.exists():
        remediation = (
            "Reinstall or repair MyTunnel using the official Windows installer."
            if getattr(sys, "frozen", False)
            else "Run scripts\\install_protected_helper.ps1 as Administrator first."
        )
        raise HelperNotInstalledError(
            f"Protected MyTunnel helper is not installed at '{target_root}'. "
            f"{remediation}"
        )
    if not target_root.is_dir():
        raise UnsafeHelperPathError(f"Helper install path '{target_root}' is not a directory.")

    # Walk path components from pf_norm down to target_root checking for reparse points
    if sys.platform == "win32" and acl_check_fn is None:
        try:
            if is_reparse_point(pf_norm, allow_missing=False):
                raise UnsafeHelperPathError(f"Protected root '{pf_norm}' is a reparse point.")
            rel_parts = Path(os.path.abspath(target_root)).relative_to(pf_norm).parts
            walker = pf_norm
            for part in rel_parts:
                walker = walker / part
                if is_reparse_point(walker, allow_missing=False):
                    raise UnsafeHelperPathError(f"Reparse point detected along helper path '{walker}'.")
        except UnsafeRuntimeDirectoryError as exc:
            raise UnsafeHelperPathError(str(exc)) from exc
        _inspect_install_directory_acl_win32(target_root)
        runtime_sub = target_root / "runtime_py"
        if runtime_sub.exists():
            _inspect_install_directory_acl_win32(runtime_sub)
    elif acl_check_fn is not None:
        try:
            if sys.platform == "win32":
                rel_parts = Path(os.path.abspath(target_root)).relative_to(pf_norm).parts
                walker = pf_norm
                if is_reparse_point(pf_norm, allow_missing=False):
                    raise UnsafeHelperPathError(f"Protected root '{pf_norm}' is a reparse point.")
                for part in rel_parts:
                    walker = walker / part
                    if is_reparse_point(walker, allow_missing=False):
                        raise UnsafeHelperPathError(f"Reparse point detected along helper path '{walker}'.")
        except UnsafeRuntimeDirectoryError as exc:
            raise UnsafeHelperPathError(str(exc)) from exc
        acl_check_fn(target_root)
    else:
        raise UnsafeHelperPathError("Helper ACL verification is unavailable on non-Windows host.")

    base_resolved = target_root.resolve()
    manifest_path = base_resolved / "install_manifest.json"
    read_manifest_bytes = file_bytes_fn or (lambda p: read_safe_regular_file_bytes(p, max_bytes=MAX_MANIFEST_FILE_BYTES))
    read_installed_bytes = file_bytes_fn or (lambda p: read_safe_regular_file_bytes(p, max_bytes=MAX_INSTALLED_FILE_BYTES))

    try:
        manifest_raw = read_manifest_bytes(manifest_path)
    except Exception as exc:
        if isinstance(exc, BridgeError):
            raise
        if isinstance(exc, UnsafeRuntimeDirectoryError):
            msg = str(exc)
            if "Win32 error 2)" in msg or "Win32 error 3)" in msg:
                raise HelperIntegrityError(f"Protected install_manifest.json is missing at '{manifest_path}'.") from exc
            raise UnsafeHelperPathError(msg) from exc
        raise HelperIntegrityError(f"Protected install_manifest.json is missing or unreadable at '{manifest_path}'.") from exc

    try:
        manifest = json.loads(manifest_raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise HelperIntegrityError("install_manifest.json is corrupted or invalid JSON.") from exc

    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise HelperIntegrityError("Unsupported install_manifest.json schema_version.")

    manifest_helper_sha = manifest.get("helper_sha256")
    files_map = manifest.get("files")
    if (
        not isinstance(manifest_helper_sha, str)
        or not SHA256_HEX_RE.fullmatch(manifest_helper_sha)
        or not isinstance(files_map, dict)
        or not files_map
    ):
        raise HelperIntegrityError("install_manifest.json lacks valid helper_sha256 or files map.")

    for required_rel in ("mytunnel_helper.py", "runtime_py/python.exe", "runtime_py/python313._pth"):
        if required_rel not in files_map:
            raise HelperIntegrityError(f"install_manifest.json is missing mandatory file '{required_rel}'.")

    if launcher_required and LAUNCHER_FILENAME not in files_map:
        raise HelperIntegrityError(
            f"install_manifest.json is missing mandatory native launcher '{LAUNCHER_FILENAME}'."
        )

    if files_map["mytunnel_helper.py"] != manifest_helper_sha:
        raise HelperIntegrityError("Manifest helper_sha256 mismatches files['mytunnel_helper.py'].")

    if expected_helper_sha256 is not None:
        if not SHA256_HEX_RE.fullmatch(expected_helper_sha256.lower()):
            raise HelperIntegrityError("Caller supplied invalid expected_helper_sha256.")
        if manifest_helper_sha != expected_helper_sha256.lower():
            raise HelperIntegrityError("Installed helper SHA-256 does not match expected trusted hash.")

    verified_launcher_path: Path | None = None
    verified_launcher_sha: str | None = None

    for rel_key, expected_hash in files_map.items():
        if not isinstance(rel_key, str) or not isinstance(expected_hash, str) or not SHA256_HEX_RE.fullmatch(expected_hash):
            raise HelperIntegrityError("Malformed file checksum entry in install_manifest.json.")
        target_file = _assert_safe_manifest_relpath(base_resolved, rel_key)
        try:
            content = read_installed_bytes(target_file)
        except Exception as exc:
            if isinstance(exc, UnsafeRuntimeDirectoryError):
                raise UnsafeHelperPathError(str(exc)) from exc
            raise HelperIntegrityError(f"Missing or unreadable installed helper file '{rel_key}'.") from exc
        actual_hash = hashlib.sha256(content).hexdigest()
        if actual_hash != expected_hash:
            raise HelperIntegrityError(f"Integrity verification failed (SHA-256 mismatch) for '{rel_key}'.")

        if rel_key == LAUNCHER_FILENAME:
            verified_launcher_path = _validate_launcher_path(base_resolved, target_file)
            validate_pe64_executable_bytes(content, label=LAUNCHER_FILENAME)
            if sys.platform == "win32" and acl_check_fn is None:
                _inspect_protected_file_acl_win32(verified_launcher_path)
            if norm_launcher_pin is not None and not secrets.compare_digest(actual_hash, norm_launcher_pin):
                raise HelperIntegrityError(
                    "Installed native launcher SHA-256 does not match expected trusted pin."
                )
            verified_launcher_sha = actual_hash

        if rel_key == "runtime_py/python313._pth":
            try:
                pth_text = content.decode("ascii", errors="strict")
            except UnicodeDecodeError as exc:
                raise HelperIntegrityError("Isolated Python runtime _pth must be strict ASCII.") from exc
            if tuple(pth_text.splitlines()) != ("python313.zip", ".", "DLLs"):
                raise HelperIntegrityError(
                    "Isolated Python runtime _pth configuration does not match exact allowed lines."
                )

    if launcher_required and (verified_launcher_path is None or verified_launcher_sha is None):
        raise HelperIntegrityError(f"Native launcher '{LAUNCHER_FILENAME}' could not be verified.")

    # Reject unexpected extra unlisted files or reparse points anywhere inside install_root
    allowed_rel_files = {k.replace("\\", "/").lower() for k in files_map.keys()}
    allowed_rel_files.add("install_manifest.json")
    for walk_root, dir_names, file_names in os.walk(base_resolved, followlinks=False):
        cur_dir = Path(walk_root)
        if sys.platform == "win32":
            try:
                for dname in dir_names:
                    if is_reparse_point(cur_dir / dname, allow_missing=False):
                        raise UnsafeHelperPathError(
                            f"Reparse point directory detected inside helper install: '{cur_dir / dname}'."
                        )
            except UnsafeRuntimeDirectoryError as exc:
                raise UnsafeHelperPathError(str(exc)) from exc
        for fname in file_names:
            fpath = cur_dir / fname
            if sys.platform == "win32":
                try:
                    if is_reparse_point(fpath, allow_missing=False):
                        raise UnsafeHelperPathError(
                            f"Reparse point file detected inside helper install: '{fpath}'."
                        )
                except UnsafeRuntimeDirectoryError as exc:
                    raise UnsafeHelperPathError(str(exc)) from exc
            rel_norm = fpath.relative_to(base_resolved).as_posix().lower()
            if rel_norm not in allowed_rel_files:
                raise HelperIntegrityError(
                    f"Unexpected extra file '{rel_norm}' detected inside protected helper directory."
                )

    return ProtectedInstallationInfo(
        install_root=base_resolved,
        helper_path=base_resolved / "mytunnel_helper.py",
        python_exe=base_resolved / "runtime_py" / "python.exe",
        manifest_path=manifest_path,
        helper_sha256=manifest_helper_sha,
        verified_file_count=len(files_map),
        launcher_exe=verified_launcher_path,
        launcher_sha256=verified_launcher_sha,
    )


def _normalize_optional_signer(expected_launcher_signer: str | None) -> str | None:
    """Validate an optional expected Authenticode signer CN/display name."""
    if expected_launcher_signer is None:
        return None
    if not isinstance(expected_launcher_signer, str):
        raise HelperIntegrityError("expected_launcher_signer must be a string when provided.")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in expected_launcher_signer):
        raise HelperIntegrityError("expected_launcher_signer must be a non-empty ASCII name.")
    cleaned = expected_launcher_signer.strip()
    if not cleaned:
        raise HelperIntegrityError("expected_launcher_signer must be a non-empty ASCII name.")
    return cleaned


def verify_authenticode_signature_win32(file_path: Path, expected_signer_subject: str) -> None:
    """Verify valid Authenticode signature, cache-only chain-excluding-root revocation, and exact leaf CN.

    Uses `WTD_CACHE_ONLY_URL_RETRIEVAL` so verification performs no outbound OCSP/CRL network requests.
    Fails closed on non-Windows hosts, invalid/untrusted/revoked signatures, or signer mismatch.
    """
    expected_cn = _normalize_optional_signer(expected_signer_subject)
    if expected_cn is None:
        raise HelperIntegrityError("Authenticode verification requires a non-empty expected signer.")
    if sys.platform != "win32":
        raise HelperIntegrityError("Authenticode verification requires Windows.")

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pcwszFilePath", ctypes.c_wchar_p),
            ("hFile", ctypes.c_void_p),
            ("pgKnownSubject", ctypes.c_void_p),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", ctypes.c_uint32),
            ("fdwRevocationChecks", ctypes.c_uint32),
            ("dwUnionChoice", ctypes.c_uint32),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", ctypes.c_uint32),
            ("hWVTStateData", ctypes.c_void_p),
            ("pwszURLReference", ctypes.c_wchar_p),
            ("dwProvFlags", ctypes.c_uint32),
            ("dwUIContext", ctypes.c_uint32),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    class _FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_uint32),
            ("dwHighDateTime", ctypes.c_uint32),
        ]

    class _CRYPT_PROVIDER_CERT(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pCert", ctypes.c_void_p),
        ]

    class _CRYPT_PROVIDER_SGNR(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("sftVerifyAsOf", _FILETIME),
            ("csCertChain", ctypes.c_uint32),
            ("pasCertChain", ctypes.c_void_p),
        ]

    action_guid = _GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    invalid_hwnd = ctypes.c_void_p(-1)
    wtd_ui_none = 2
    wtd_revoke_none = 0
    wtd_choice_file = 1
    wtd_stateaction_verify = 1
    wtd_stateaction_close = 2
    wtd_revocation_check_chain_exclude_root = 0x00000080
    wtd_cache_only_url_retrieval = 0x00001000
    wtd_disable_md2_md4 = 0x00002000
    cert_name_attr_type = 3
    sz_oid_common_name = ctypes.c_char_p(b"2.5.4.3")

    wintrust = ctypes.WinDLL("wintrust.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)

    wintrust.WinVerifyTrust.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.POINTER(_WINTRUST_DATA)]
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    wintrust.WTHelperProvDataFromStateData.argtypes = [ctypes.c_void_p]
    wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(_CRYPT_PROVIDER_SGNR)
    wintrust.WTHelperGetProvCertFromChain.argtypes = [ctypes.POINTER(_CRYPT_PROVIDER_SGNR), ctypes.c_uint32]
    wintrust.WTHelperGetProvCertFromChain.restype = ctypes.POINTER(_CRYPT_PROVIDER_CERT)
    crypt32.CertGetNameStringW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
    ]
    crypt32.CertGetNameStringW.restype = ctypes.c_uint32

    file_info = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), str(file_path), None, None)
    wt_data = _WINTRUST_DATA()
    wt_data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    wt_data.dwUIChoice = wtd_ui_none
    wt_data.fdwRevocationChecks = wtd_revoke_none
    wt_data.dwUnionChoice = wtd_choice_file
    wt_data.pFile = ctypes.pointer(file_info)
    wt_data.dwStateAction = wtd_stateaction_verify
    wt_data.dwProvFlags = (
        wtd_disable_md2_md4
        | wtd_revocation_check_chain_exclude_root
        | wtd_cache_only_url_retrieval
    )

    try:
        status = int(wintrust.WinVerifyTrust(invalid_hwnd, ctypes.byref(action_guid), ctypes.byref(wt_data)))
        if status != 0:
            raise HelperIntegrityError(
                f"Authenticode verification failed for '{file_path.name}' (status {status & 0xFFFFFFFF:#010x})."
            )
        prov_data = wintrust.WTHelperProvDataFromStateData(wt_data.hWVTStateData)
        if not prov_data:
            raise HelperIntegrityError("Authenticode provider data unavailable after verification.")
        sgnr = wintrust.WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0)
        if not sgnr or sgnr.contents.cbStruct < ctypes.sizeof(_CRYPT_PROVIDER_SGNR) or not sgnr.contents.csCertChain:
            raise HelperIntegrityError("Authenticode signer chain unavailable after verification.")
        prov_cert = wintrust.WTHelperGetProvCertFromChain(sgnr, 0)
        if not prov_cert or prov_cert.contents.cbStruct < ctypes.sizeof(_CRYPT_PROVIDER_CERT) or not prov_cert.contents.pCert:
            raise HelperIntegrityError("Authenticode leaf certificate unavailable after verification.")
        oid_param = ctypes.cast(sz_oid_common_name, ctypes.c_void_p)
        name_len = int(
            crypt32.CertGetNameStringW(prov_cert.contents.pCert, cert_name_attr_type, 0, oid_param, None, 0)
        )
        if name_len <= 1 or name_len > 512:
            raise HelperIntegrityError("Unable to read Authenticode signer common name.")
        name_buf = ctypes.create_unicode_buffer(name_len)
        copied = int(
            crypt32.CertGetNameStringW(prov_cert.contents.pCert, cert_name_attr_type, 0, oid_param, name_buf, name_len)
        )
        if copied != name_len or len(name_buf.value) + 1 != name_len:
            raise HelperIntegrityError("Authenticode signer common name read was incomplete.")
        if not secrets.compare_digest(name_buf.value.casefold(), expected_cn.casefold()):
            raise HelperIntegrityError(
                f"Authenticode signer mismatch for '{file_path.name}' (expected '{expected_cn}')."
            )
    finally:
        if wt_data.hWVTStateData:
            wt_data.dwStateAction = wtd_stateaction_close
            wintrust.WinVerifyTrust(invalid_hwnd, ctypes.byref(action_guid), ctypes.byref(wt_data))
            wt_data.hWVTStateData = None


def _verify_installed_helper_and_launcher(
    *,
    component_label: str,
    install_root: Path | None,
    program_files_root: Path | None,
    expected_helper_sha256: str | None,
    expected_launcher_sha256: str | None,
    allow_unpinned_dev_mode: bool,
    verify_install_fn: Callable[[], ProtectedInstallationInfo] | None,
    expected_launcher_signer: str | None = None,
    authenticode_verify_fn: Callable[[Path, str], None] | None = None,
) -> tuple[ProtectedInstallationInfo, str]:
    """Shared pre-launch gate verifying full manifest, helper pin, launcher pin, and optional Authenticode signer."""
    if getattr(sys, "frozen", False) and allow_unpinned_dev_mode:
        raise HelperIntegrityError(
            f"{component_label} cannot enable allow_unpinned_dev_mode in a frozen release build."
        )

    norm_signer = _normalize_optional_signer(expected_launcher_signer)
    normalized_launcher_sha = _normalize_required_sha256_pin(
        expected_launcher_sha256,
        label="expected_launcher_sha256",
    )

    normalized_helper_sha: str | None = None
    if expected_helper_sha256 is not None:
        normalized_helper_sha = _normalize_required_sha256_pin(
            expected_helper_sha256,
            label="expected_helper_sha256",
        )
    elif not allow_unpinned_dev_mode:
        raise HelperIntegrityError(
            f"{component_label} requires an independently trusted expected_helper_sha256 "
            "(or explicit allow_unpinned_dev_mode=True for local development)."
        )
    else:
        logger.warning(
            "%s running in UNPINNED local-development helper trust mode "
            "(install_manifest.json is NOT an independent helper hash trust anchor; "
            "native launcher pin remains strictly mandatory).",
            component_label,
        )

    if verify_install_fn is not None:
        info = verify_install_fn()
        if normalized_helper_sha is not None and not secrets.compare_digest(
            info.helper_sha256.lower(), normalized_helper_sha
        ):
            raise HelperIntegrityError(
                "Installed helper SHA-256 does not match expected trusted hash."
            )
        _validate_launcher_path(info.install_root, info.launcher_exe)
        if not isinstance(info.launcher_sha256, str) or not SHA256_HEX_RE.fullmatch(
            info.launcher_sha256.lower()
        ):
            raise HelperIntegrityError(
                f"Installed native launcher '{LAUNCHER_FILENAME}' hash is missing or malformed."
            )
        if not secrets.compare_digest(info.launcher_sha256.lower(), normalized_launcher_sha):
            raise HelperIntegrityError(
                "Installed native launcher SHA-256 does not match expected trusted pin."
            )
        if norm_signer is not None:
            (authenticode_verify_fn or verify_authenticode_signature_win32)(info.launcher_exe, norm_signer)
        return info, normalized_launcher_sha

    info = verify_protected_helper_installation(
        install_root=install_root,
        program_files_root=program_files_root,
        expected_helper_sha256=normalized_helper_sha,
        expected_launcher_sha256=normalized_launcher_sha,
        require_launcher=True,
    )
    if norm_signer is not None:
        (authenticode_verify_fn or verify_authenticode_signature_win32)(info.launcher_exe, norm_signer)
    return info, normalized_launcher_sha


def _assert_no_reparse_chain(target_path: Path, *, label: str = "launcher path") -> None:
    """Fail closed if any component from drive root through `target_path` is a reparse point."""
    abs_path = Path(os.path.abspath(target_path))
    parts = abs_path.parts
    if not parts:
        raise UnsafeHelperPathError(f"Empty {label} rejected.")
    walker = Path(parts[0])
    try:
        if is_reparse_point(walker, allow_missing=False):
            raise UnsafeHelperPathError(f"Reparse point detected along {label} '{walker}'.")
        for part in parts[1:]:
            walker = walker / part
            if is_reparse_point(walker, allow_missing=False):
                raise UnsafeHelperPathError(f"Reparse point detected along {label} '{walker}'.")
    except UnsafeRuntimeDirectoryError as exc:
        raise UnsafeHelperPathError(str(exc)) from exc


def _verify_launcher_file_before_launch(
    launcher_path: Path,
    expected_launcher_sha256: str,
    *,
    expected_launcher_signer: str | None = None,
    authenticode_verify_fn: Callable[[Path, str], None] | None = None,
) -> None:
    """Re-verify full reparse chain, hardlink, final path, file ACL, PE64, SHA-256, and optional signer right before launch."""
    _assert_no_reparse_chain(launcher_path, label="launcher path")
    try:
        launcher_bytes = read_safe_regular_file_bytes(launcher_path, max_bytes=MAX_INSTALLED_FILE_BYTES)
    except UnsafeRuntimeDirectoryError as exc:
        raise UnsafeHelperPathError(str(exc)) from exc
    _inspect_protected_file_acl_win32(launcher_path)
    validate_pe64_executable_bytes(launcher_bytes, label=LAUNCHER_FILENAME)
    actual_sha = hashlib.sha256(launcher_bytes).hexdigest()
    if not secrets.compare_digest(actual_sha, expected_launcher_sha256):
        raise HelperIntegrityError(
            "Native launcher SHA-256 changed or mismatched trusted pin prior to launch."
        )
    norm_signer = _normalize_optional_signer(expected_launcher_signer)
    if norm_signer is not None:
        (authenticode_verify_fn or verify_authenticode_signature_win32)(launcher_path, norm_signer)


def _prepare_native_launcher_launch(
    info: ProtectedInstallationInfo,
    *,
    action: str,
    pipe_name: str,
    gui_pid: int,
    expected_launcher_sha256: str | None,
    require_exact_default_root: bool,
) -> tuple[Path, str, str]:
    """Validate launcher pin, exact path, and CLI contract before pipe creation or elevation."""
    norm_launcher_pin = _normalize_required_sha256_pin(
        expected_launcher_sha256,
        label="expected_launcher_sha256",
    )
    launcher_path = _validate_launcher_path(
        info.install_root,
        info.launcher_exe,
        require_exact_default_root=require_exact_default_root,
    )
    if not isinstance(info.launcher_sha256, str) or not SHA256_HEX_RE.fullmatch(
        info.launcher_sha256.lower()
    ):
        raise HelperIntegrityError(
            f"Installed native launcher '{LAUNCHER_FILENAME}' hash is missing or malformed."
        )
    if not secrets.compare_digest(info.launcher_sha256.lower(), norm_launcher_pin):
        raise HelperIntegrityError(
            "Installed native launcher SHA-256 does not match expected trusted pin."
        )
    params = build_native_launcher_parameters(action, pipe_name, gui_pid)
    return launcher_path, params, norm_launcher_pin


def _launch_elevated_native_launcher(
    shell32: object,
    kernel32: object,
    err_fn: Callable[[], int],
    sei_cls: type[ctypes.Structure],
    info: ProtectedInstallationInfo,
    *,
    launcher_path: Path,
    params: str,
    expected_launcher_sha256: str,
    label: str,
    reverify_on_disk: bool,
    expected_launcher_signer: str | None = None,
    authenticode_verify_fn: Callable[[Path, str], None] | None = None,
    on_child_handle: Callable[[object], None] | None = None,
) -> tuple[object, int]:
    """Shared elevation call launching exact `mytunnel_launcher.exe` with no shell and no fallback."""
    if reverify_on_disk:
        _verify_launcher_file_before_launch(
            launcher_path,
            expected_launcher_sha256,
            expected_launcher_signer=expected_launcher_signer,
            authenticode_verify_fn=authenticode_verify_fn,
        )

    sei = sei_cls()
    sei.cbSize = ctypes.sizeof(sei_cls)  # type: ignore[attr-defined]
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI  # type: ignore[attr-defined]
    sei.lpVerb = "runas"  # type: ignore[attr-defined]
    sei.lpFile = str(launcher_path)  # type: ignore[attr-defined]
    sei.lpParameters = params  # type: ignore[attr-defined]
    sei.lpDirectory = str(info.install_root)  # type: ignore[attr-defined]
    sei.nShow = SW_HIDE  # type: ignore[attr-defined]

    shell_err_fn = getattr(shell32, "get_last_error", err_fn)
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):  # type: ignore[attr-defined]
        launch_err = int(shell_err_fn())
        if launch_err == ERROR_CANCELLED:
            raise ElevationCancelledError()
        raise BridgeError(f"Failed launching {label} (Win32 error {launch_err}).")

    child_handle = sei.hProcess  # type: ignore[attr-defined]
    if not child_handle or child_handle in (INVALID_HANDLE_VALUE, -1, 0xFFFFFFFFFFFFFFFF):
        raise BridgeError(f"{label} launch did not return a valid process handle.")
    if on_child_handle is not None:
        on_child_handle(child_handle)
    try:
        expected_child_pid = int(kernel32.GetProcessId(child_handle))  # type: ignore[attr-defined]
    except Exception as pid_exc:
        if on_child_handle is None:
            kernel32.CloseHandle(child_handle)  # type: ignore[attr-defined]
        raise BridgeError(
            f"GetProcessId failed for {label} ({type(pid_exc).__name__})."
        ) from pid_exc
    if expected_child_pid <= 0:
        pid_err = int(err_fn())
        if on_child_handle is None:
            kernel32.CloseHandle(child_handle)  # type: ignore[attr-defined]
        raise BridgeError(
            f"GetProcessId returned invalid PID for {label} (Win32 error {pid_err})."
        )
    return child_handle, expected_child_pid


# --- Win32 Named-Pipe Server + Elevated Launch ------------------------------


def _get_current_user_sid_str(advapi32: object, kernel32: object) -> str:
    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    kernel32.GetCurrentProcess.argtypes = []  # type: ignore[attr-defined]
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p  # type: ignore[attr-defined]
    advapi32.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]  # type: ignore[attr-defined]
    advapi32.OpenProcessToken.restype = ctypes.c_int  # type: ignore[attr-defined]
    advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]  # type: ignore[attr-defined]
    advapi32.GetTokenInformation.restype = ctypes.c_int  # type: ignore[attr-defined]

    token = ctypes.c_void_p()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):  # type: ignore[attr-defined]
        raise BridgeError("Unable to open current process token for pipe ACL.")
    try:
        needed = ctypes.c_uint32(0)
        advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))  # type: ignore[attr-defined]
        buf = (ctypes.c_ubyte * max(needed.value, 1))()
        if not advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)):  # type: ignore[attr-defined]
            raise BridgeError("GetTokenInformation(TokenUser) failed.")
        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        return _sid_pointer_to_string(advapi32, kernel32, tu.User.Sid)
    finally:
        kernel32.CloseHandle(token)  # type: ignore[attr-defined]


def _bridge_cancel_and_await_overlapped(
    kernel32: object,
    err_fn: Callable[[], int],
    pipe_handle: object,
    ov: object,
    event_handle: object,
    *,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
) -> tuple[bool, int | None, int | None]:
    """Cancel an overlapped pipe operation and wait boundedly for completion.

    Windows API lifecycle reasoning:
    1. `CancelIoEx()` only *requests* cancellation; it is neither synchronous nor
       guaranteed to finish tearing down the kernel IRP before returning.
    2. `ERROR_NOT_FOUND` (1168) indicates no pending request was found in the cancel
       queue (often due to a completion race), NOT automatic proof that `OVERLAPPED`,
       the I/O buffer, or `ov.hEvent` are already settled. Completion MUST still be
       established via `WaitForSingleObject` + `GetOverlappedResult`.
    3. Even when `CancelIoEx()` fails with another Win32 error (e.g., `ERROR_ACCESS_DENIED`),
       the IRP may still complete during the bounded wait window.
    4. Neither `pipe_handle` nor `event_handle` may be closed while awaiting completion.

    Returns `(completed, completion_err, cancel_api_err)`.
    """
    xfer = ctypes.c_uint32(0)
    cancel_ok = bool(kernel32.CancelIoEx(pipe_handle, ctypes.byref(ov)))  # type: ignore[attr-defined]
    raw_cancel_err = 0 if cancel_ok else int(err_fn())
    bounded_wait_ms = max(1, int(cancel_wait_ms))

    # Do not close event_handle or pipe_handle merely because CancelIoEx was called:
    # keep both alive across the bounded completion wait until GetOverlappedResult settles.
    wait_rc = int(kernel32.WaitForSingleObject(event_handle, bounded_wait_ms))  # type: ignore[attr-defined]
    if wait_rc != WAIT_OBJECT_0:
        unresolved_cancel_err = None if cancel_ok else raw_cancel_err
        return False, None, unresolved_cancel_err

    if kernel32.GetOverlappedResult(pipe_handle, ctypes.byref(ov), ctypes.byref(xfer), 0):  # type: ignore[attr-defined]
        cancel_api_err = None if (cancel_ok or raw_cancel_err == ERROR_NOT_FOUND) else raw_cancel_err
        return True, 0, cancel_api_err

    comp_err = int(err_fn())
    if comp_err == ERROR_IO_INCOMPLETE:
        # Even if CancelIoEx returned ERROR_NOT_FOUND or event signaled, ERROR_IO_INCOMPLETE
        # proves the operation has NOT finished yet. Never report completion.
        unresolved_cancel_err = None if cancel_ok else raw_cancel_err
        return False, comp_err, unresolved_cancel_err

    cancel_api_err = None if (cancel_ok or raw_cancel_err == ERROR_NOT_FOUND) else raw_cancel_err
    return True, comp_err, cancel_api_err


def _raise_cancelled_or_unconfirmed_io(
    *,
    op_label: str,
    trigger_reason: str,
    timeout_triggered: bool,
    completed: bool,
    comp_err: int | None,
    cancel_err: int | None,
    cancel_wait_ms: int,
    ov: object,
    buf: object | None,
    retained_pending_ios: list[tuple[object, object | None]] | None = None,
    confirmed_error_factory: Callable[[str], BridgeError] | None = None,
) -> None:
    """Record unconfirmed I/O and raise an accurate sanitized BridgeError."""
    if not completed:
        if retained_pending_ios is not None:
            retained_pending_ios.append((ov, buf))
        parts = [trigger_reason]
        if cancel_err is not None:
            parts.append(f"CancelIoEx returned Win32 error {cancel_err}")
        if comp_err == ERROR_IO_INCOMPLETE:
            parts.append(
                f"pending {op_label} remained incomplete (ERROR_IO_INCOMPLETE); handles and buffers quarantined"
            )
        else:
            parts.append(
                f"pending {op_label} completion could not be confirmed within {max(1, int(cancel_wait_ms))} ms; "
                "handles and buffers quarantined"
            )
        raise BridgeUnresolvedIoError("; ".join(parts) + ".")

    if cancel_err is not None:
        if comp_err == 0:
            msg = (
                f"{trigger_reason}; CancelIoEx failed (Win32 error {cancel_err}), "
                f"but pending {op_label} completed cleanly before teardown."
            )
        elif comp_err == ERROR_OPERATION_ABORTED:
            msg = (
                f"{trigger_reason}; CancelIoEx failed (Win32 error {cancel_err}), "
                f"and pending {op_label} completed with ERROR_OPERATION_ABORTED."
            )
        else:
            msg = (
                f"{trigger_reason}; CancelIoEx failed (Win32 error {cancel_err}), "
                f"and pending {op_label} completed with Win32 error {comp_err}."
            )
    elif comp_err == ERROR_OPERATION_ABORTED:
        msg = f"{trigger_reason} (pending {op_label} cancelled with ERROR_OPERATION_ABORTED)."
    elif comp_err == 0:
        msg = f"{trigger_reason} (pending {op_label} completed during cancellation)."
    else:
        msg = f"{trigger_reason}; pending {op_label} completed with unexpected Win32 error {comp_err}."

    if confirmed_error_factory is not None:
        raise confirmed_error_factory(msg)
    if timeout_triggered:
        raise BridgeTimeoutError(msg)
    raise BridgeError(msg)


def _await_overlapped_pipe_io_result(
    kernel32: object,
    err_fn: Callable[[], int],
    pipe_handle: object,
    event_handle: object,
    ov: object,
    buf: object | None,
    *,
    op_label: str,
    wait_fn: Callable[[], int],
    on_child_exit_rc: int | None = None,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object | None]] | None = None,
) -> int:
    """Await a pending overlapped pipe operation with bounded cancellation and completion check."""
    wait_rc = int(wait_fn())
    xfer = ctypes.c_uint32(0)
    if wait_rc == WAIT_OBJECT_0:
        if kernel32.GetOverlappedResult(pipe_handle, ctypes.byref(ov), ctypes.byref(xfer), 0):  # type: ignore[attr-defined]
            return int(xfer.value)
        comp_err = int(err_fn())
        if comp_err != ERROR_IO_INCOMPLETE:
            raise BridgeError(f"Named-pipe overlapped {op_label} failed (Win32 error {comp_err}).")
        trigger_reason = f"Named-pipe overlapped {op_label} remained incomplete after event signal"
        timeout_triggered = False
    elif on_child_exit_rc is not None and wait_rc == on_child_exit_rc:
        trigger_reason = "Elevated helper exited before completing named-pipe operation"
        timeout_triggered = False
    elif wait_rc == WAIT_TIMEOUT:
        trigger_reason = f"Timed out during named-pipe {op_label}"
        timeout_triggered = True
    else:
        trigger_reason = f"Named-pipe {op_label} wait failed ({wait_rc})"
        timeout_triggered = False

    completed, comp_err, cancel_err = _bridge_cancel_and_await_overlapped(
        kernel32,
        err_fn,
        pipe_handle,
        ov,
        event_handle,
        cancel_wait_ms=cancel_wait_ms,
    )
    _raise_cancelled_or_unconfirmed_io(
        op_label=op_label,
        trigger_reason=trigger_reason,
        timeout_triggered=timeout_triggered,
        completed=completed,
        comp_err=comp_err,
        cancel_err=cancel_err,
        cancel_wait_ms=cancel_wait_ms,
        ov=ov,
        buf=buf,
        retained_pending_ios=retained_pending_ios,
    )
    raise AssertionError("unreachable")


def _win32_overlapped_ipc_roundtrip(
    info: ProtectedInstallationInfo,
    pipe_name: str,
    gui_pid: int,
    framed_request: bytes,
    *,
    expected_launcher_sha256: str | None = None,
    expected_launcher_signer: str | None = None,
    authenticode_verify_fn: Callable[[Path, str], None] | None = None,
    connect_timeout_s: float = INFINITE_TIMEOUT_DEFAULT_CONNECT_S,
    io_timeout_s: float = DEFAULT_IO_TIMEOUT_S,
    cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
    retained_pending_ios: list[tuple[object, object | None]] | None = None,
    win32_apis: tuple[object, object, object] | None = None,
) -> bytes:
    """Create restricted named pipe, elevate native launcher via ShellExecuteExW, and exchange frames."""
    if win32_apis is None and sys.platform != "win32":
        raise BridgeError("Windows elevation IPC is only supported on Windows.")
    launcher_path, launcher_params, norm_launcher_pin = _prepare_native_launcher_launch(
        info,
        action=CONTROL_ACTION,
        pipe_name=pipe_name,
        gui_pid=gui_pid,
        expected_launcher_sha256=expected_launcher_sha256,
        require_exact_default_root=(win32_apis is None),
    )

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", ctypes.c_uint32), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", ctypes.c_int)]

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", ctypes.c_uint32),
            ("OffsetHigh", ctypes.c_uint32),
            ("hEvent", ctypes.c_void_p),
        ]

    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint32),
            ("fMask", ctypes.c_uint32),
            ("hwnd", ctypes.c_void_p),
            ("lpVerb", ctypes.c_wchar_p),
            ("lpFile", ctypes.c_wchar_p),
            ("lpParameters", ctypes.c_wchar_p),
            ("lpDirectory", ctypes.c_wchar_p),
            ("nShow", ctypes.c_int),
            ("hInstApp", ctypes.c_void_p),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", ctypes.c_wchar_p),
            ("hkeyClass", ctypes.c_void_p),
            ("dwHotKey", ctypes.c_uint32),
            ("hMonitor", ctypes.c_void_p),
            ("hProcess", ctypes.c_void_p),
        ]

    if win32_apis is not None:
        kernel32, advapi32, shell32 = win32_apis
    else:
        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        shell32 = ctypes.WinDLL("shell32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)

        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        kernel32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CreateEventW.restype = ctypes.c_void_p
        kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
        kernel32.ResetEvent.restype = ctypes.c_int
        kernel32.WaitForMultipleObjects.argtypes = [
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_int,
            ctypes.c_uint32,
        ]
        kernel32.WaitForMultipleObjects.restype = ctypes.c_uint32
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel32.WaitForSingleObject.restype = ctypes.c_uint32
        kernel32.GetOverlappedResult.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_OVERLAPPED),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
        ]
        kernel32.GetOverlappedResult.restype = ctypes.c_int
        kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OVERLAPPED)]
        kernel32.CancelIoEx.restype = ctypes.c_int
        kernel32.GetProcessId.argtypes = [ctypes.c_void_p]
        kernel32.GetProcessId.restype = ctypes.c_uint32
        kernel32.GetNamedPipeClientProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetNamedPipeClientProcessId.restype = ctypes.c_int
        kernel32.CreateNamedPipeW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(_SECURITY_ATTRIBUTES),
        ]
        kernel32.CreateNamedPipeW.restype = ctypes.c_void_p
        kernel32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OVERLAPPED)]
        kernel32.ConnectNamedPipe.restype = ctypes.c_int
        kernel32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
        kernel32.DisconnectNamedPipe.restype = ctypes.c_int
        kernel32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_OVERLAPPED),
        ]
        kernel32.WriteFile.restype = ctypes.c_int
        kernel32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_OVERLAPPED),
        ]
        kernel32.ReadFile.restype = ctypes.c_int
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
        shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
        shell32.ShellExecuteExW.restype = ctypes.c_int

    err_fn = getattr(kernel32, "get_last_error", ctypes.get_last_error)

    if win32_apis is not None and hasattr(advapi32, "get_current_user_sid"):
        user_sid = str(advapi32.get_current_user_sid())
    else:
        user_sid = _get_current_user_sid_str(advapi32, kernel32)
    sddl = f"D:(A;;GA;;;{user_sid})(A;;GA;;;SY)(A;;GA;;;BA)"
    sd_ptr = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd_ptr), None):  # type: ignore[attr-defined]
        raise BridgeError("Failed constructing named-pipe security descriptor.")

    pipe_handle = None
    event_handle = None
    child_handle = None
    pending_ios: list[tuple[object, object | None]] = (
        [] if retained_pending_ios is None else retained_pending_ios
    )
    pipe_may_have_client = False
    try:
        sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd_ptr, 0)
        pipe_handle = kernel32.CreateNamedPipeW(  # type: ignore[attr-defined]
            pipe_name,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_PIPE_PAYLOAD_BYTES + 16,
            MAX_PIPE_PAYLOAD_BYTES + 16,
            int(io_timeout_s * 1000),
            ctypes.byref(sa),
        )
    finally:
        if sd_ptr.value:
            kernel32.LocalFree(sd_ptr)  # type: ignore[attr-defined]

    if pipe_handle is None or pipe_handle == INVALID_HANDLE_VALUE:
        raise BridgeError(f"CreateNamedPipeW failed (Win32 error {err_fn()}).")

    try:
        event_handle = kernel32.CreateEventW(None, 1, 0, None)  # type: ignore[attr-defined]
        if not event_handle:
            raise BridgeError("CreateEventW failed for named pipe.")

        conn_ov = _OVERLAPPED()
        conn_ov.hEvent = event_handle
        connected_immediately = bool(kernel32.ConnectNamedPipe(pipe_handle, ctypes.byref(conn_ov)))  # type: ignore[attr-defined]
        connect_pending = False
        if connected_immediately:
            pipe_may_have_client = True
        else:
            err = int(err_fn())
            if err == ERROR_PIPE_CONNECTED:
                connected_immediately = True
                pipe_may_have_client = True
            elif err == ERROR_IO_PENDING:
                connect_pending = True
                pipe_may_have_client = True
            else:
                raise BridgeError(f"ConnectNamedPipe failed (Win32 error {err}).")

        # Launch exact native launcher from Program Files via ShellExecuteExW("runas")
        # directly (no shell / shell=False equivalent; zero fallback to python.exe).
        # If ConnectNamedPipe is already pending (`connect_pending=True`), ANY failure during
        # launch (including UAC cancellation) MUST cancel & verify completion before cleanup.
        try:
            def _adopt_control_child(handle: object) -> None:
                nonlocal child_handle
                child_handle = handle

            child_handle, expected_child_pid = _launch_elevated_native_launcher(
                shell32,
                kernel32,
                err_fn,
                _SHELLEXECUTEINFOW,
                info,
                launcher_path=launcher_path,
                params=launcher_params,
                expected_launcher_sha256=norm_launcher_pin,
                label="elevated helper",
                reverify_on_disk=(win32_apis is None),
                expected_launcher_signer=expected_launcher_signer,
                authenticode_verify_fn=authenticode_verify_fn,
                on_child_handle=_adopt_control_child,
            )
        except Exception as launch_exc:
            if connect_pending:
                completed, comp_err, cancel_err = _bridge_cancel_and_await_overlapped(
                    kernel32,
                    err_fn,
                    pipe_handle,
                    conn_ov,
                    event_handle,
                    cancel_wait_ms=cancel_wait_ms,
                )
                if not completed:
                    _raise_cancelled_or_unconfirmed_io(
                        op_label="connect",
                        trigger_reason="Elevated helper launch failed while ConnectNamedPipe was pending",
                        timeout_triggered=False,
                        completed=False,
                        comp_err=comp_err,
                        cancel_err=cancel_err,
                        cancel_wait_ms=cancel_wait_ms,
                        ov=conn_ov,
                        buf=None,
                        retained_pending_ios=pending_ios,
                    )
            raise launch_exc

        if connect_pending:
            timeout_ms = max(100, int(connect_timeout_s * 1000))

            def _wait_connect() -> int:
                handles = (ctypes.c_void_p * 2)(event_handle, child_handle)
                return int(kernel32.WaitForMultipleObjects(2, handles, 0, timeout_ms))  # type: ignore[attr-defined]

            _await_overlapped_pipe_io_result(
                kernel32,
                err_fn,
                pipe_handle,
                event_handle,
                conn_ov,
                None,
                op_label="connect",
                wait_fn=_wait_connect,
                on_child_exit_rc=WAIT_OBJECT_0 + 1,
                cancel_wait_ms=cancel_wait_ms,
                retained_pending_ios=pending_ios,
            )

        # Always verify connected client PID matches elevated helper PID before transmitting requests.
        client_pid = ctypes.c_uint32(0)
        if not kernel32.GetNamedPipeClientProcessId(pipe_handle, ctypes.byref(client_pid)):  # type: ignore[attr-defined]
            raise BridgeError(f"GetNamedPipeClientProcessId failed (Win32 error {int(err_fn())}).")
        if int(client_pid.value) != expected_child_pid:
            raise BridgeProtocolError("Named-pipe client PID mismatch (rejected unauthorized client).")

        def _overlapped_write(data: bytes) -> None:
            deadline = time.monotonic() + io_timeout_s
            offset = 0
            while offset < len(data):
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise BridgeTimeoutError("Timed out writing request to elevated helper.")
                chunk = data[offset : offset + 16384]
                chunk_len = len(chunk)
                kernel32.ResetEvent(event_handle)  # type: ignore[attr-defined]
                w_ov = _OVERLAPPED()
                w_ov.hEvent = event_handle
                buf = (ctypes.c_ubyte * chunk_len).from_buffer_copy(chunk)
                written = ctypes.c_uint32(0)
                ok = bool(kernel32.WriteFile(pipe_handle, buf, chunk_len, ctypes.byref(written), ctypes.byref(w_ov)))  # type: ignore[attr-defined]
                if ok:
                    n_written = int(written.value)
                else:
                    err = int(err_fn())
                    if err != ERROR_IO_PENDING:
                        raise BridgeError(f"Named-pipe write failed (Win32 error {err}).")
                    n_written = _await_overlapped_pipe_io_result(
                        kernel32,
                        err_fn,
                        pipe_handle,
                        event_handle,
                        w_ov,
                        buf,
                        op_label="write",
                        wait_fn=lambda ms=max(1, rem_ms): int(kernel32.WaitForSingleObject(event_handle, ms)),  # type: ignore[attr-defined]
                        cancel_wait_ms=cancel_wait_ms,
                        retained_pending_ios=pending_ios,
                    )
                if n_written <= 0:
                    raise BridgeError("Named-pipe write completed with zero bytes transferred.")
                if n_written > chunk_len:
                    raise BridgeProtocolError(
                        f"Named-pipe write reported invalid transfer size ({n_written} > {chunk_len})."
                    )
                offset += n_written

        def _overlapped_read_exact(n: int, deadline: float) -> bytes:
            parts: list[bytes] = []
            remaining = n
            while remaining > 0:
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise BridgeTimeoutError("Timed out reading response from elevated helper.")
                kernel32.ResetEvent(event_handle)  # type: ignore[attr-defined]
                r_ov = _OVERLAPPED()
                r_ov.hEvent = event_handle
                buf = (ctypes.c_ubyte * remaining)()
                read_n = ctypes.c_uint32(0)
                ok = bool(kernel32.ReadFile(pipe_handle, buf, remaining, ctypes.byref(read_n), ctypes.byref(r_ov)))  # type: ignore[attr-defined]
                if ok:
                    n_read = int(read_n.value)
                else:
                    err = int(err_fn())
                    if err != ERROR_IO_PENDING:
                        raise BridgeError(f"Named-pipe read failed (Win32 error {err}).")
                    n_read = _await_overlapped_pipe_io_result(
                        kernel32,
                        err_fn,
                        pipe_handle,
                        event_handle,
                        r_ov,
                        buf,
                        op_label="read",
                        wait_fn=lambda ms=max(1, rem_ms): int(kernel32.WaitForSingleObject(event_handle, ms)),  # type: ignore[attr-defined]
                        cancel_wait_ms=cancel_wait_ms,
                        retained_pending_ios=pending_ios,
                    )
                if n_read <= 0:
                    raise BridgeProtocolError("Named pipe closed unexpectedly before full response.")
                if n_read > remaining:
                    raise BridgeProtocolError(
                        f"Named-pipe read reported invalid transfer size ({n_read} > {remaining})."
                    )
                parts.append(bytes(buf[:n_read]))
                remaining -= n_read
            return b"".join(parts)

        _overlapped_write(framed_request)
        # Note: Do NOT call kernel32.FlushFileBuffers(pipe_handle) here. On Windows
        # named pipes, FlushFileBuffers() is synchronous regardless of FILE_FLAG_OVERLAPPED
        # and blocks indefinitely until the peer reads every buffered byte (hanging the
        # GUI if the helper stalls or ignores the pipe). `_overlapped_write()` has already
        # awaited bounded overlapped WriteFile() completion for the entire framed request;
        # peer consumption and processing are verified solely by reading the bounded,
        # framed, token-authenticated response below.
        read_deadline = time.monotonic() + io_timeout_s
        raw_resp = read_framed_pipe_message(lambda n: _overlapped_read_exact(n, read_deadline))
        return raw_resp
    finally:
        # Windows API lifecycle reasoning:
        # - `child_handle` (`sei.hProcess`) is an unrelated process handle and can always be
        #   closed once safely.
        # - When `pending_ios` is NON-EMPTY, overlapped cancellation did NOT confirm completion.
        #   Neither `CancelIoEx()` returning nor calling `DisconnectNamedPipe()`/`CloseHandle()`
        #   proves an in-flight IRP stopped touching `OVERLAPPED` (`IO_STATUS_BLOCK`), `buf`, or
        #   `ov.hEvent`. We quarantine `(ov, buf, event_handle, pipe_handle)` permanently for the
        #   process lifetime, do NOT close `event_handle` or `pipe_handle`, and never clear
        #   `pending_ios`.
        # - Only when `pending_ios` is EMPTY (all I/O completed or confirmed cancelled) are
        #   `DisconnectNamedPipe` -> `CloseHandle(pipe_handle)` -> `CloseHandle(event_handle)`
        #   closed cleanly once each.
        try:
            if pending_ios:
                for ov_item, buf_item in pending_ios:
                    _quarantine_unresolved_overlapped_io(ov_item, buf_item, event_handle, pipe_handle)
        finally:
            if child_handle:
                kernel32.CloseHandle(child_handle)  # type: ignore[attr-defined]
            if not pending_ios:
                try:
                    if pipe_may_have_client:
                        kernel32.DisconnectNamedPipe(pipe_handle)  # type: ignore[attr-defined]
                finally:
                    try:
                        kernel32.CloseHandle(pipe_handle)  # type: ignore[attr-defined]
                    finally:
                        if event_handle:
                            kernel32.CloseHandle(event_handle)  # type: ignore[attr-defined]


# --- ElevationBridge Public Facade ------------------------------------------


class ElevationBridge:
    """Secure GUI-side client for communicating with MyTunnel's protected helper."""

    def __init__(
        self,
        *,
        install_root: Path | None = None,
        program_files_root: Path | None = None,
        expected_helper_sha256: str | None = None,
        expected_launcher_sha256: str | None = None,
        expected_launcher_signer: str | None = None,
        authenticode_verify_fn: Callable[[Path, str], None] | None = None,
        allow_unpinned_dev_mode: bool = False,
        connect_timeout_s: float = INFINITE_TIMEOUT_DEFAULT_CONNECT_S,
        io_timeout_s: float = DEFAULT_IO_TIMEOUT_S,
        verify_install_fn: Callable[[], ProtectedInstallationInfo] | None = None,
        ipc_roundtrip_fn: Callable[[ProtectedInstallationInfo, str, int, bytes], bytes] | None = None,
    ) -> None:
        if getattr(sys, "frozen", False) and bool(allow_unpinned_dev_mode):
            raise HelperIntegrityError(
                "Elevation bridge cannot enable allow_unpinned_dev_mode in a frozen release build."
            )
        self._install_root = install_root
        self._program_files_root = program_files_root
        self._expected_helper_sha256 = expected_helper_sha256
        self._expected_launcher_sha256 = expected_launcher_sha256
        self._expected_launcher_signer = _normalize_optional_signer(expected_launcher_signer)
        self._authenticode_verify_fn = authenticode_verify_fn
        self._allow_unpinned_dev_mode = bool(allow_unpinned_dev_mode)
        self._connect_timeout_s = connect_timeout_s
        self._io_timeout_s = io_timeout_s
        self._verify_install_fn = verify_install_fn
        self._ipc_roundtrip_fn = ipc_roundtrip_fn

    def _check_installation_and_launcher_pin(self) -> tuple[ProtectedInstallationInfo, str]:
        return _verify_installed_helper_and_launcher(
            component_label="Elevation bridge",
            install_root=self._install_root,
            program_files_root=self._program_files_root,
            expected_helper_sha256=self._expected_helper_sha256,
            expected_launcher_sha256=self._expected_launcher_sha256,
            allow_unpinned_dev_mode=self._allow_unpinned_dev_mode,
            verify_install_fn=self._verify_install_fn,
            expected_launcher_signer=self._expected_launcher_signer,
            authenticode_verify_fn=self._authenticode_verify_fn,
        )

    def check_helper_installation(self) -> ProtectedInstallationInfo:
        """Verify protected helper location, ACLs, independent pins, and full manifest (fail-closed)."""
        info, _launcher_pin = self._check_installation_and_launcher_pin()
        return info

    def execute(
        self,
        operation: str,
        tunnel_name: str,
        *,
        config_bytes: bytes | None = None,
        request_id: str | None = None,
        session_token: str | None = None,
    ) -> BridgeResponse:
        """Verify installation, build versioned request, and obtain authenticated response."""
        info, norm_launcher_sha = self._check_installation_and_launcher_pin()
        req = build_bridge_request(
            operation,
            tunnel_name,
            config_bytes=config_bytes,
            request_id=request_id,
            session_token=session_token,
        )
        pipe_name = f"\\\\.\\pipe\\MyTunnelElev_{secrets.token_hex(16)}"
        if not SAFE_PIPE_NAME_RE.fullmatch(pipe_name):
            raise BridgeProtocolError("Generated pipe name failed safety validation.")

        logger.info(
            "Elevation bridge request op=%s tunnel=%s req=%s",
            req.operation,
            req.tunnel_name,
            req.request_id[:8],
        )

        framed_req = frame_pipe_message(req.to_json_bytes())
        gui_pid = os.getpid()

        roundtrip = self._ipc_roundtrip_fn or (
            lambda inf, pname, pid, payload: _win32_overlapped_ipc_roundtrip(
                inf,
                pname,
                pid,
                payload,
                expected_launcher_sha256=norm_launcher_sha,
                expected_launcher_signer=self._expected_launcher_signer,
                authenticode_verify_fn=self._authenticode_verify_fn,
                connect_timeout_s=self._connect_timeout_s,
                io_timeout_s=self._io_timeout_s,
            )
        )
        raw_resp = roundtrip(info, pipe_name, gui_pid, framed_req)
        resp = parse_and_validate_bridge_response(
            raw_resp,
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

        logger.info(
            "Elevation bridge response op=%s tunnel=%s req=%s outcome=%s code=%s",
            req.operation,
            req.tunnel_name,
            req.request_id[:8],
            resp.outcome,
            resp.exit_code,
        )
        return resp


# --- Persistent Read-Only Telemetry Bridge Session (Milestone 4, Step 2) ----


@dataclass(frozen=True)
class TelemetryRequest:
    """Strict, sequence-numbered request for the isolated telemetry IPC pipe."""

    version: str
    request_id: str
    session_token: str
    seq: int
    operation: str
    tunnel_name: str
    payload: dict[str, object]

    def to_json_bytes(self) -> bytes:
        validate_telemetry_request_fields(
            version=self.version,
            request_id=self.request_id,
            session_token=self.session_token,
            seq=self.seq,
            operation=self.operation,
            tunnel_name=self.tunnel_name,
            payload=self.payload,
        )
        raw = json.dumps(asdict(self), separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_PIPE_PAYLOAD_BYTES:
            raise BridgeProtocolError(
                f"Telemetry request size ({len(raw)} bytes) exceeds limit ({MAX_PIPE_PAYLOAD_BYTES} bytes).",
                exit_code=EXIT_INVALID_REQUEST,
            )
        return raw


@dataclass(frozen=True)
class TelemetryCleanupStatus:
    """Outcome of waiting for the elevated telemetry helper process to exit on close."""

    helper_exit_confirmed: bool
    wait_state: str  # exited | no_child | timeout | wait_failed | skipped | error
    warning: str = ""


@dataclass(frozen=True)
class TelemetryResponse:
    """Validated response from a persistent read-only telemetry helper session.

    Security note: `latest_handshakes` and `transfer` hold bounded raw `wg.exe`
    stdout exclusively when `outcome == "telemetry_ok"` and `success is True`.
    They are never passed through `sanitize_detail()` and must never be logged.
    """

    version: str
    request_id: str
    session_token: str
    seq: int
    outcome: str
    success: bool
    tunnel_name: str
    service_state: str
    latest_handshakes: str
    transfer: str
    exit_code: int
    detail: str


def validate_telemetry_request_fields(
    *,
    version: object,
    request_id: object,
    session_token: object,
    seq: object,
    operation: object,
    tunnel_name: object,
    payload: object,
) -> None:
    """Strictly validate telemetry session request fields and empty payload."""
    if version != PROTOCOL_VERSION:
        raise BridgeProtocolError("Unsupported telemetry IPC protocol version.")
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise BridgeProtocolError("Invalid telemetry request_id format.")
    if not isinstance(session_token, str) or not SESSION_TOKEN_RE.fullmatch(session_token):
        raise BridgeProtocolError("Invalid telemetry session_token format.")
    if type(seq) is not int or seq <= 0:
        raise BridgeProtocolError("Telemetry sequence number must be a positive integer.")
    if not isinstance(operation, str) or operation not in ALLOWED_TELEMETRY_OPERATIONS:
        raise BridgeProtocolError("Unsupported telemetry operation.")
    if operation == "OPEN_SESSION" and seq != 1:
        raise BridgeProtocolError("OPEN_SESSION must use sequence number 1.")
    if not isinstance(tunnel_name, str) or not SAFE_TUNNEL_NAME_RE.fullmatch(tunnel_name):
        raise BridgeProtocolError("Invalid tunnel_name in telemetry request.")
    if not isinstance(payload, dict) or payload:
        raise BridgeProtocolError("Telemetry payload must be an empty object.")


def build_telemetry_request(
    operation: str,
    tunnel_name: str,
    *,
    seq: int,
    session_token: str,
    request_id: str | None = None,
) -> TelemetryRequest:
    """Build a strictly bound telemetry IPC request."""
    safe_tunnel = validate_tunnel_name(tunnel_name)
    req_id = request_id if request_id is not None else secrets.token_hex(16)
    req = TelemetryRequest(
        version=PROTOCOL_VERSION,
        request_id=req_id,
        session_token=session_token,
        seq=seq,
        operation=operation,
        tunnel_name=safe_tunnel,
        payload={},
    )
    req.to_json_bytes()
    return req


def parse_and_validate_telemetry_response(
    raw_bytes: bytes,
    *,
    expected_request_id: str,
    expected_session_token: str,
    expected_seq: int,
    expected_tunnel: str,
) -> TelemetryResponse:
    """Strictly authenticate and validate a telemetry IPC response without logging raw data."""
    if not raw_bytes or len(raw_bytes) > MAX_PIPE_PAYLOAD_BYTES:
        raise BridgeProtocolError("Telemetry response size is empty or exceeds maximum frame cap.")
    try:
        data = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BridgeProtocolError("Malformed JSON in telemetry IPC response.") from exc

    if not isinstance(data, dict) or set(data.keys()) != REQUIRED_TELEMETRY_RESPONSE_KEYS:
        raise BridgeProtocolError("Telemetry IPC response schema does not match allowed keys.")
    if data.get("version") != PROTOCOL_VERSION:
        raise BridgeProtocolError("Mismatched protocol version in telemetry response.")

    resp_req_id = data.get("request_id")
    if not isinstance(resp_req_id, str) or resp_req_id != expected_request_id:
        raise BridgeProtocolError("Telemetry response request_id mismatch.")

    resp_token = data.get("session_token")
    if not isinstance(resp_token, str) or not secrets.compare_digest(resp_token, expected_session_token):
        raise BridgeProtocolError("Telemetry response session_token authentication failed.")

    resp_seq = data.get("seq")
    if type(resp_seq) is not int or resp_seq != expected_seq:
        raise BridgeProtocolError("Telemetry response sequence number mismatch.")

    outcome = data.get("outcome")
    if not isinstance(outcome, str) or outcome not in ALLOWED_TELEMETRY_OUTCOMES:
        raise BridgeProtocolError("Unsupported outcome code in telemetry response.")

    success = data.get("success")
    exit_code = data.get("exit_code")
    if not isinstance(success, bool) or type(exit_code) is not int:
        raise BridgeProtocolError("Invalid boolean or integer field in telemetry response.")

    tunnel_val = data.get("tunnel_name")
    if not isinstance(tunnel_val, str) or (tunnel_val and tunnel_val != expected_tunnel):
        raise BridgeProtocolError("Telemetry response tunnel_name mismatch.")

    raw_state = data.get("service_state")
    raw_hs = data.get("latest_handshakes")
    raw_tr = data.get("transfer")
    raw_detail = data.get("detail")
    if (
        not isinstance(raw_state, str)
        or not isinstance(raw_hs, str)
        or not isinstance(raw_tr, str)
        or not isinstance(raw_detail, str)
    ):
        raise BridgeProtocolError("Invalid string field types in telemetry response.")

    clean_state_candidate = sanitize_detail(raw_state).strip()
    clean_state = clean_state_candidate if SAFE_STATE_RE.fullmatch(clean_state_candidate) else "Unknown"

    if outcome == "telemetry_ok" and success:
        try:
            hs_val = validate_raw_telemetry_output(
                raw_hs, label="latest-handshakes", max_bytes=MAX_WG_STDOUT_BYTES
            )
            tr_val = validate_raw_telemetry_output(
                raw_tr, label="transfer", max_bytes=MAX_WG_STDOUT_BYTES
            )
        except HelperError as exc:
            raise BridgeProtocolError(str(exc), exit_code=exc.exit_code) from exc
    else:
        if raw_hs != "" or raw_tr != "":
            raise BridgeProtocolError("Failure or non-poll telemetry response must not carry raw telemetry output.")
        hs_val = ""
        tr_val = ""

    return TelemetryResponse(
        version=PROTOCOL_VERSION,
        request_id=resp_req_id,
        session_token=resp_token,
        seq=resp_seq,
        outcome=outcome,
        success=success,
        tunnel_name=tunnel_val,
        service_state=clean_state,
        latest_handshakes=hs_val,
        transfer=tr_val,
        exit_code=exit_code,
        detail=sanitize_detail(raw_detail),
    )


class _PersistentWin32TelemetryPipeTransport:
    """GUI-side persistent duplex named-pipe server hosting one elevated telemetry helper."""

    def __init__(
        self,
        info: ProtectedInstallationInfo,
        pipe_name: str,
        gui_pid: int,
        *,
        expected_launcher_sha256: str | None = None,
        expected_launcher_signer: str | None = None,
        authenticode_verify_fn: Callable[[Path, str], None] | None = None,
        connect_timeout_s: float = INFINITE_TIMEOUT_DEFAULT_CONNECT_S,
        io_timeout_s: float = DEFAULT_TELEMETRY_IO_TIMEOUT_S,
        cancel_wait_ms: int = CANCEL_COMPLETION_TIMEOUT_MS,
        close_wait_ms: int = DEFAULT_TELEMETRY_CLOSE_WAIT_MS,
        retained_pending_ios: list[tuple[object, object | None]] | None = None,
        win32_apis: tuple[object, object, object] | None = None,
    ) -> None:
        if win32_apis is None and sys.platform != "win32":
            raise BridgeError("Windows telemetry IPC is only supported on Windows.")
        launcher_path, launcher_params, norm_launcher_pin = _prepare_native_launcher_launch(
            info,
            action=TELEMETRY_ACTION,
            pipe_name=pipe_name,
            gui_pid=gui_pid,
            expected_launcher_sha256=expected_launcher_sha256,
            require_exact_default_root=(win32_apis is None),
        )

        self._info = info
        self._pipe_name = pipe_name
        self._gui_pid = gui_pid
        self._launcher_path = launcher_path
        self._launcher_params = launcher_params
        self._expected_launcher_sha256 = norm_launcher_pin
        self._expected_launcher_signer = expected_launcher_signer
        self._authenticode_verify_fn = authenticode_verify_fn
        self._connect_timeout_s = connect_timeout_s
        self._io_timeout_s = io_timeout_s
        self._cancel_wait_ms = cancel_wait_ms
        self._close_wait_ms = close_wait_ms
        self._pending_ios: list[tuple[object, object | None]] = (
            [] if retained_pending_ios is None else retained_pending_ios
        )
        self._win32_apis = win32_apis
        self._kernel32: object | None = None
        self._pipe_handle: object | None = None
        self._event_handle: object | None = None
        self._child_handle: object | None = None
        self._child_launched_without_handle = False
        self._pipe_may_have_client = False
        self._closed = False
        self._last_close_status: TelemetryCleanupStatus | None = None
        self._overlapped_cls: type[ctypes.Structure] | None = None

    @property
    def last_close_status(self) -> TelemetryCleanupStatus | None:
        return self._last_close_status

    def connect(self) -> None:
        class _SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("nLength", ctypes.c_uint32), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", ctypes.c_int)]

        class _OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_void_p),
                ("InternalHigh", ctypes.c_void_p),
                ("Offset", ctypes.c_uint32),
                ("OffsetHigh", ctypes.c_uint32),
                ("hEvent", ctypes.c_void_p),
            ]

        class _SHELLEXECUTEINFOW(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_uint32),
                ("fMask", ctypes.c_uint32),
                ("hwnd", ctypes.c_void_p),
                ("lpVerb", ctypes.c_wchar_p),
                ("lpFile", ctypes.c_wchar_p),
                ("lpParameters", ctypes.c_wchar_p),
                ("lpDirectory", ctypes.c_wchar_p),
                ("nShow", ctypes.c_int),
                ("hInstApp", ctypes.c_void_p),
                ("lpIDList", ctypes.c_void_p),
                ("lpClass", ctypes.c_wchar_p),
                ("hkeyClass", ctypes.c_void_p),
                ("dwHotKey", ctypes.c_uint32),
                ("hMonitor", ctypes.c_void_p),
                ("hProcess", ctypes.c_void_p),
            ]

        self._overlapped_cls = _OVERLAPPED
        if self._win32_apis is not None:
            kernel32, advapi32, shell32 = self._win32_apis
        else:
            kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
            advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
            shell32 = ctypes.WinDLL("shell32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int
            kernel32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
            kernel32.CreateEventW.restype = ctypes.c_void_p
            kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
            kernel32.ResetEvent.restype = ctypes.c_int
            kernel32.WaitForMultipleObjects.argtypes = [
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.c_int,
                ctypes.c_uint32,
            ]
            kernel32.WaitForMultipleObjects.restype = ctypes.c_uint32
            kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            kernel32.WaitForSingleObject.restype = ctypes.c_uint32
            kernel32.GetOverlappedResult.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_OVERLAPPED),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_int,
            ]
            kernel32.GetOverlappedResult.restype = ctypes.c_int
            kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OVERLAPPED)]
            kernel32.CancelIoEx.restype = ctypes.c_int
            kernel32.GetProcessId.argtypes = [ctypes.c_void_p]
            kernel32.GetProcessId.restype = ctypes.c_uint32
            kernel32.GetNamedPipeClientProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            kernel32.GetNamedPipeClientProcessId.restype = ctypes.c_int
            kernel32.CreateNamedPipeW.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.POINTER(_SECURITY_ATTRIBUTES),
            ]
            kernel32.CreateNamedPipeW.restype = ctypes.c_void_p
            kernel32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OVERLAPPED)]
            kernel32.ConnectNamedPipe.restype = ctypes.c_int
            kernel32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
            kernel32.DisconnectNamedPipe.restype = ctypes.c_int
            kernel32.WriteFile.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(_OVERLAPPED),
            ]
            kernel32.WriteFile.restype = ctypes.c_int
            kernel32.ReadFile.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(_OVERLAPPED),
            ]
            kernel32.ReadFile.restype = ctypes.c_int
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_uint32),
            ]
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
            shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
            shell32.ShellExecuteExW.restype = ctypes.c_int

        self._kernel32 = kernel32
        err_fn = getattr(kernel32, "get_last_error", ctypes.get_last_error)

        if self._win32_apis is not None and hasattr(advapi32, "get_current_user_sid"):
            user_sid = str(advapi32.get_current_user_sid())
        else:
            user_sid = _get_current_user_sid_str(advapi32, kernel32)
        sddl = f"D:(A;;GA;;;{user_sid})(A;;GA;;;SY)(A;;GA;;;BA)"
        sd_ptr = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd_ptr), None):  # type: ignore[attr-defined]
            raise BridgeError("Failed constructing telemetry pipe security descriptor.")

        try:
            sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd_ptr, 0)
            self._pipe_handle = kernel32.CreateNamedPipeW(  # type: ignore[attr-defined]
                self._pipe_name,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX_PIPE_PAYLOAD_BYTES + 16,
                MAX_PIPE_PAYLOAD_BYTES + 16,
                int(self._io_timeout_s * 1000),
                ctypes.byref(sa),
            )
        finally:
            if sd_ptr.value:
                kernel32.LocalFree(sd_ptr)  # type: ignore[attr-defined]

        if self._pipe_handle is None or self._pipe_handle == INVALID_HANDLE_VALUE:
            self._pipe_handle = None
            raise BridgeError(f"CreateNamedPipeW failed for telemetry pipe (Win32 error {err_fn()}).")

        try:
            self._event_handle = kernel32.CreateEventW(None, 1, 0, None)  # type: ignore[attr-defined]
            if not self._event_handle:
                raise BridgeError("CreateEventW failed for telemetry pipe.")

            conn_ov = _OVERLAPPED()
            conn_ov.hEvent = self._event_handle
            connected_immediately = bool(kernel32.ConnectNamedPipe(self._pipe_handle, ctypes.byref(conn_ov)))  # type: ignore[attr-defined]
            connect_pending = False
            if connected_immediately:
                self._pipe_may_have_client = True
            else:
                err = int(err_fn())
                if err == ERROR_PIPE_CONNECTED:
                    self._pipe_may_have_client = True
                elif err == ERROR_IO_PENDING:
                    connect_pending = True
                    self._pipe_may_have_client = True
                else:
                    raise BridgeError(f"ConnectNamedPipe failed for telemetry pipe (Win32 error {err}).")

            def _cancel_pending_connect(trigger_reason: str) -> None:
                completed, comp_err, cancel_err = _bridge_cancel_and_await_overlapped(
                    kernel32,
                    err_fn,
                    self._pipe_handle,
                    conn_ov,
                    self._event_handle,
                    cancel_wait_ms=self._cancel_wait_ms,
                )
                if not completed:
                    _raise_cancelled_or_unconfirmed_io(
                        op_label="connect",
                        trigger_reason=trigger_reason,
                        timeout_triggered=False,
                        completed=False,
                        comp_err=comp_err,
                        cancel_err=cancel_err,
                        cancel_wait_ms=self._cancel_wait_ms,
                        ov=conn_ov,
                        buf=None,
                        retained_pending_ios=self._pending_ios,
                    )

            try:
                def _adopt_telemetry_child(handle: object) -> None:
                    self._child_handle = handle

                self._child_handle, expected_child_pid = _launch_elevated_native_launcher(
                    shell32,
                    kernel32,
                    err_fn,
                    _SHELLEXECUTEINFOW,
                    self._info,
                    launcher_path=self._launcher_path,
                    params=self._launcher_params,
                    expected_launcher_sha256=self._expected_launcher_sha256,
                    label="elevated telemetry helper",
                    reverify_on_disk=(self._win32_apis is None),
                    expected_launcher_signer=self._expected_launcher_signer,
                    authenticode_verify_fn=self._authenticode_verify_fn,
                    on_child_handle=_adopt_telemetry_child,
                )
            except Exception as launch_exc:
                if "did not return a valid process handle" in str(launch_exc):
                    self._child_launched_without_handle = True
                if connect_pending:
                    _cancel_pending_connect(
                        "Telemetry helper launch or PID verification failed while ConnectNamedPipe was pending"
                    )
                raise launch_exc

            if connect_pending:
                timeout_ms = max(100, int(self._connect_timeout_s * 1000))

                def _wait_connect() -> int:
                    handles = (ctypes.c_void_p * 2)(self._event_handle, self._child_handle)
                    return int(kernel32.WaitForMultipleObjects(2, handles, 0, timeout_ms))  # type: ignore[attr-defined]

                _await_overlapped_pipe_io_result(
                    kernel32,
                    err_fn,
                    self._pipe_handle,
                    self._event_handle,
                    conn_ov,
                    None,
                    op_label="connect",
                    wait_fn=_wait_connect,
                    on_child_exit_rc=WAIT_OBJECT_0 + 1,
                    cancel_wait_ms=self._cancel_wait_ms,
                    retained_pending_ios=self._pending_ios,
                )

            client_pid = ctypes.c_uint32(0)
            if not kernel32.GetNamedPipeClientProcessId(self._pipe_handle, ctypes.byref(client_pid)):  # type: ignore[attr-defined]
                raise BridgeError(
                    f"GetNamedPipeClientProcessId failed for telemetry pipe (Win32 error {int(err_fn())})."
                )
            if int(client_pid.value) != expected_child_pid:
                raise BridgeProtocolError("Telemetry pipe client PID mismatch (rejected unauthorized client).")
        except Exception:
            self.close()
            raise

    def roundtrip(self, framed_request: bytes) -> bytes:
        """Send one framed request and receive one framed response over the live pipe."""
        if self._closed or self._kernel32 is None or self._pipe_handle is None or self._event_handle is None:
            raise BridgeError("Telemetry pipe transport is not open.")
        if self._pending_ios:
            raise BridgeUnresolvedIoError("Telemetry pipe has unresolved overlapped I/O; refusing reuse.")

        kernel32 = self._kernel32
        err_fn = getattr(kernel32, "get_last_error", ctypes.get_last_error)
        ov_cls = self._overlapped_cls
        assert ov_cls is not None

        def _overlapped_write(data: bytes) -> None:
            deadline = time.monotonic() + self._io_timeout_s
            offset = 0
            while offset < len(data):
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise BridgeTimeoutError("Timed out writing telemetry request.")
                chunk = data[offset : offset + 16384]
                chunk_len = len(chunk)
                kernel32.ResetEvent(self._event_handle)  # type: ignore[attr-defined]
                w_ov = ov_cls()
                w_ov.hEvent = self._event_handle
                buf = (ctypes.c_ubyte * chunk_len).from_buffer_copy(chunk)
                written = ctypes.c_uint32(0)
                ok = bool(kernel32.WriteFile(self._pipe_handle, buf, chunk_len, ctypes.byref(written), ctypes.byref(w_ov)))  # type: ignore[attr-defined]
                if ok:
                    n_written = int(written.value)
                else:
                    err = int(err_fn())
                    if err != ERROR_IO_PENDING:
                        raise BridgeError(f"Telemetry pipe write failed (Win32 error {err}).")
                    n_written = _await_overlapped_pipe_io_result(
                        kernel32,
                        err_fn,
                        self._pipe_handle,
                        self._event_handle,
                        w_ov,
                        buf,
                        op_label="write",
                        wait_fn=lambda ms=max(1, rem_ms): int(kernel32.WaitForSingleObject(self._event_handle, ms)),  # type: ignore[attr-defined]
                        cancel_wait_ms=self._cancel_wait_ms,
                        retained_pending_ios=self._pending_ios,
                    )
                if n_written <= 0:
                    raise BridgeError("Telemetry pipe write completed with zero bytes transferred.")
                if n_written > chunk_len:
                    raise BridgeProtocolError(
                        f"Telemetry pipe write reported invalid transfer size ({n_written} > {chunk_len})."
                    )
                offset += n_written

        def _overlapped_read_exact(n: int, deadline: float) -> bytes:
            parts: list[bytes] = []
            remaining = n
            while remaining > 0:
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise BridgeTimeoutError("Timed out reading telemetry response.")
                kernel32.ResetEvent(self._event_handle)  # type: ignore[attr-defined]
                r_ov = ov_cls()
                r_ov.hEvent = self._event_handle
                buf = (ctypes.c_ubyte * remaining)()
                read_n = ctypes.c_uint32(0)
                ok = bool(kernel32.ReadFile(self._pipe_handle, buf, remaining, ctypes.byref(read_n), ctypes.byref(r_ov)))  # type: ignore[attr-defined]
                if ok:
                    n_read = int(read_n.value)
                else:
                    err = int(err_fn())
                    if err != ERROR_IO_PENDING:
                        raise BridgeError(f"Telemetry pipe read failed (Win32 error {err}).")
                    n_read = _await_overlapped_pipe_io_result(
                        kernel32,
                        err_fn,
                        self._pipe_handle,
                        self._event_handle,
                        r_ov,
                        buf,
                        op_label="read",
                        wait_fn=lambda ms=max(1, rem_ms): int(kernel32.WaitForSingleObject(self._event_handle, ms)),  # type: ignore[attr-defined]
                        cancel_wait_ms=self._cancel_wait_ms,
                        retained_pending_ios=self._pending_ios,
                    )
                if n_read <= 0:
                    raise BridgeProtocolError("Telemetry pipe closed unexpectedly before full response.")
                if n_read > remaining:
                    raise BridgeProtocolError(
                        f"Telemetry pipe read reported invalid transfer size ({n_read} > {remaining})."
                    )
                parts.append(bytes(buf[:n_read]))
                remaining -= n_read
            return b"".join(parts)

        # Never call synchronous FlushFileBuffers() here; bounded WriteFile + framed ReadFile only.
        _overlapped_write(framed_request)
        read_deadline = time.monotonic() + self._io_timeout_s
        return read_framed_pipe_message(lambda n: _overlapped_read_exact(n, read_deadline))

    def close(self) -> TelemetryCleanupStatus:
        """Close pipe/event handles safely and wait boundedly to confirm helper process exit.

        Never calls TerminateProcess(); disconnecting the monitoring pipe must leave
        the WireGuard tunnel untouched even if helper exit cannot be confirmed.
        """
        if self._closed:
            return self._last_close_status or TelemetryCleanupStatus(
                helper_exit_confirmed=False,
                wait_state="skipped",
                warning="Telemetry transport was already closed.",
            )
        self._closed = True
        kernel32 = self._kernel32
        if kernel32 is None:
            status = TelemetryCleanupStatus(helper_exit_confirmed=True, wait_state="no_child", warning="")
            self._last_close_status = status
            return status

        err_fn = getattr(kernel32, "get_last_error", ctypes.get_last_error)
        status: TelemetryCleanupStatus
        try:
            if self._pending_ios:
                for ov_item, buf_item in self._pending_ios:
                    _quarantine_unresolved_overlapped_io(
                        ov_item, buf_item, self._event_handle, self._pipe_handle
                    )
        finally:
            if not self._pending_ios:
                try:
                    if self._pipe_handle is not None and self._pipe_may_have_client:
                        kernel32.DisconnectNamedPipe(self._pipe_handle)  # type: ignore[attr-defined]
                finally:
                    try:
                        if self._pipe_handle is not None:
                            kernel32.CloseHandle(self._pipe_handle)  # type: ignore[attr-defined]
                    finally:
                        if self._event_handle is not None:
                            kernel32.CloseHandle(self._event_handle)  # type: ignore[attr-defined]
            child_handle = self._child_handle
            self._pipe_handle = None
            self._event_handle = None
            self._child_handle = None
            if child_handle:
                wait_timeout_ms = max(0, int(self._close_wait_ms))
                try:
                    try:
                        wait_rc = int(kernel32.WaitForSingleObject(child_handle, wait_timeout_ms))  # type: ignore[attr-defined]
                    except Exception as exc:
                        msg = sanitize_detail(
                            f"Error waiting for telemetry helper exit ({type(exc).__name__}); "
                            "helper termination not confirmed (WireGuard tunnel left untouched)."
                        )
                        status = TelemetryCleanupStatus(
                            helper_exit_confirmed=False,
                            wait_state="error",
                            warning=msg,
                        )
                        logger.warning("%s", msg)
                    else:
                        if wait_rc == WAIT_OBJECT_0:
                            status = TelemetryCleanupStatus(
                                helper_exit_confirmed=True,
                                wait_state="exited",
                                warning="",
                            )
                        elif wait_rc == WAIT_TIMEOUT:
                            msg = sanitize_detail(
                                f"Timed out after {wait_timeout_ms}ms waiting for telemetry helper exit; "
                                "helper termination not confirmed (WireGuard tunnel left untouched)."
                            )
                            status = TelemetryCleanupStatus(
                                helper_exit_confirmed=False,
                                wait_state="timeout",
                                warning=msg,
                            )
                            logger.warning("%s", msg)
                        elif wait_rc == WAIT_FAILED:
                            err_code = int(err_fn())
                            msg = sanitize_detail(
                                f"WaitForSingleObject failed waiting for telemetry helper exit "
                                f"(Win32 error {err_code}); helper termination not confirmed "
                                "(WireGuard tunnel left untouched)."
                            )
                            status = TelemetryCleanupStatus(
                                helper_exit_confirmed=False,
                                wait_state="wait_failed",
                                warning=msg,
                            )
                            logger.warning("%s", msg)
                        else:
                            msg = sanitize_detail(
                                f"Unexpected wait result ({wait_rc}) waiting for telemetry helper exit; "
                                "helper termination not confirmed (WireGuard tunnel left untouched)."
                            )
                            status = TelemetryCleanupStatus(
                                helper_exit_confirmed=False,
                                wait_state="wait_failed",
                                warning=msg,
                            )
                            logger.warning("%s", msg)
                finally:
                    kernel32.CloseHandle(child_handle)  # type: ignore[attr-defined]
            elif self._child_launched_without_handle:
                msg = sanitize_detail(
                    "Telemetry helper launch did not return a process handle; "
                    "helper termination not confirmed (WireGuard tunnel left untouched)."
                )
                status = TelemetryCleanupStatus(
                    helper_exit_confirmed=False,
                    wait_state="error",
                    warning=msg,
                )
                logger.warning("%s", msg)
            else:
                status = TelemetryCleanupStatus(
                    helper_exit_confirmed=True,
                    wait_state="no_child",
                    warning="",
                )
        self._last_close_status = status
        return status


class TelemetryBridgeSession:
    """Persistent GUI-side client for one elevated read-only WireGuard telemetry session.

    Trust anchor requirement:
    - Production use MUST supply `expected_helper_sha256` from an independent trusted source.
      `install_manifest.json` alone is NOT treated as an independent trust anchor.
    - For local development without an externally pinned release hash, callers must opt in
      explicitly with `allow_unpinned_dev_mode=True` (logged loudly; never claims pinning).
    """

    def __init__(
        self,
        *,
        install_root: Path | None = None,
        program_files_root: Path | None = None,
        expected_helper_sha256: str | None = None,
        expected_launcher_sha256: str | None = None,
        expected_launcher_signer: str | None = None,
        authenticode_verify_fn: Callable[[Path, str], None] | None = None,
        allow_unpinned_dev_mode: bool = False,
        connect_timeout_s: float = INFINITE_TIMEOUT_DEFAULT_CONNECT_S,
        io_timeout_s: float = DEFAULT_TELEMETRY_IO_TIMEOUT_S,
        verify_install_fn: Callable[[], ProtectedInstallationInfo] | None = None,
        transport_factory_fn: Callable[[ProtectedInstallationInfo, str, int], object] | None = None,
    ) -> None:
        if getattr(sys, "frozen", False) and bool(allow_unpinned_dev_mode):
            raise HelperIntegrityError(
                "Telemetry bridge cannot enable allow_unpinned_dev_mode in a frozen release build."
            )
        self._install_root = install_root
        self._program_files_root = program_files_root
        self._expected_helper_sha256 = expected_helper_sha256
        self._expected_launcher_sha256 = expected_launcher_sha256
        self._expected_launcher_signer = _normalize_optional_signer(expected_launcher_signer)
        self._authenticode_verify_fn = authenticode_verify_fn
        self._allow_unpinned_dev_mode = bool(allow_unpinned_dev_mode)
        self._connect_timeout_s = connect_timeout_s
        self._io_timeout_s = io_timeout_s
        self._verify_install_fn = verify_install_fn
        self._transport_factory_fn = transport_factory_fn

        self._transport: object | None = None
        self._session_token: str = ""
        self._bound_tunnel: str = ""
        self._seq: int = 0
        self._opened: bool = False
        self._last_cleanup_status: TelemetryCleanupStatus | None = None

    @property
    def is_open(self) -> bool:
        return self._opened

    @property
    def bound_tunnel(self) -> str:
        return self._bound_tunnel

    @property
    def last_cleanup_status(self) -> TelemetryCleanupStatus | None:
        return self._last_cleanup_status

    @property
    def last_cleanup_warning(self) -> str:
        return self._last_cleanup_status.warning if self._last_cleanup_status is not None else ""

    def _verify_installation(self) -> tuple[ProtectedInstallationInfo, str]:
        return _verify_installed_helper_and_launcher(
            component_label="Telemetry session",
            install_root=self._install_root,
            program_files_root=self._program_files_root,
            expected_helper_sha256=self._expected_helper_sha256,
            expected_launcher_sha256=self._expected_launcher_sha256,
            allow_unpinned_dev_mode=self._allow_unpinned_dev_mode,
            verify_install_fn=self._verify_install_fn,
            expected_launcher_signer=self._expected_launcher_signer,
            authenticode_verify_fn=self._authenticode_verify_fn,
        )

    def open(self, tunnel_name: str) -> TelemetryResponse:
        """Verify helper, launch once via UAC, open pipe, and bind session to `tunnel_name`."""
        if self._opened:
            raise BridgeProtocolError("Telemetry session is already open.")
        safe_tunnel = validate_tunnel_name(tunnel_name)
        info, norm_launcher_sha = self._verify_installation()
        self._last_cleanup_status = None

        pipe_name = f"\\\\.\\pipe\\MyTunnelTel_{secrets.token_hex(16)}"
        if not TELEMETRY_PIPE_NAME_RE.fullmatch(pipe_name):
            raise BridgeProtocolError("Generated telemetry pipe name failed safety validation.")
        session_token = secrets.token_hex(32)
        gui_pid = os.getpid()

        transport = (
            self._transport_factory_fn(info, pipe_name, gui_pid)
            if self._transport_factory_fn is not None
            else _PersistentWin32TelemetryPipeTransport(
                info,
                pipe_name,
                gui_pid,
                expected_launcher_sha256=norm_launcher_sha,
                expected_launcher_signer=self._expected_launcher_signer,
                authenticode_verify_fn=self._authenticode_verify_fn,
                connect_timeout_s=self._connect_timeout_s,
                io_timeout_s=self._io_timeout_s,
            )
        )
        req = build_telemetry_request(
            "OPEN_SESSION",
            safe_tunnel,
            seq=1,
            session_token=session_token,
        )
        logger.info(
            "Telemetry session OPEN_SESSION tunnel=%s req=%s",
            safe_tunnel,
            req.request_id[:8],
        )

        try:
            transport.connect()  # type: ignore[attr-defined]
            raw_resp = transport.roundtrip(frame_pipe_message(req.to_json_bytes()))  # type: ignore[attr-defined]
            resp = parse_and_validate_telemetry_response(
                raw_resp,
                expected_request_id=req.request_id,
                expected_session_token=session_token,
                expected_seq=1,
                expected_tunnel=safe_tunnel,
            )
        except Exception:
            self._close_transport_and_record(transport)
            raise

        if resp.outcome == "session_opened" and resp.success:
            self._transport = transport
            self._session_token = session_token
            self._bound_tunnel = safe_tunnel
            self._seq = 1
            self._opened = True
            logger.info("Telemetry session opened tunnel=%s", safe_tunnel)
            return resp

        self._close_transport_and_record(transport)
        logger.info(
            "Telemetry session open rejected tunnel=%s outcome=%s code=%s",
            safe_tunnel,
            resp.outcome,
            resp.exit_code,
        )
        return resp

    def poll(self) -> TelemetryResponse:
        """Send one POLL_TELEMETRY request over the existing authenticated helper session."""
        if not self._opened or self._transport is None:
            raise BridgeProtocolError("Telemetry session is not open.")
        next_seq = self._seq + 1
        req = build_telemetry_request(
            "POLL_TELEMETRY",
            self._bound_tunnel,
            seq=next_seq,
            session_token=self._session_token,
        )
        try:
            raw_resp = self._transport.roundtrip(frame_pipe_message(req.to_json_bytes()))  # type: ignore[attr-defined]
            resp = parse_and_validate_telemetry_response(
                raw_resp,
                expected_request_id=req.request_id,
                expected_session_token=self._session_token,
                expected_seq=next_seq,
                expected_tunnel=self._bound_tunnel,
            )
            self._seq = next_seq
        except Exception:
            self._teardown_local()
            raise

        # Log metadata only — never log latest_handshakes or transfer contents.
        logger.info(
            "Telemetry poll tunnel=%s seq=%s outcome=%s code=%s",
            self._bound_tunnel,
            next_seq,
            resp.outcome,
            resp.exit_code,
        )
        if resp.outcome in ("session_rejected", "not_owned", "service_absent", "wg_missing"):
            self._teardown_local()
        return resp

    def close(self) -> TelemetryResponse | None:
        """Send CLOSE_SESSION when open, close pipe handles, and wait safely for helper exit."""
        if not self._opened or self._transport is None:
            self._teardown_local()
            return None
        next_seq = self._seq + 1
        req = build_telemetry_request(
            "CLOSE_SESSION",
            self._bound_tunnel,
            seq=next_seq,
            session_token=self._session_token,
        )
        resp: TelemetryResponse | None = None
        try:
            raw_resp = self._transport.roundtrip(frame_pipe_message(req.to_json_bytes()))  # type: ignore[attr-defined]
            resp = parse_and_validate_telemetry_response(
                raw_resp,
                expected_request_id=req.request_id,
                expected_session_token=self._session_token,
                expected_seq=next_seq,
                expected_tunnel=self._bound_tunnel,
            )
        except Exception:
            resp = None
        finally:
            self._teardown_local()
        return resp

    def _close_transport_and_record(self, transport: object) -> TelemetryCleanupStatus | None:
        try:
            close_result = transport.close()  # type: ignore[attr-defined]
        except Exception as exc:
            msg = sanitize_detail(
                f"Telemetry transport close failed ({type(exc).__name__}); "
                "helper termination not confirmed (WireGuard tunnel left untouched)."
            )
            status = TelemetryCleanupStatus(
                helper_exit_confirmed=False,
                wait_state="error",
                warning=msg,
            )
            self._last_cleanup_status = status
            logger.warning("%s", msg)
            return status
        if isinstance(close_result, TelemetryCleanupStatus):
            self._last_cleanup_status = close_result
            return close_result
        return None

    def _teardown_local(self) -> TelemetryCleanupStatus | None:
        transport = self._transport
        self._transport = None
        self._opened = False
        self._session_token = ""
        self._bound_tunnel = ""
        self._seq = 0
        if transport is not None:
            return self._close_transport_and_record(transport)
        return self._last_cleanup_status

    def __enter__(self) -> TelemetryBridgeSession:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()
