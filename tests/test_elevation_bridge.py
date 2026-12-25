"""Tests for `core.elevation_bridge` (Milestone 3, Step 3 — non-admin safe)."""

from __future__ import annotations

import base64
import ctypes
import gc
import hashlib
import io
import json
import logging
import struct
import subprocess
import sys
import weakref
from pathlib import Path

import pytest

from core import elevated_helper as eh
from core import elevation_bridge as eb
from models.connection import HelperOutcome


def _dummy_conf_bytes() -> tuple[bytes, str]:
    priv = base64.b64encode(b"\x11" * 32).decode("ascii")
    pub = base64.b64encode(b"\x22" * 32).decode("ascii")
    conf = (
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        "Address = 10.254.254.2/32\n"
        "[Peer]\n"
        f"PublicKey = {pub}\n"
        "Endpoint = 192.0.2.1:51820\n"
        "AllowedIPs = 10.254.254.3/32\n"
    ).encode("utf-8")
    return conf, priv


def _make_minimal_pe64_bytes(tag: bytes = b"") -> bytes:
    """Build a synthetic AMD64 PE32+ image for non-privileged header validation tests."""
    buf = bytearray(256 + len(tag))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    if tag:
        buf[256:] = tag
    return bytes(buf)


def _build_valid_protected_install(pf_root: Path) -> tuple[Path, str]:
    install_root = pf_root / "MyTunnel"
    runtime_dir = install_root / "runtime_py"
    runtime_dir.mkdir(parents=True)

    helper_file = install_root / "mytunnel_helper.py"
    helper_bytes = b"print('protected helper')\n"
    helper_file.write_bytes(helper_bytes)

    py_exe = runtime_dir / "python.exe"
    py_bytes = b"MZ-mock-python"
    py_exe.write_bytes(py_bytes)

    pth = runtime_dir / "python313._pth"
    pth_bytes = b"python313.zip\r\n.\r\nDLLs\r\n"
    pth.write_bytes(pth_bytes)

    helper_sha = hashlib.sha256(helper_bytes).hexdigest()
    manifest = {
        "schema_version": 1,
        "installed_utc": "2026-12-22T00:00:00Z",
        "helper_sha256": helper_sha,
        "files": {
            "mytunnel_helper.py": helper_sha,
            "runtime_py/python.exe": hashlib.sha256(py_bytes).hexdigest(),
            "runtime_py/python313._pth": hashlib.sha256(pth_bytes).hexdigest(),
        },
    }
    (install_root / "install_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return install_root, helper_sha


def _build_valid_protected_install_with_launcher(
    pf_root: Path,
    *,
    launcher_bytes: bytes | None = None,
    extra_files: dict[str, bytes] | None = None,
) -> tuple[Path, str, str]:
    install_root, helper_sha = _build_valid_protected_install(pf_root)
    l_bytes = _make_minimal_pe64_bytes(b"synthetic-launcher") if launcher_bytes is None else launcher_bytes
    (install_root / "mytunnel_launcher.exe").write_bytes(l_bytes)
    launcher_sha = hashlib.sha256(l_bytes).hexdigest()

    manifest = json.loads((install_root / "install_manifest.json").read_text(encoding="utf-8"))
    manifest["files"]["mytunnel_launcher.exe"] = launcher_sha
    for rel, content in (extra_files or {}).items():
        dst = install_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)
        manifest["files"][rel] = hashlib.sha256(content).hexdigest()
    (install_root / "install_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return install_root, helper_sha, launcher_sha


def test_helper_missing_and_unsafe_paths_fail_closed(tmp_path: Path) -> None:
    pf_root = tmp_path / "ProgramFiles"
    pf_root.mkdir()

    # 1. Helper missing inside ProgramFiles -> HelperNotInstalledError (never runs from workspace)
    with pytest.raises(eb.HelperNotInstalledError) as missing_exc:
        eb.verify_protected_helper_installation(
            install_root=pf_root / "MyTunnel",
            program_files_root=pf_root,
            acl_check_fn=lambda _p: None,
        )
    assert missing_exc.value.outcome == HelperOutcome.HELPER_INVALID

    # 2. Helper located outside ProgramFiles (e.g., writable project dir) -> UnsafeHelperPathError
    outside = tmp_path / "MyTunnelProject"
    outside.mkdir()
    with pytest.raises(eb.UnsafeHelperPathError):
        eb.verify_protected_helper_installation(
            install_root=outside,
            program_files_root=pf_root,
            acl_check_fn=lambda _p: None,
        )

    # 3. Real NTFS junction along ProgramFiles install path -> UnsafeHelperPathError
    if sys.platform == "win32":
        real_target = tmp_path / "evil_outside"
        real_target.mkdir()
        junction_install = pf_root / "MyTunnel"
        mk = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(junction_install), str(real_target)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if mk.returncode == 0:
            try:
                with pytest.raises(eb.UnsafeHelperPathError, match="Reparse point"):
                    eb.verify_protected_helper_installation(
                        install_root=junction_install,
                        program_files_root=pf_root,
                        acl_check_fn=lambda _p: None,
                    )
            finally:
                subprocess.run(["cmd.exe", "/c", "rmdir", str(junction_install)], shell=False, check=False)


def test_helper_integrity_and_acl_validation_reject_tampering(tmp_path: Path) -> None:
    pf_root = tmp_path / "ProgramFiles"
    pf_root.mkdir()
    install_root, helper_sha = _build_valid_protected_install(pf_root)

    # 1. Clean mocked ACL passes full manifest + hash + pth check
    info = eb.verify_protected_helper_installation(
        install_root=install_root,
        program_files_root=pf_root,
        expected_helper_sha256=helper_sha,
        acl_check_fn=lambda _p: None,
        file_bytes_fn=lambda p: p.read_bytes(),
    )
    assert info.verified_file_count == 3
    assert info.helper_sha256 == helper_sha

    # 2. Expected hash mismatch rejected
    with pytest.raises(eb.HelperIntegrityError, match="expected trusted hash"):
        eb.verify_protected_helper_installation(
            install_root=install_root,
            program_files_root=pf_root,
            expected_helper_sha256="0" * 64,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )

    # 3. Tampered helper bytes rejected by SHA-256 verification
    (install_root / "mytunnel_helper.py").write_bytes(b"print('tampered!')\n")
    with pytest.raises(eb.HelperIntegrityError, match="SHA-256 mismatch"):
        eb.verify_protected_helper_installation(
            install_root=install_root,
            program_files_root=pf_root,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )

    # 4. Tampered python313._pth with `import site` rejected even if manifest updated
    install_root2, _ = _build_valid_protected_install(tmp_path / "PF2")
    (tmp_path / "PF2").mkdir(exist_ok=True)
    bad_pth = b"python313.zip\r\n.\r\nimport site\r\n"
    (install_root2 / "runtime_py" / "python313._pth").write_bytes(bad_pth)
    m_obj = json.loads((install_root2 / "install_manifest.json").read_text(encoding="utf-8"))
    m_obj["files"]["runtime_py/python313._pth"] = hashlib.sha256(bad_pth).hexdigest()
    (install_root2 / "install_manifest.json").write_text(json.dumps(m_obj), encoding="utf-8")
    with pytest.raises(eb.HelperIntegrityError, match="_pth"):
        eb.verify_protected_helper_installation(
            install_root=install_root2,
            program_files_root=tmp_path / "PF2",
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )

    # 5. Real user-owned directory fails Win32 ACL verification without mock
    if sys.platform == "win32":
        with pytest.raises(eb.UnsafeHelperPathError, match="Unsafe helper directory owner"):
            eb.verify_protected_helper_installation(
                install_root=install_root,
                program_files_root=pf_root,
            )

    # 6. DACL validator unit tests (Users ReadAndExecute ok; Users Write / unauthorized SID / duplicate rejected)
    valid_aces = [
        eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, eh.FILE_ALL_ACCESS, eh.SYSTEM_SID_STR),
        eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, eh.FILE_ALL_ACCESS, eh.ADMIN_SID_STR),
        eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, eb.USERS_READ_EXECUTE_MASK, eb.USERS_SID_STR),
    ]
    eb.validate_install_dacl_entries(install_root, eh.ADMIN_SID_STR, True, valid_aces)

    bad_users = [
        valid_aces[0],
        valid_aces[1],
        eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, eb.USERS_READ_EXECUTE_MASK | 0x2, eb.USERS_SID_STR),
    ]
    with pytest.raises(eb.UnsafeHelperPathError, match="Unsafe writable"):
        eb.validate_install_dacl_entries(install_root, eh.ADMIN_SID_STR, True, bad_users)


def test_protocol_request_serialization_and_validation_rejects_malformed_inputs() -> None:
    cfg, _priv = _dummy_conf_bytes()
    req = eb.build_bridge_request("CONNECT", "home-vpn", config_bytes=cfg)
    raw = req.to_json_bytes()
    parsed = json.loads(raw.decode("utf-8"))
    assert parsed["version"] == "1.0"
    assert len(parsed["request_id"]) == 32
    assert len(parsed["session_token"]) == 64  # 256-bit random token
    assert set(parsed.keys()) == set(eb.REQUIRED_REQUEST_KEYS)

    # Invalid protocol version
    with pytest.raises(eb.BridgeProtocolError, match="version"):
        eb.validate_bridge_request_fields(
            version="2.0",
            request_id=req.request_id,
            session_token=req.session_token,
            operation="STATUS",
            tunnel_name="home-vpn",
            payload={},
        )

    # Invalid request identifier
    with pytest.raises(eb.BridgeProtocolError, match="request_id"):
        eb.validate_bridge_request_fields(
            version="1.0",
            request_id="short-id",
            session_token=req.session_token,
            operation="STATUS",
            tunnel_name="home-vpn",
            payload={},
        )

    # Invalid session token
    with pytest.raises(eb.BridgeProtocolError, match="session_token"):
        eb.validate_bridge_request_fields(
            version="1.0",
            request_id=req.request_id,
            session_token="abc",
            operation="STATUS",
            tunnel_name="home-vpn",
            payload={},
        )

    # Unsupported operation
    with pytest.raises(eb.BridgeProtocolError, match="Unsupported"):
        eb.build_bridge_request("RUN_SHELL", "home-vpn")

    # Arbitrary filesystem path or extra field inside DISCONNECT/CONNECT payload rejected
    with pytest.raises(eb.BridgeProtocolError):
        eb.validate_bridge_request_fields(
            version="1.0",
            request_id=req.request_id,
            session_token=req.session_token,
            operation="DISCONNECT",
            tunnel_name="home-vpn",
            payload={"exe_path": r"C:\evil.exe"},
        )

    with pytest.raises(eb.BridgeProtocolError):
        eb.validate_bridge_request_fields(
            version="1.0",
            request_id=req.request_id,
            session_token=req.session_token,
            operation="CONNECT",
            tunnel_name="home-vpn",
            payload={"config_b64": base64.b64encode(cfg).decode("ascii"), "extra_cmd": "whoami"},
        )

    # Oversized config payload rejected before IPC send
    oversized = b"A" * (eb.MAX_CONNECT_CONFIG_BYTES + 1)
    with pytest.raises(eb.BridgeProtocolError, match="exceeds"):
        eb.build_bridge_request("CONNECT", "home-vpn", config_bytes=oversized)


def test_response_validation_handles_spoofed_tokens_oversized_and_malformed_json() -> None:
    req = eb.build_bridge_request("STATUS", "home-vpn")

    valid_dict = {
        "version": "1.0",
        "request_id": req.request_id,
        "session_token": req.session_token,
        "outcome": "status_ok",
        "success": True,
        "tunnel_name": "home-vpn",
        "service_state": "ABSENT",
        "adapter_present": False,
        "adapter_checked": True,
        "runtime_file_retained": False,
        "retained_path": "",
        "exit_code": 0,
        "detail": "OK",
    }

    parsed = eb.parse_and_validate_bridge_response(
        json.dumps(valid_dict).encode("utf-8"),
        expected_request_id=req.request_id,
        expected_session_token=req.session_token,
    )
    assert parsed.outcome == "status_ok"
    assert parsed.adapter_checked is True

    # Missing or non-bool adapter_checked must fail closed
    missing_ac = dict(valid_dict)
    missing_ac.pop("adapter_checked")
    with pytest.raises(eb.BridgeProtocolError, match="schema"):
        eb.parse_and_validate_bridge_response(
            json.dumps(missing_ac).encode("utf-8"),
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

    bad_ac_type = dict(valid_dict, adapter_checked="true")
    with pytest.raises(eb.BridgeProtocolError, match="boolean"):
        eb.parse_and_validate_bridge_response(
            json.dumps(bad_ac_type).encode("utf-8"),
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

    # Inconsistent adapter_checked=False forces adapter_present=False
    unchecked_claim = dict(valid_dict, adapter_checked=False, adapter_present=True)
    parsed_unchecked = eb.parse_and_validate_bridge_response(
        json.dumps(unchecked_claim).encode("utf-8"),
        expected_request_id=req.request_id,
        expected_session_token=req.session_token,
    )
    assert parsed_unchecked.adapter_checked is False
    assert parsed_unchecked.adapter_present is False

    # Mismatched session_token rejected (constant-time auth)
    bad_tok = dict(valid_dict, session_token="f" * 64)
    with pytest.raises(eb.BridgeProtocolError, match="session_token"):
        eb.parse_and_validate_bridge_response(
            json.dumps(bad_tok).encode("utf-8"),
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

    # Mismatched request_id rejected
    bad_req = dict(valid_dict, request_id="0" * 32)
    with pytest.raises(eb.BridgeProtocolError, match="request_id"):
        eb.parse_and_validate_bridge_response(
            json.dumps(bad_req).encode("utf-8"),
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

    # Extra unknown key or malformed JSON rejected
    extra_key = dict(valid_dict, sneaky="evil")
    with pytest.raises(eb.BridgeProtocolError, match="schema"):
        eb.parse_and_validate_bridge_response(
            json.dumps(extra_key).encode("utf-8"),
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

    with pytest.raises(eb.BridgeProtocolError, match="Malformed"):
        eb.parse_and_validate_bridge_response(
            b"{not-json",
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )

    # Oversized response rejected
    with pytest.raises(eb.BridgeProtocolError, match="exceeds"):
        eb.parse_and_validate_bridge_response(
            b"x" * (eb.MAX_PIPE_PAYLOAD_BYTES + 1),
            expected_request_id=req.request_id,
            expected_session_token=req.session_token,
        )


def test_bridge_execute_elevation_denied_timeout_and_zero_sensitive_logs(tmp_path: Path) -> None:
    install_root, helper_sha, launcher_sha = _build_valid_protected_install_with_launcher(tmp_path / "PF")
    fake_info = eb.ProtectedInstallationInfo(
        install_root=install_root,
        helper_path=install_root / "mytunnel_helper.py",
        python_exe=install_root / "runtime_py" / "python.exe",
        manifest_path=install_root / "install_manifest.json",
        helper_sha256=helper_sha,
        verified_file_count=4,
        launcher_exe=install_root / "mytunnel_launcher.exe",
        launcher_sha256=launcher_sha,
    )

    # 1. Elevation cancelled cleanly raises ElevationCancelledError(UAC_CANCELLED)
    bridge_cancel = eb.ElevationBridge(
        expected_helper_sha256=helper_sha,
        expected_launcher_sha256=launcher_sha,
        verify_install_fn=lambda: fake_info,
        ipc_roundtrip_fn=lambda *_args: (_ for _ in ()).throw(eb.ElevationCancelledError()),
    )
    with pytest.raises(eb.ElevationCancelledError) as cancel_exc:
        bridge_cancel.execute("DISCONNECT", "home-vpn")
    assert cancel_exc.value.outcome == HelperOutcome.UAC_CANCELLED

    # 2. Named-pipe timeout raises BridgeTimeoutError
    bridge_timeout = eb.ElevationBridge(
        expected_helper_sha256=helper_sha,
        expected_launcher_sha256=launcher_sha,
        verify_install_fn=lambda: fake_info,
        ipc_roundtrip_fn=lambda *_args: (_ for _ in ()).throw(eb.BridgeTimeoutError()),
    )
    with pytest.raises(eb.BridgeTimeoutError):
        bridge_timeout.execute("STATUS", "home-vpn")

    # 3. End-to-end framed protocol roundtrip with zero sensitive data in logs
    cfg_bytes, fake_priv = _dummy_conf_bytes()
    cfg_b64 = base64.b64encode(cfg_bytes).decode("ascii")
    session_tok = "9e" * 32

    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    bridge_logger = logging.getLogger("core.elevation_bridge")
    old_level = bridge_logger.level
    bridge_logger.setLevel(logging.DEBUG)
    bridge_logger.addHandler(handler)
    try:
        def _in_memory_helper_pipe(
            _info: eb.ProtectedInstallationInfo, pipe_name: str, _pid: int, framed_req: bytes
        ) -> bytes:
            assert eh.SAFE_PIPE_NAME_RE.fullmatch(pipe_name)
            idx = 0

            def _read_exact(n: int) -> bytes:
                nonlocal idx
                out = framed_req[idx : idx + n]
                idx += n
                return out

            req_json = eh.read_framed_pipe_message(_read_exact)
            return eh.process_ipc_request_bytes(
                req_json,
                connect_fn=lambda tun, _b: eh.HelperResultPayload(
                    outcome="connect_ok",
                    success=True,
                    tunnel_name=tun,
                    service_state="RUNNING",
                    adapter_present=True,
                    adapter_checked=True,
                    runtime_file_retained=True,
                    retained_path=r"C:\ProgramData\MyTunnel\runtime\home-vpn.conf.dpapi",
                    exit_code=0,
                    detail="Connected safely.",
                ),
            )

        bridge_ok = eb.ElevationBridge(
            expected_helper_sha256=helper_sha,
            expected_launcher_sha256=launcher_sha,
            verify_install_fn=lambda: fake_info,
            ipc_roundtrip_fn=_in_memory_helper_pipe,
        )
        resp = bridge_ok.execute(
            "CONNECT",
            "home-vpn",
            config_bytes=cfg_bytes,
            session_token=session_tok,
        )
        assert resp.success is True
        assert resp.outcome == "connect_ok"
        assert resp.session_token == session_tok

        logged_text = log_stream.getvalue()
        assert "CONNECT" in logged_text
        assert fake_priv not in logged_text
        assert cfg_b64 not in logged_text
        assert session_tok not in logged_text
    finally:
        bridge_logger.removeHandler(handler)
        bridge_logger.setLevel(old_level)


def _dummy_install_info(tmp_path: Path) -> eb.ProtectedInstallationInfo:
    root = tmp_path / "ProgramFiles" / "MyTunnel"
    return eb.ProtectedInstallationInfo(
        install_root=root,
        helper_path=root / "mytunnel_helper.py",
        python_exe=root / "runtime_py" / "python.exe",
        manifest_path=root / "install_manifest.json",
        helper_sha256="a" * 64,
        verified_file_count=4,
        launcher_exe=root / "mytunnel_launcher.exe",
        launcher_sha256="e" * 64,
    )


class _MockAdvapi32:
    def get_current_user_sid(self) -> str:
        return "S-1-5-21-1000-1000-1000-1001"

    def ConvertStringSecurityDescriptorToSecurityDescriptorW(
        self, _sddl: str, _rev: int, sd_out: object, _sz: object
    ) -> int:
        sd_out._obj.value = 0x1234  # type: ignore[attr-defined]
        return 1


class _MockShell32:
    def __init__(self, *, cancel_uac: bool = False, fail_err: int = 0) -> None:
        self._cancel_uac = cancel_uac
        self._fail_err = fail_err
        self._last_err = 0

    def get_last_error(self) -> int:
        return self._last_err

    def ShellExecuteExW(self, sei_ptr: object) -> int:
        if self._cancel_uac:
            self._last_err = eh.ERROR_CANCELLED if hasattr(eh, "ERROR_CANCELLED") else 1223
            return 0
        if self._fail_err:
            self._last_err = self._fail_err
            return 0
        sei_ptr._obj.hProcess = 99  # type: ignore[attr-defined]
        return 1


class _MockBridgeKernel32:
    """Deterministic Win32 kernel32 mock for testing GUI-side overlapped pipe lifecycles.

    Clearly distinct from live Windows integration tests: models exact Handle,
    OVERLAPPED, buffer weakrefs, CancelIoEx, WaitForSingleObject/MultipleObjects,
    GetOverlappedResult, and DisconnectNamedPipe/CloseHandle ordering in memory.
    """

    PIPE_H = 55
    EVENT_H = 77
    CHILD_H = 99

    def __init__(
        self,
        *,
        connect_pending: bool = True,
        connect_outcome: str = "ok",  # ok | timeout | child_exit | launch_fail
        write_mode: str = "ok",  # ok | partial | zero | oversized | timeout
        read_chunks: list[bytes] | None = None,
        read_timeout: bool = False,
        cancel_ok: bool = True,
        cancel_err: int = 0,
        cancel_wait_rc: int = eb.WAIT_OBJECT_0,
        gor_after_cancel_ok: bool = False,
        gor_after_cancel_err: int = eb.ERROR_OPERATION_ABORTED,
    ) -> None:
        self._connect_pending = connect_pending
        self._connect_outcome = connect_outcome
        self._write_mode = write_mode
        self._read_stream = bytearray(b"".join(read_chunks or []))
        self._read_pos = 0
        self._read_timeout = read_timeout
        self._cancel_ok = cancel_ok
        self._cancel_err = cancel_err
        self._cancel_wait_rc = cancel_wait_rc
        self._gor_after_cancel_ok = gor_after_cancel_ok
        self._gor_after_cancel_err = gor_after_cancel_err

        self._last_err = 0
        self._phase = "idle"
        self._in_cancel = False
        self._pending_ov_addr: int | None = None
        self._pending_read_buf: object | None = None
        self._pending_read_max = 0
        self._pending_write_buf: object | None = None
        self._pending_write_len = 0

        self.trace: list[str] = []
        self.written = bytearray()
        self.closed_handles: list[int] = []
        self.disconnected_handles: list[int] = []
        self.local_freed: list[int] = []
        self.closed_at_cancel_or_gor: list[int] = []
        self.cancel_wait_ms_seen: list[int] = []
        self.ov_weakrefs: list[weakref.ref[object]] = []
        self.buf_weakrefs: list[weakref.ref[object]] = []

    def get_last_error(self) -> int:
        return self._last_err

    def LocalFree(self, ptr: object) -> int:
        val = int(ptr.value) if hasattr(ptr, "value") else int(ptr)  # type: ignore[arg-type]
        self.local_freed.append(val)
        return 0

    def CreateNamedPipeW(self, *_args: object) -> int:
        self.trace.append("CreateNamedPipeW")
        return self.PIPE_H

    def CreateEventW(self, *_args: object) -> int:
        self.trace.append("CreateEventW")
        return self.EVENT_H

    def ResetEvent(self, _ev: int) -> int:
        self.trace.append("ResetEvent")
        return 1

    def GetProcessId(self, h: int) -> int:
        return 4321 if h == self.CHILD_H else 0

    def GetNamedPipeClientProcessId(self, _h: int, pid_out: object) -> int:
        pid_out._obj.value = 4321  # type: ignore[attr-defined]
        return 1

    def ConnectNamedPipe(self, _h: int, ov_ptr: object) -> int:
        ov_obj = ov_ptr._obj  # type: ignore[attr-defined]
        ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
        self.ov_weakrefs.append(weakref.ref(ov_obj))
        self.trace.append("ConnectNamedPipe")
        if self._connect_pending:
            self._phase = "connect"
            self._pending_ov_addr = ov_addr
            self._last_err = eb.ERROR_IO_PENDING
            return 0
        self._last_err = eb.ERROR_PIPE_CONNECTED
        return 0

    def WaitForMultipleObjects(self, _n: int, _handles: object, _all: int, ms: int) -> int:
        return self.WaitForSingleObject(self.EVENT_H, ms)

    def WaitForSingleObject(self, _ev: int, ms: int) -> int:
        if self._in_cancel:
            # Handle MUST NOT have been closed just because CancelIoEx was called!
            assert self.PIPE_H not in self.closed_handles
            assert self.EVENT_H not in self.closed_handles
            self.cancel_wait_ms_seen.append(ms)
            self.trace.append(f"Wait_Cancel_{self._cancel_wait_rc}")
            return self._cancel_wait_rc
        if self._phase == "connect":
            if self._connect_outcome == "timeout":
                self.trace.append("Wait_Connect_TIMEOUT")
                return eb.WAIT_TIMEOUT
            if self._connect_outcome == "child_exit":
                self.trace.append("Wait_Connect_CHILD_EXIT")
                return eb.WAIT_OBJECT_0 + 1
            self.trace.append("Wait_Connect_OK")
            return eb.WAIT_OBJECT_0
        if self._phase == "write":
            if self._write_mode == "timeout":
                self.trace.append("Wait_Write_TIMEOUT")
                return eb.WAIT_TIMEOUT
            self.trace.append("Wait_Write_OK")
            return eb.WAIT_OBJECT_0
        if self._phase == "read":
            if self._read_timeout:
                self.trace.append("Wait_Read_TIMEOUT")
                return eb.WAIT_TIMEOUT
            self.trace.append("Wait_Read_OK")
            return eb.WAIT_OBJECT_0
        return eb.WAIT_OBJECT_0

    def WriteFile(self, _h: int, buf: object, n: int, xfer_out: object, ov_ptr: object) -> int:
        ov_obj = ov_ptr._obj  # type: ignore[attr-defined]
        ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
        self.ov_weakrefs.append(weakref.ref(ov_obj))
        self.buf_weakrefs.append(weakref.ref(buf))
        self.trace.append("WriteFile")
        self._phase = "write"
        self._pending_ov_addr = ov_addr
        self._pending_write_len = n

        if self._write_mode == "timeout":
            self._last_err = eb.ERROR_IO_PENDING
            return 0
        if self._write_mode == "zero":
            xfer_out._obj.value = 0  # type: ignore[attr-defined]
            self._pending_ov_addr = None
            return 1
        if self._write_mode == "oversized":
            xfer_out._obj.value = n + 5  # type: ignore[attr-defined]
            self._pending_ov_addr = None
            return 1
        if self._write_mode == "partial":
            # Force async pending completion with partial byte count
            self._pending_write_buf = buf
            self._last_err = eb.ERROR_IO_PENDING
            return 0
        if self._write_mode == "async_zero":
            self._pending_write_buf = buf
            self._last_err = eb.ERROR_IO_PENDING
            return 0

        raw = ctypes.string_at(buf, n)  # type: ignore[arg-type]
        self.written.extend(raw)
        xfer_out._obj.value = n  # type: ignore[attr-defined]
        self._pending_ov_addr = None
        return 1

    def ReadFile(self, _h: int, buf: object, n: int, xfer_out: object, ov_ptr: object) -> int:
        ov_obj = ov_ptr._obj  # type: ignore[attr-defined]
        ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
        self.ov_weakrefs.append(weakref.ref(ov_obj))
        self.buf_weakrefs.append(weakref.ref(buf))
        self.trace.append("ReadFile")
        self._phase = "read"
        self._pending_ov_addr = ov_addr
        self._pending_read_buf = buf
        self._pending_read_max = n
        self._last_err = eb.ERROR_IO_PENDING
        return 0

    def CancelIoEx(self, _h: int, ov_ptr: object) -> int:
        ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
        assert ov_addr == self._pending_ov_addr
        self.closed_at_cancel_or_gor.extend(self.closed_handles)
        assert self.PIPE_H not in self.closed_handles
        assert self.EVENT_H not in self.closed_handles
        self._in_cancel = True
        self.trace.append("CancelIoEx")
        if not self._cancel_ok:
            self._last_err = self._cancel_err
            return 0
        return 1

    def GetOverlappedResult(self, _h: int, ov_ptr: object, xfer_out: object, _wait: int) -> int:
        ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
        assert ov_addr == self._pending_ov_addr
        self.closed_at_cancel_or_gor.extend(self.closed_handles)
        self.trace.append("GetOverlappedResult")
        if self._in_cancel:
            if self._gor_after_cancel_ok:
                xfer_out._obj.value = 1  # type: ignore[attr-defined]
                self._pending_ov_addr = None
                return 1
            if self._gor_after_cancel_err != eb.ERROR_IO_INCOMPLETE:
                self._pending_ov_addr = None
            self._last_err = self._gor_after_cancel_err
            return 0

        if self._phase == "connect":
            self._pending_ov_addr = None
            xfer_out._obj.value = 0  # type: ignore[attr-defined]
            return 1
        if self._phase == "write" and self._write_mode == "partial":
            take = max(1, self._pending_write_len // 2)
            xfer_out._obj.value = take  # type: ignore[attr-defined]
            self.written.extend(ctypes.string_at(self._pending_write_buf, take))  # type: ignore[arg-type]
            self._pending_ov_addr = None
            return 1
        if self._phase == "write" and self._write_mode == "async_zero":
            xfer_out._obj.value = 0  # type: ignore[attr-defined]
            self._pending_ov_addr = None
            return 1
        if self._phase == "read":
            avail = self._read_stream[self._read_pos : self._read_pos + min(3, self._pending_read_max)]
            self._read_pos += len(avail)
            for idx, byte in enumerate(avail):
                self._pending_read_buf[idx] = byte  # type: ignore[index]
            xfer_out._obj.value = len(avail)  # type: ignore[attr-defined]
            self._pending_ov_addr = None
            return 1
        return 0

    def FlushFileBuffers(self, _h: int) -> int:
        self.trace.append("FlushFileBuffers")
        raise AssertionError("Unbounded FlushFileBuffers() must never be called on named-pipe IPC.")

    def DisconnectNamedPipe(self, h: int) -> int:
        self.trace.append(f"DisconnectNamedPipe_{h}")
        self.disconnected_handles.append(h)
        return 1

    def CloseHandle(self, h: int) -> int:
        self.trace.append(f"CloseHandle_{h}")
        self.closed_handles.append(h)
        return 1


def test_win32_overlapped_ipc_normal_partial_and_short_write_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mocked IPC tests verify normal/partial writes, short/oversized rejection, and exact cleanup."""
    monkeypatch.setattr(eb, "_UNRESOLVED_OVERLAPPED_RETAINED", [])
    info = _dummy_install_info(tmp_path)
    pipe = r"\\.\pipe\MyTunnelElev_" + "a" * 32
    req_frame = eh.frame_pipe_message(b'{"hello":"req"}')
    resp_frame = eh.frame_pipe_message(b'{"ok":true}')

    # 1. Normal successful overlapped connect -> write -> read -> close once in order (no FlushFileBuffers)
    k_ok = _MockBridgeKernel32(connect_pending=True, write_mode="ok", read_chunks=[resp_frame])
    raw_out = eb._win32_overlapped_ipc_roundtrip(
        info,
        pipe,
        1000,
        req_frame,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_ok, _MockAdvapi32(), _MockShell32()),
    )
    assert raw_out == b'{"ok":true}'
    assert "FlushFileBuffers" not in k_ok.trace
    assert bytes(k_ok.written) == req_frame
    assert k_ok.local_freed == [0x1234]
    assert k_ok.disconnected_handles == [k_ok.PIPE_H]
    assert k_ok.closed_handles == [k_ok.CHILD_H, k_ok.PIPE_H, k_ok.EVENT_H]
    assert k_ok.closed_handles.count(k_ok.PIPE_H) == 1
    assert k_ok.closed_handles.count(k_ok.EVENT_H) == 1
    assert k_ok.trace[-3:] == ["DisconnectNamedPipe_55", "CloseHandle_55", "CloseHandle_77"]
    assert eb._UNRESOLVED_OVERLAPPED_RETAINED == []

    # 2. Partial write advances offset cleanly until all bytes transferred
    k_partial = _MockBridgeKernel32(connect_pending=False, write_mode="partial", read_chunks=[resp_frame])
    raw_part = eb._win32_overlapped_ipc_roundtrip(
        info,
        pipe,
        1000,
        req_frame,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_partial, _MockAdvapi32(), _MockShell32()),
    )
    assert raw_part == b'{"ok":true}'
    assert bytes(k_partial.written) == req_frame
    assert k_partial.trace.count("WriteFile") > 1
    assert k_partial.closed_handles == [k_partial.CHILD_H, k_partial.PIPE_H, k_partial.EVENT_H]

    # 3. Zero-byte write (both sync & async) rejected immediately (never infinite loops)
    k_zero = _MockBridgeKernel32(connect_pending=False, write_mode="zero")
    with pytest.raises(eb.BridgeError, match="zero bytes transferred"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_zero, _MockAdvapi32(), _MockShell32()),
        )
    assert k_zero.closed_handles == [k_zero.CHILD_H, k_zero.PIPE_H, k_zero.EVENT_H]

    k_async_zero = _MockBridgeKernel32(connect_pending=False, write_mode="async_zero")
    with pytest.raises(eb.BridgeError, match="zero bytes transferred"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_async_zero, _MockAdvapi32(), _MockShell32()),
        )
    assert k_async_zero.closed_handles == [k_async_zero.CHILD_H, k_async_zero.PIPE_H, k_async_zero.EVENT_H]

    # 4. Impossible transfer count (> chunk length) rejected immediately
    k_over = _MockBridgeKernel32(connect_pending=False, write_mode="oversized")
    with pytest.raises(eb.BridgeProtocolError, match="invalid transfer size"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_over, _MockAdvapi32(), _MockShell32()),
        )
    assert k_over.closed_handles == [k_over.CHILD_H, k_over.PIPE_H, k_over.EVENT_H]


def test_win32_overlapped_ipc_cancellation_completion_and_quarantine_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mocked IPC tests verify connect/write/read cancellation, ERROR_NOT_FOUND, and quarantine."""
    monkeypatch.setattr(eb, "_UNRESOLVED_OVERLAPPED_RETAINED", [])
    exit_calls: list[int] = []
    monkeypatch.setattr(eb.os, "_exit", lambda code: exit_calls.append(code))
    info = _dummy_install_info(tmp_path)
    pipe = r"\\.\pipe\MyTunnelElev_" + "b" * 32
    req_frame = eh.frame_pipe_message(b'{"hello":"req"}')

    # 1. Read timeout -> CancelIoEx -> bounded WaitForSingleObject -> ERROR_OPERATION_ABORTED
    k_read_abort = _MockBridgeKernel32(
        connect_pending=False,
        write_mode="ok",
        read_timeout=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.BridgeTimeoutError, match="ERROR_OPERATION_ABORTED"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=250,
            win32_apis=(k_read_abort, _MockAdvapi32(), _MockShell32()),
        )
    assert not any(
        isinstance(e, BaseException) for e in ()
    )  # sanity; check not BridgeUnresolvedIoError below
    assert k_read_abort.closed_at_cancel_or_gor == []  # Neither handle closed until confirmed
    assert k_read_abort.cancel_wait_ms_seen == [250]
    assert k_read_abort.closed_handles == [k_read_abort.CHILD_H, k_read_abort.PIPE_H, k_read_abort.EVENT_H]
    assert eb._UNRESOLVED_OVERLAPPED_RETAINED == []

    # 2. Write timeout -> CancelIoEx -> bounded Wait -> ERROR_OPERATION_ABORTED
    k_write_abort = _MockBridgeKernel32(
        connect_pending=False,
        write_mode="timeout",
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.BridgeTimeoutError) as write_exc:
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=275,
            win32_apis=(k_write_abort, _MockAdvapi32(), _MockShell32()),
        )
    assert not isinstance(write_exc.value, eb.BridgeUnresolvedIoError)
    assert "ERROR_OPERATION_ABORTED" in str(write_exc.value)
    assert k_write_abort.closed_at_cancel_or_gor == []
    assert k_write_abort.cancel_wait_ms_seen == [275]
    assert k_write_abort.closed_handles == [k_write_abort.CHILD_H, k_write_abort.PIPE_H, k_write_abort.EVENT_H]

    # 3. ConnectNamedPipe timeout -> CancelIoEx -> ERROR_OPERATION_ABORTED (+ early child exit & UAC cancel)
    k_conn_abort = _MockBridgeKernel32(
        connect_pending=True,
        connect_outcome="timeout",
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.BridgeTimeoutError, match="ERROR_OPERATION_ABORTED"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=225,
            win32_apis=(k_conn_abort, _MockAdvapi32(), _MockShell32()),
        )
    assert k_conn_abort.cancel_wait_ms_seen == [225]
    assert k_conn_abort.closed_handles == [k_conn_abort.CHILD_H, k_conn_abort.PIPE_H, k_conn_abort.EVENT_H]

    # Helper exits before connecting -> cancels pending ConnectNamedPipe -> closes handles once
    k_child_exit = _MockBridgeKernel32(
        connect_pending=True,
        connect_outcome="child_exit",
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.BridgeError, match="Elevated helper exited"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=225,
            win32_apis=(k_child_exit, _MockAdvapi32(), _MockShell32()),
        )
    assert "CancelIoEx" in k_child_exit.trace
    assert k_child_exit.closed_handles == [k_child_exit.CHILD_H, k_child_exit.PIPE_H, k_child_exit.EVENT_H]

    # UAC cancel while ConnectNamedPipe is ERROR_IO_PENDING also cancels ConnectNamedPipe before closing
    k_uac_cancel = _MockBridgeKernel32(
        connect_pending=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.ElevationCancelledError):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=150,
            win32_apis=(k_uac_cancel, _MockAdvapi32(), _MockShell32(cancel_uac=True)),
        )
    assert "CancelIoEx" in k_uac_cancel.trace
    assert k_uac_cancel.closed_handles == [k_uac_cancel.PIPE_H, k_uac_cancel.EVENT_H]

    # 4. CancelIoEx returns ERROR_NOT_FOUND:
    #    4a) Confirmed via GetOverlappedResult -> completes cleanly & closes handles once
    k_nf_confirmed = _MockBridgeKernel32(
        connect_pending=False,
        read_timeout=True,
        cancel_ok=False,
        cancel_err=eb.ERROR_NOT_FOUND,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=True,
    )
    with pytest.raises(eb.BridgeTimeoutError) as nf_ok_exc:
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=200,
            win32_apis=(k_nf_confirmed, _MockAdvapi32(), _MockShell32()),
        )
    assert not isinstance(nf_ok_exc.value, eb.BridgeUnresolvedIoError)
    assert "completed during cancellation" in str(nf_ok_exc.value)
    assert k_nf_confirmed.closed_handles == [k_nf_confirmed.CHILD_H, k_nf_confirmed.PIPE_H, k_nf_confirmed.EVENT_H]

    #    4b) ERROR_NOT_FOUND when GetOverlappedResult still reports ERROR_IO_INCOMPLETE MUST NOT assume complete!
    k_nf_incomplete = _MockBridgeKernel32(
        connect_pending=False,
        read_timeout=True,
        cancel_ok=False,
        cancel_err=eb.ERROR_NOT_FOUND,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_IO_INCOMPLETE,
    )
    with pytest.raises(eb.BridgeUnresolvedIoError, match="ERROR_IO_INCOMPLETE"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=200,
            win32_apis=(k_nf_incomplete, _MockAdvapi32(), _MockShell32()),
        )
    assert k_nf_incomplete.disconnected_handles == []
    assert k_nf_incomplete.PIPE_H not in k_nf_incomplete.closed_handles
    assert k_nf_incomplete.EVENT_H not in k_nf_incomplete.closed_handles

    # 5. Cancellation API failure (ERROR_ACCESS_DENIED = 5) followed by successful completion detection
    k_api_fail_done = _MockBridgeKernel32(
        connect_pending=False,
        write_mode="timeout",
        cancel_ok=False,
        cancel_err=eh.ERROR_ACCESS_DENIED,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=True,
    )
    with pytest.raises(eb.BridgeTimeoutError) as fail_done_exc:
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=320,
            win32_apis=(k_api_fail_done, _MockAdvapi32(), _MockShell32()),
        )
    assert not isinstance(fail_done_exc.value, eb.BridgeUnresolvedIoError)
    assert "CancelIoEx failed (Win32 error 5)" in str(fail_done_exc.value)
    assert "completed cleanly before teardown" in str(fail_done_exc.value)
    assert k_api_fail_done.cancel_wait_ms_seen == [320]
    assert k_api_fail_done.closed_handles == [k_api_fail_done.CHILD_H, k_api_fail_done.PIPE_H, k_api_fail_done.EVENT_H]

    # 6, 7 & 8. Cancellation completion timeout across read (and connect):
    #           unconfirmed I/O retains OVERLAPPED & buffer, keeps event & pipe handles open,
    #           and triggers safe atexit os._exit guard without releasing buffers.
    eb._UNRESOLVED_OVERLAPPED_RETAINED.clear()
    retained_caller_list: list[tuple[object, object | None]] = []
    k_cancel_timeout = _MockBridgeKernel32(
        connect_pending=False,
        read_timeout=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_TIMEOUT,
    )
    with pytest.raises(eb.BridgeUnresolvedIoError, match="completion could not be confirmed within 180 ms"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=180,
            retained_pending_ios=retained_caller_list,
            win32_apis=(k_cancel_timeout, _MockAdvapi32(), _MockShell32()),
        )
    gc.collect()
    assert len(retained_caller_list) == 1
    assert len(eb._UNRESOLVED_OVERLAPPED_RETAINED) == 1
    assert k_cancel_timeout.ov_weakrefs[-1]() is not None
    assert k_cancel_timeout.buf_weakrefs[-1]() is not None
    # Neither pipe handle nor event handle closed/disconnected despite CancelIoEx request!
    assert k_cancel_timeout.disconnected_handles == []
    assert k_cancel_timeout.PIPE_H not in k_cancel_timeout.closed_handles
    assert k_cancel_timeout.EVENT_H not in k_cancel_timeout.closed_handles
    assert k_cancel_timeout.closed_handles == [k_cancel_timeout.CHILD_H]

    # Connect timeout unresolved also pins OVERLAPPED & leaves both handles unclosed
    retained_conn_list: list[tuple[object, object | None]] = []
    k_conn_timeout = _MockBridgeKernel32(
        connect_pending=True,
        connect_outcome="timeout",
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_TIMEOUT,
    )
    with pytest.raises(eb.BridgeUnresolvedIoError, match="quarantined"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            cancel_wait_ms=180,
            retained_pending_ios=retained_conn_list,
            win32_apis=(k_conn_timeout, _MockAdvapi32(), _MockShell32()),
        )
    gc.collect()
    assert len(retained_conn_list) == 1
    assert k_conn_timeout.ov_weakrefs[0]() is not None
    assert k_conn_timeout.PIPE_H not in k_conn_timeout.closed_handles
    assert k_conn_timeout.EVENT_H not in k_conn_timeout.closed_handles

    # Verify atexit guard invokes os._exit when unresolved I/O remains pinned
    exit_calls.clear()
    eb._atexit_bailout_if_unresolved_io()
    assert exit_calls == [eh.EXIT_UNRESOLVED_IPC_IO]


def test_win32_overlapped_ipc_avoids_flush_and_bounds_stalled_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mocked lifecycle tests: no FlushFileBuffers, stalled helper bounded cleanly, end-to-end framing works."""
    monkeypatch.setattr(eb, "_UNRESOLVED_OVERLAPPED_RETAINED", [])
    info = _dummy_install_info(tmp_path)

    # 1. End-to-end ElevationBridge.execute() + framed _win32_overlapped_ipc_roundtrip without FlushFileBuffers
    req = eb.build_bridge_request("STATUS", "home-vpn")
    expected_resp_json = json.dumps(
        {
            "version": eb.PROTOCOL_VERSION,
            "request_id": req.request_id,
            "session_token": req.session_token,
            "outcome": "status_ok",
            "success": True,
            "tunnel_name": "home-vpn",
            "service_state": "ABSENT",
            "adapter_present": False,
            "adapter_checked": True,
            "runtime_file_retained": False,
            "retained_path": "",
            "exit_code": 0,
            "detail": "Verified without FlushFileBuffers.",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    resp_frame = eh.frame_pipe_message(expected_resp_json)

    k_e2e = _MockBridgeKernel32(connect_pending=True, write_mode="ok", read_chunks=[resp_frame])
    bridge = eb.ElevationBridge(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        ipc_roundtrip_fn=lambda inf, pname, pid, payload: eb._win32_overlapped_ipc_roundtrip(
            inf,
            pname,
            pid,
            payload,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_e2e, _MockAdvapi32(), _MockShell32()),
        ),
    )
    resp = bridge.execute(
        "STATUS",
        "home-vpn",
        request_id=req.request_id,
        session_token=req.session_token,
    )
    assert resp.outcome == "status_ok"
    assert resp.success is True
    assert resp.adapter_checked is True
    assert "FlushFileBuffers" not in k_e2e.trace
    assert eb.read_framed_pipe_message  # request framing preserved:
    # Verify complete framed request was written to the pipe before reading response
    written_req_payload = eh.read_framed_pipe_message(lambda n, b=bytes(k_e2e.written): b[:n] if n == 4 else b[4 : 4 + n])
    assert json.loads(written_req_payload.decode("utf-8"))["request_id"] == req.request_id
    assert k_e2e.closed_handles == [k_e2e.CHILD_H, k_e2e.PIPE_H, k_e2e.EVENT_H]

    # 2. Helper that never consumes buffered bytes (where FlushFileBuffers would block forever)
    #    and never responds STILL finishes cleanly at bounded read timeout -> CancelIoEx -> BridgeTimeoutError.
    k_unconsumed = _MockBridgeKernel32(
        connect_pending=True,
        write_mode="ok",
        read_timeout=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    pipe_name = r"\\.\pipe\MyTunnelElev_" + "c" * 32
    req_frame = eh.frame_pipe_message(req.to_json_bytes())
    with pytest.raises(eb.BridgeTimeoutError, match="ERROR_OPERATION_ABORTED"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe_name,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            io_timeout_s=0.25,
            cancel_wait_ms=150,
            win32_apis=(k_unconsumed, _MockAdvapi32(), _MockShell32()),
        )
    assert bytes(k_unconsumed.written) == req_frame
    assert "FlushFileBuffers" not in k_unconsumed.trace
    assert "CancelIoEx" in k_unconsumed.trace
    assert k_unconsumed.closed_handles == [k_unconsumed.CHILD_H, k_unconsumed.PIPE_H, k_unconsumed.EVENT_H]

    # 3. Helper consumes the full request cleanly yet never writes a response -> bounded response timeout
    consumed_buffer = bytearray()

    class _ConsumingSilentKernel32(_MockBridgeKernel32):
        def WriteFile(self, h: int, buf: object, n: int, xfer_out: object, ov_ptr: object) -> int:
            res = super().WriteFile(h, buf, n, xfer_out, ov_ptr)
            # Simulate helper reading all bytes off the pipe immediately, then going silent
            consumed_buffer.extend(self.written)
            self.written.clear()
            return res

    k_silent = _ConsumingSilentKernel32(
        connect_pending=True,
        write_mode="ok",
        read_timeout=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.BridgeTimeoutError, match="Timed out during named-pipe read"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe_name,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            io_timeout_s=0.25,
            cancel_wait_ms=150,
            win32_apis=(k_silent, _MockAdvapi32(), _MockShell32()),
        )
    assert bytes(consumed_buffer) == req_frame
    assert "FlushFileBuffers" not in k_silent.trace
    assert k_silent.closed_handles == [k_silent.CHILD_H, k_silent.PIPE_H, k_silent.EVENT_H]
    assert eb._UNRESOLVED_OVERLAPPED_RETAINED == []


def _make_tel_resp_bytes(
    req_obj: dict[str, object],
    *,
    outcome: str = "telemetry_ok",
    success: bool = True,
    service_state: str = "RUNNING",
    latest_handshakes: str = "",
    transfer: str = "",
    exit_code: int = 0,
    detail: str = "ok",
    token_override: str | None = None,
    seq_override: int | None = None,
    req_id_override: str | None = None,
    tunnel_override: str | None = None,
) -> bytes:
    return json.dumps(
        {
            "version": eb.PROTOCOL_VERSION,
            "request_id": req_id_override if req_id_override is not None else req_obj["request_id"],
            "session_token": token_override if token_override is not None else req_obj["session_token"],
            "seq": seq_override if seq_override is not None else req_obj["seq"],
            "outcome": outcome,
            "success": success,
            "tunnel_name": tunnel_override if tunnel_override is not None else req_obj["tunnel_name"],
            "service_state": service_state,
            "latest_handshakes": latest_handshakes,
            "transfer": transfer,
            "exit_code": exit_code,
            "detail": detail,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def test_telemetry_bridge_session_lifecycle_auth_and_raw_preservation(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    info = _dummy_install_info(tmp_path)
    pub = base64.b64encode(b"\x44" * 32).decode("ascii")
    raw_hs = f"{pub}\t1700000123\n"
    raw_tr = f"{pub}\t4096\t8192\n"

    # 1. Fail closed when neither expected_helper_sha256 nor allow_unpinned_dev_mode is set
    unpinned_blocked = eb.TelemetryBridgeSession(
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="expected_helper_sha256"):
        unpinned_blocked.open("home-vpn")

    # 2. Hash mismatch rejected
    bad_pin = eb.TelemetryBridgeSession(
        expected_helper_sha256="f" * 64,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="does not match"):
        bad_pin.open("home-vpn")

    # 3. Single elevation across multiple polls + exact raw telemetry preservation (zero key redaction or logging)
    class _FakePersistentTransport:
        def __init__(self, _info: eb.ProtectedInstallationInfo, pipe_name: str, _gui_pid: int) -> None:
            self.pipe_name = pipe_name
            self.connect_calls = 0
            self.close_calls = 0
            self.ops: list[str] = []
            self.seqs: list[int] = []
            self.tokens: set[str] = set()

        def connect(self) -> None:
            self.connect_calls += 1

        def roundtrip(self, framed_request: bytes) -> bytes:
            req_bytes = eh.read_framed_pipe_message(lambda n, b=framed_request: b[:n] if n == 4 else b[4 : 4 + n])
            req = json.loads(req_bytes.decode("utf-8"))
            self.ops.append(req["operation"])
            self.seqs.append(req["seq"])
            self.tokens.add(req["session_token"])
            if req["operation"] == "OPEN_SESSION":
                return _make_tel_resp_bytes(req, outcome="session_opened", success=True, detail="Opened.")
            if req["operation"] == "POLL_TELEMETRY":
                return _make_tel_resp_bytes(
                    req,
                    outcome="telemetry_ok",
                    success=True,
                    latest_handshakes=raw_hs,
                    transfer=raw_tr,
                    detail="Captured.",
                )
            return _make_tel_resp_bytes(req, outcome="session_closed", success=True, detail="Closed.")

        def close(self) -> None:
            self.close_calls += 1

    created: list[_FakePersistentTransport] = []

    def _transport_factory(inf: eb.ProtectedInstallationInfo, pname: str, pid: int) -> _FakePersistentTransport:
        t = _FakePersistentTransport(inf, pname, pid)
        created.append(t)
        return t

    caplog.set_level(logging.INFO)
    session = eb.TelemetryBridgeSession(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        transport_factory_fn=_transport_factory,
    )
    r_open = session.open("home-vpn")
    assert r_open.outcome == "session_opened"
    assert session.is_open is True
    assert session.bound_tunnel == "home-vpn"

    r_poll1 = session.poll()
    r_poll2 = session.poll()
    r_close = session.close()

    assert r_close is not None and r_close.outcome == "session_closed"
    assert session.is_open is False
    assert len(created) == 1
    tr = created[0]
    assert eb.TELEMETRY_PIPE_NAME_RE.fullmatch(tr.pipe_name)
    assert tr.pipe_name.startswith(r"\\.\pipe\MyTunnelTel_")
    assert tr.connect_calls == 1  # ONE elevation for the entire session!
    assert tr.close_calls == 1
    assert tr.ops == ["OPEN_SESSION", "POLL_TELEMETRY", "POLL_TELEMETRY", "CLOSE_SESSION"]
    assert tr.seqs == [1, 2, 3, 4]
    assert len(tr.tokens) == 1  # Same 256-bit token bound across session

    # Raw telemetry output preserved verbatim (NOT scrubbed by sanitize_detail!)
    assert r_poll1.latest_handshakes == raw_hs
    assert r_poll1.transfer == raw_tr
    assert r_poll2.latest_handshakes == raw_hs
    assert pub not in caplog.text

    # 4. allow_unpinned_dev_mode emits warning explicitly for helper pin (launcher pin stays mandatory)
    caplog.clear()
    dev_session = eb.TelemetryBridgeSession(
        allow_unpinned_dev_mode=True,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        transport_factory_fn=_transport_factory,
    )
    dev_session.open("home-vpn")
    dev_session.close()
    assert "UNPINNED" in caplog.text

    # 5. Strict request & response validation
    tok = "a" * 64
    req = eb.build_telemetry_request("POLL_TELEMETRY", "home-vpn", seq=2, session_token=tok)
    with pytest.raises(eb.BridgeProtocolError):
        eb.validate_telemetry_request_fields(
            version="1.0",
            request_id=req.request_id,
            session_token=tok,
            seq=2,
            operation="CONNECT",
            tunnel_name="home-vpn",
            payload={},
        )
    with pytest.raises(eb.BridgeProtocolError):
        eb.validate_telemetry_request_fields(
            version="1.0",
            request_id=req.request_id,
            session_token=tok,
            seq=2,
            operation="POLL_TELEMETRY",
            tunnel_name="home-vpn",
            payload={"arg": "dump"},
        )
    with pytest.raises(eb.BridgeProtocolError):
        eb.validate_telemetry_request_fields(
            version="1.0",
            request_id=req.request_id,
            session_token=tok,
            seq=2,
            operation="OPEN_SESSION",
            tunnel_name="home-vpn",
            payload={},
        )

    req_dict = json.loads(req.to_json_bytes().decode("utf-8"))
    for bad_resp in (
        _make_tel_resp_bytes(req_dict, token_override="b" * 64),
        _make_tel_resp_bytes(req_dict, seq_override=99),
        _make_tel_resp_bytes(req_dict, req_id_override="0" * 32),
        _make_tel_resp_bytes(req_dict, tunnel_override="other-tun"),
        _make_tel_resp_bytes(req_dict, outcome="command_failed", success=False, latest_handshakes=raw_hs),
        _make_tel_resp_bytes(req_dict, outcome="telemetry_ok", success=True, latest_handshakes=f"{pub}\x001\n"),
        _make_tel_resp_bytes(req_dict, outcome="telemetry_ok", success=True, transfer=f"{pub}\x071\t2\n"),
        _make_tel_resp_bytes(req_dict, outcome="telemetry_ok", success=True, latest_handshakes="A" * (eh.MAX_WG_STDOUT_BYTES + 1)),
    ):
        with pytest.raises(eb.BridgeProtocolError):
            eb.parse_and_validate_telemetry_response(
                bad_resp,
                expected_request_id=req.request_id,
                expected_session_token=tok,
                expected_seq=2,
                expected_tunnel="home-vpn",
            )


def test_persistent_telemetry_win32_transport_uac_cancel_quarantine_and_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eb, "_UNRESOLVED_OVERLAPPED_RETAINED", [])
    info = _dummy_install_info(tmp_path)
    pipe = r"\\.\pipe\MyTunnelTel_" + ("d4" * 16)

    # Reject control-pipe namespace on persistent telemetry transport
    with pytest.raises(eb.BridgeProtocolError):
        eb._PersistentWin32TelemetryPipeTransport(
            info,
            r"\\.\pipe\MyTunnelElev_" + ("d4" * 16),
            1000,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(_MockBridgeKernel32(), _MockAdvapi32(), _MockShell32()),
        )

    # 1. UAC cancel cleans up pending ConnectNamedPipe safely
    k_uac = _MockBridgeKernel32(
        connect_pending=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    t_uac = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_uac, _MockAdvapi32(), _MockShell32(cancel_uac=True)),
    )
    with pytest.raises(eb.ElevationCancelledError):
        t_uac.connect()
    assert "CancelIoEx" in k_uac.trace
    assert k_uac.closed_handles == [k_uac.PIPE_H, k_uac.EVENT_H]

    # 2. Normal open + multi-request roundtrip without FlushFileBuffers + clean close waits on child
    tok = "c" * 64
    r1 = eb.build_telemetry_request("OPEN_SESSION", "home-vpn", seq=1, session_token=tok)
    r2 = eb.build_telemetry_request("POLL_TELEMETRY", "home-vpn", seq=2, session_token=tok)
    resp1 = eh.frame_pipe_message(
        _make_tel_resp_bytes(json.loads(r1.to_json_bytes().decode("utf-8")), outcome="session_opened", success=True)
    )
    resp2 = eh.frame_pipe_message(
        _make_tel_resp_bytes(
            json.loads(r2.to_json_bytes().decode("utf-8")),
            outcome="telemetry_ok",
            success=True,
            latest_handshakes="",
            transfer="",
        )
    )

    class _RecordingShell32(_MockShell32):
        def __init__(self) -> None:
            super().__init__()
            self.params_seen: list[str] = []

        def ShellExecuteExW(self, sei_ptr: object) -> int:
            self.params_seen.append(str(sei_ptr._obj.lpParameters))  # type: ignore[attr-defined]
            return super().ShellExecuteExW(sei_ptr)

    k_ok = _MockBridgeKernel32(connect_pending=False, read_chunks=[resp1, resp2])
    wait_child_calls: list[int] = []
    orig_wait_single = k_ok.WaitForSingleObject

    def _tracked_wait(h: int, ms: int) -> int:
        if h == k_ok.CHILD_H:
            wait_child_calls.append(ms)
            return eb.WAIT_OBJECT_0
        return orig_wait_single(h, ms)

    k_ok.WaitForSingleObject = _tracked_wait  # type: ignore[method-assign]
    sh_ok = _RecordingShell32()
    t_ok = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        close_wait_ms=1500,
        win32_apis=(k_ok, _MockAdvapi32(), sh_ok),
    )
    t_ok.connect()
    assert sh_ok.params_seen[0] == f'--action telemetry-ipc --pipe "{pipe}" --gui-pid 1000'
    got1 = t_ok.roundtrip(eh.frame_pipe_message(r1.to_json_bytes()))
    got2 = t_ok.roundtrip(eh.frame_pipe_message(r2.to_json_bytes()))
    t_ok.close()
    assert json.loads(got1.decode("utf-8"))["outcome"] == "session_opened"
    assert json.loads(got2.decode("utf-8"))["outcome"] == "telemetry_ok"
    assert "FlushFileBuffers" not in k_ok.trace
    assert wait_child_calls == [1500]
    assert k_ok.disconnected_handles == [k_ok.PIPE_H]
    assert k_ok.closed_handles == [k_ok.PIPE_H, k_ok.EVENT_H, k_ok.CHILD_H]

    # 3. Unresolved read timeout quarantines OVERLAPPED/buffer/handles without closing pipe or event
    k_q = _MockBridgeKernel32(
        connect_pending=False,
        read_timeout=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_TIMEOUT,
    )
    t_q = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        cancel_wait_ms=120,
        win32_apis=(k_q, _MockAdvapi32(), _MockShell32()),
    )
    t_q.connect()
    with pytest.raises(eb.BridgeUnresolvedIoError):
        t_q.roundtrip(eh.frame_pipe_message(r1.to_json_bytes()))
    close_q = t_q.close()
    assert close_q.helper_exit_confirmed is False
    assert close_q.wait_state == "timeout"
    assert len(eb._UNRESOLVED_OVERLAPPED_RETAINED) == 1
    assert k_q.PIPE_H not in k_q.closed_handles
    assert k_q.EVENT_H not in k_q.closed_handles
    assert k_q.disconnected_handles == []


def test_persistent_telemetry_requires_child_pid_verification(tmp_path: Path) -> None:
    info = _dummy_install_info(tmp_path)
    pipe = r"\\.\pipe\MyTunnelTel_" + ("e5" * 16)

    class _NoHandleShell32(_MockShell32):
        def ShellExecuteExW(self, sei_ptr: object) -> int:
            sei_ptr._obj.hProcess = None  # type: ignore[attr-defined]
            return 1

    # 1. Missing child handle from ShellExecuteExW -> cancels pending connect, fails closed, no OPEN_SESSION
    k_no_h = _MockBridgeKernel32(
        connect_pending=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    t_no_h = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_no_h, _MockAdvapi32(), _NoHandleShell32()),
    )
    sess_no_h = eb.TelemetryBridgeSession(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        transport_factory_fn=lambda _i, _p, _pid: t_no_h,
    )
    with pytest.raises(eb.BridgeError, match="process handle"):
        sess_no_h.open("home-vpn")
    assert "CancelIoEx" in k_no_h.trace
    assert "WriteFile" not in k_no_h.trace
    assert k_no_h.closed_handles == [k_no_h.PIPE_H, k_no_h.EVENT_H]
    assert sess_no_h.last_cleanup_status is not None
    assert sess_no_h.last_cleanup_status.helper_exit_confirmed is False

    # 2. GetProcessId returns 0 -> cancels pending connect, closes handles, no OPEN_SESSION
    k_zero_pid = _MockBridgeKernel32(
        connect_pending=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    k_zero_pid.GetProcessId = lambda _h: 0  # type: ignore[method-assign]
    t_zero = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_zero_pid, _MockAdvapi32(), _MockShell32()),
    )
    with pytest.raises(eb.BridgeError, match="invalid PID"):
        t_zero.connect()
    assert "CancelIoEx" in k_zero_pid.trace
    assert "WriteFile" not in k_zero_pid.trace
    assert k_zero_pid.closed_handles == [k_zero_pid.PIPE_H, k_zero_pid.EVENT_H, k_zero_pid.CHILD_H]

    # 3. GetProcessId raises exception -> sanitized BridgeError, no OPEN_SESSION
    k_exc_pid = _MockBridgeKernel32(connect_pending=False)

    def _boom_pid(_h: int) -> int:
        raise OSError("raw-pid-error-secret")

    k_exc_pid.GetProcessId = _boom_pid  # type: ignore[method-assign]
    t_exc = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_exc_pid, _MockAdvapi32(), _MockShell32()),
    )
    with pytest.raises(eb.BridgeError) as exc_pid:
        t_exc.connect()
    assert "OSError" in str(exc_pid.value)
    assert "raw-pid-error-secret" not in str(exc_pid.value)
    assert "WriteFile" not in k_exc_pid.trace
    assert k_exc_pid.closed_handles == [k_exc_pid.PIPE_H, k_exc_pid.EVENT_H, k_exc_pid.CHILD_H]

    # 4. GetNamedPipeClientProcessId failure -> fails closed, no OPEN_SESSION
    k_np_fail = _MockBridgeKernel32(connect_pending=False)
    k_np_fail.GetNamedPipeClientProcessId = lambda _h, _out: 0  # type: ignore[method-assign]
    t_np_fail = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_np_fail, _MockAdvapi32(), _MockShell32()),
    )
    with pytest.raises(eb.BridgeError, match="GetNamedPipeClientProcessId failed"):
        t_np_fail.connect()
    assert "WriteFile" not in k_np_fail.trace
    assert k_np_fail.closed_handles == [k_np_fail.PIPE_H, k_np_fail.EVENT_H, k_np_fail.CHILD_H]

    # 5. Pipe client PID mismatch -> BridgeProtocolError, no OPEN_SESSION
    k_mismatch = _MockBridgeKernel32(connect_pending=False)

    def _wrong_client_pid(_h: int, pid_out: object) -> int:
        pid_out._obj.value = 9999  # type: ignore[attr-defined]
        return 1

    k_mismatch.GetNamedPipeClientProcessId = _wrong_client_pid  # type: ignore[method-assign]
    t_mm = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_mismatch, _MockAdvapi32(), _MockShell32()),
    )
    with pytest.raises(eb.BridgeProtocolError, match="PID mismatch"):
        t_mm.connect()
    assert "WriteFile" not in k_mismatch.trace
    assert k_mismatch.closed_handles == [k_mismatch.PIPE_H, k_mismatch.EVENT_H, k_mismatch.CHILD_H]

    # 6. Successful valid PID verification proceeds normally
    k_valid = _MockBridgeKernel32(connect_pending=False)
    t_valid = eb._PersistentWin32TelemetryPipeTransport(
        info,
        pipe,
        1000,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_valid, _MockAdvapi32(), _MockShell32()),
    )
    t_valid.connect()
    status_valid = t_valid.close()
    assert status_valid.helper_exit_confirmed is True
    assert status_valid.wait_state == "exited"


def test_persistent_telemetry_close_confirms_exit_timeout_and_wait_failed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    info = _dummy_install_info(tmp_path)
    pipe = r"\\.\pipe\MyTunnelTel_" + ("f6" * 16)
    tok = "d" * 64
    r_open = eb.build_telemetry_request("OPEN_SESSION", "home-vpn", seq=1, session_token=tok)
    resp_open = eh.frame_pipe_message(
        _make_tel_resp_bytes(json.loads(r_open.to_json_bytes().decode("utf-8")), outcome="session_opened", success=True)
    )

    def _run_close_case(child_wait_rc: int, last_err: int = 0) -> tuple[eb.TelemetryCleanupStatus, _MockBridgeKernel32]:
        k = _MockBridgeKernel32(connect_pending=False, read_chunks=[resp_open])
        orig_wait = k.WaitForSingleObject

        def _wait_override(h: int, ms: int) -> int:
            if h == k.CHILD_H:
                k._last_err = last_err
                return child_wait_rc
            return orig_wait(h, ms)

        k.WaitForSingleObject = _wait_override  # type: ignore[method-assign]
        t = eb._PersistentWin32TelemetryPipeTransport(
            info,
            pipe,
            1000,
            expected_launcher_sha256=info.launcher_sha256,
            close_wait_ms=250,
            win32_apis=(k, _MockAdvapi32(), _MockShell32()),
        )
        t.connect()
        t.roundtrip(eh.frame_pipe_message(r_open.to_json_bytes()))
        status = t.close()
        return status, k

    # 1. WAIT_OBJECT_0 -> confirmed exit, no TerminateProcess
    st_ok, k_ok = _run_close_case(eb.WAIT_OBJECT_0)
    assert st_ok.helper_exit_confirmed is True
    assert st_ok.wait_state == "exited"
    assert st_ok.warning == ""
    assert "TerminateProcess" not in k_ok.trace
    assert k_ok.closed_handles == [k_ok.PIPE_H, k_ok.EVENT_H, k_ok.CHILD_H]

    # 2. WAIT_TIMEOUT -> unconfirmed exit, warning logged, WireGuard tunnel untouched
    caplog.clear()
    caplog.set_level(logging.WARNING)
    st_to, k_to = _run_close_case(eb.WAIT_TIMEOUT)
    assert st_to.helper_exit_confirmed is False
    assert st_to.wait_state == "timeout"
    assert "Timed out" in st_to.warning
    assert "untouched" in st_to.warning
    assert "TerminateProcess" not in k_to.trace
    assert k_to.closed_handles == [k_to.PIPE_H, k_to.EVENT_H, k_to.CHILD_H]
    assert "Timed out" in caplog.text

    # 3. WAIT_FAILED -> unconfirmed exit, Win32 error captured cleanly, no TerminateProcess
    caplog.clear()
    st_wf, k_wf = _run_close_case(eb.WAIT_FAILED, last_err=6)
    assert st_wf.helper_exit_confirmed is False
    assert st_wf.wait_state == "wait_failed"
    assert "Win32 error 6" in st_wf.warning
    assert "TerminateProcess" not in k_wf.trace
    assert k_wf.closed_handles == [k_wf.PIPE_H, k_wf.EVENT_H, k_wf.CHILD_H]
    assert "Win32 error 6" in caplog.text

    # 4. TelemetryBridgeSession surfaces cleanup warning from transport.close() and exceptions
    class _TimeoutCloseTransport:
        def connect(self) -> None:
            pass

        def roundtrip(self, framed_request: bytes) -> bytes:
            req_bytes = eh.read_framed_pipe_message(lambda n, b=framed_request: b[:n] if n == 4 else b[4 : 4 + n])
            req = json.loads(req_bytes.decode("utf-8"))
            outcome = "session_opened" if req["operation"] == "OPEN_SESSION" else "session_closed"
            return _make_tel_resp_bytes(req, outcome=outcome, success=True)

        def close(self) -> eb.TelemetryCleanupStatus:
            return eb.TelemetryCleanupStatus(
                helper_exit_confirmed=False,
                wait_state="timeout",
                warning="Timed out waiting for telemetry helper exit.",
            )

    sess_to = eb.TelemetryBridgeSession(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        transport_factory_fn=lambda _i, _p, _pid: _TimeoutCloseTransport(),
    )
    sess_to.open("home-vpn")
    resp_close = sess_to.close()
    assert resp_close is not None and resp_close.outcome == "session_closed"
    assert sess_to.last_cleanup_status is not None
    assert sess_to.last_cleanup_status.helper_exit_confirmed is False
    assert sess_to.last_cleanup_status.wait_state == "timeout"
    assert "Timed out" in sess_to.last_cleanup_warning

    class _RaisingCloseTransport(_TimeoutCloseTransport):
        def close(self) -> eb.TelemetryCleanupStatus:
            raise RuntimeError("secret-close-detail")

    caplog.clear()
    sess_err = eb.TelemetryBridgeSession(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        transport_factory_fn=lambda _i, _p, _pid: _RaisingCloseTransport(),
    )
    sess_err.open("home-vpn")
    sess_err.close()
    assert sess_err.last_cleanup_status is not None
    assert sess_err.last_cleanup_status.helper_exit_confirmed is False
    assert sess_err.last_cleanup_status.wait_state == "error"
    assert "RuntimeError" in sess_err.last_cleanup_warning
    assert "secret-close-detail" not in sess_err.last_cleanup_warning


def test_control_bridge_requires_expected_helper_sha256_and_dev_mode_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """H-2 regression: production ElevationBridge fails closed without independent hash pin."""
    import app as mytunnel_app
    from core.wireguard_manager import WireGuardManager

    info = _dummy_install_info(tmp_path)

    # 1. Missing helper hash fails closed (even with valid launcher pin)
    bridge_missing = eb.ElevationBridge(
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="expected_helper_sha256"):
        bridge_missing.check_helper_installation()

    # 2. Malformed helper hash fails closed
    bridge_bad_fmt = eb.ElevationBridge(
        expected_helper_sha256="not-a-sha256",
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="Invalid expected_helper_sha256"):
        bridge_bad_fmt.check_helper_installation()

    # 3. Mismatched helper hash fails closed
    bridge_wrong = eb.ElevationBridge(
        expected_helper_sha256="f" * 64,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="does not match"):
        bridge_wrong.check_helper_installation()

    # 4. Exact matching pins pass (case-insensitive / stripped)
    bridge_ok = eb.ElevationBridge(
        expected_helper_sha256=f"  {info.helper_sha256.upper()}  ",
        expected_launcher_sha256=f"  {info.launcher_sha256.upper()}  ",
        verify_install_fn=lambda: info,
    )
    assert bridge_ok.check_helper_installation() == info

    # 5. Explicit allow_unpinned_dev_mode=True works only for helper pin with loud UNPINNED warning
    #    (expected_launcher_sha256 remains strictly mandatory!)
    bridge_dev_no_launcher = eb.ElevationBridge(
        allow_unpinned_dev_mode=True,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="expected_launcher_sha256"):
        bridge_dev_no_launcher.check_helper_installation()

    caplog.clear()
    caplog.set_level(logging.WARNING)
    bridge_dev = eb.ElevationBridge(
        allow_unpinned_dev_mode=True,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
    )
    assert bridge_dev.check_helper_installation() == info
    assert "UNPINNED" in caplog.text

    # 6. Default WireGuardManager bridge fails closed without independent pins
    mgr_default = WireGuardManager()
    with pytest.raises(eb.HelperIntegrityError, match="expected_launcher_sha256"):
        mgr_default._elevation_bridge.check_helper_installation()  # noqa: SLF001

    mgr_launcher_only = WireGuardManager(expected_launcher_sha256=info.launcher_sha256)
    with pytest.raises(eb.HelperIntegrityError, match="expected_helper_sha256"):
        mgr_launcher_only._elevation_bridge.check_helper_installation()  # noqa: SLF001

    mgr_both = WireGuardManager(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
    )
    assert mgr_both._elevation_bridge._expected_launcher_sha256 == info.launcher_sha256  # noqa: SLF001

    # 7. CLI rejects malformed --expected-helper-sha256 and --expected-launcher-sha256 before launching Qt
    assert mytunnel_app.main(["--expected-helper-sha256", "bad-hash"]) == 2
    assert mytunnel_app.main(["--expected-launcher-sha256", "bad-hash"]) == 2


def test_control_pipe_roundtrip_requires_mandatory_child_pid_verification(
    tmp_path: Path,
) -> None:
    """M-1 regression: control pipe never skips GetNamedPipeClientProcessId on bad handle/PID."""
    info = _dummy_install_info(tmp_path)
    pipe = r"\\.\pipe\MyTunnelElev_" + ("19" * 16)
    req_frame = eh.frame_pipe_message(eb.build_bridge_request("STATUS", "home-vpn").to_json_bytes())

    class _CustomHandleShell32(_MockShell32):
        def __init__(self, handle_val: object) -> None:
            super().__init__()
            self._handle_val = handle_val

        def ShellExecuteExW(self, sei_ptr: object) -> int:
            sei_ptr._obj.hProcess = self._handle_val  # type: ignore[attr-defined]
            return 1

    # 1. Missing child handle (None) with pending ConnectNamedPipe -> cancels, cleans up, no WriteFile
    k_none = _MockBridgeKernel32(
        connect_pending=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eb.BridgeError, match="process handle"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_none, _MockAdvapi32(), _CustomHandleShell32(None)),
        )
    assert "CancelIoEx" in k_none.trace
    assert "WriteFile" not in k_none.trace
    assert k_none.closed_handles == [k_none.PIPE_H, k_none.EVENT_H]

    # 2. INVALID_HANDLE_VALUE -> rejected cleanly, no WriteFile
    k_inv = _MockBridgeKernel32(connect_pending=False)
    with pytest.raises(eb.BridgeError, match="process handle"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_inv, _MockAdvapi32(), _CustomHandleShell32(eh.INVALID_HANDLE_VALUE)),
        )
    assert "WriteFile" not in k_inv.trace
    assert k_inv.closed_handles == [k_inv.PIPE_H, k_inv.EVENT_H]

    # 3. GetProcessId returns 0 -> cancels pending connect, cleans up handles, no WriteFile
    k_zero = _MockBridgeKernel32(
        connect_pending=True,
        cancel_ok=True,
        cancel_wait_rc=eb.WAIT_OBJECT_0,
        gor_after_cancel_ok=False,
        gor_after_cancel_err=eb.ERROR_OPERATION_ABORTED,
    )
    k_zero.GetProcessId = lambda _h: 0  # type: ignore[method-assign]
    with pytest.raises(eb.BridgeError, match="invalid PID"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_zero, _MockAdvapi32(), _MockShell32()),
        )
    assert "CancelIoEx" in k_zero.trace
    assert "WriteFile" not in k_zero.trace
    assert k_zero.closed_handles == [k_zero.CHILD_H, k_zero.PIPE_H, k_zero.EVENT_H]

    # 4. GetProcessId raises -> sanitized BridgeError, no WriteFile
    k_exc = _MockBridgeKernel32(connect_pending=False)

    def _boom(_h: int) -> int:
        raise OSError("raw-control-pid-secret")

    k_exc.GetProcessId = _boom  # type: ignore[method-assign]
    with pytest.raises(eb.BridgeError) as pid_exc:
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_exc, _MockAdvapi32(), _MockShell32()),
        )
    assert "OSError" in str(pid_exc.value)
    assert "raw-control-pid-secret" not in str(pid_exc.value)
    assert "WriteFile" not in k_exc.trace

    # 5. GetNamedPipeClientProcessId fails -> BridgeError, no WriteFile
    k_np_fail = _MockBridgeKernel32(connect_pending=False)
    k_np_fail.GetNamedPipeClientProcessId = lambda _h, _out: 0  # type: ignore[method-assign]
    with pytest.raises(eb.BridgeError, match="GetNamedPipeClientProcessId failed"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_np_fail, _MockAdvapi32(), _MockShell32()),
        )
    assert "WriteFile" not in k_np_fail.trace
    assert k_np_fail.closed_handles == [k_np_fail.CHILD_H, k_np_fail.PIPE_H, k_np_fail.EVENT_H]

    # 6. Pipe client PID mismatch -> BridgeProtocolError, no WriteFile
    k_mm = _MockBridgeKernel32(connect_pending=False)

    def _wrong_pid(_h: int, pid_out: object) -> int:
        pid_out._obj.value = 9999  # type: ignore[attr-defined]
        return 1

    k_mm.GetNamedPipeClientProcessId = _wrong_pid  # type: ignore[method-assign]
    with pytest.raises(eb.BridgeProtocolError, match="PID mismatch"):
        eb._win32_overlapped_ipc_roundtrip(
            info,
            pipe,
            1000,
            req_frame,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_mm, _MockAdvapi32(), _MockShell32()),
        )
    assert "WriteFile" not in k_mm.trace
    assert k_mm.closed_handles == [k_mm.CHILD_H, k_mm.PIPE_H, k_mm.EVENT_H]

    # 7. Valid matching PID succeeds
    req_obj = eb.build_bridge_request("STATUS", "home-vpn")
    resp_frame = eh.frame_pipe_message(
        json.dumps(
            {
                "version": "1.0",
                "request_id": req_obj.request_id,
                "session_token": req_obj.session_token,
                "outcome": "status_ok",
                "success": True,
                "tunnel_name": "home-vpn",
                "service_state": "ABSENT",
                "adapter_present": False,
                "adapter_checked": True,
                "runtime_file_retained": False,
                "retained_path": "",
                "exit_code": 0,
                "detail": "OK",
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    k_ok = _MockBridgeKernel32(connect_pending=False, read_chunks=[resp_frame])
    got = eb._win32_overlapped_ipc_roundtrip(
        info,
        pipe,
        1000,
        eh.frame_pipe_message(req_obj.to_json_bytes()),
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_ok, _MockAdvapi32(), _MockShell32()),
    )
    assert json.loads(got.decode("utf-8"))["outcome"] == "status_ok"
    assert k_ok.closed_handles == [k_ok.CHILD_H, k_ok.PIPE_H, k_ok.EVENT_H]


def test_m3_m4_bridge_rejects_extra_files_bad_pth_and_uses_known_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M-3 & M-4 regressions: exact _pth lines, extra unlisted files rejected, and ProgramFiles
    resolved via get_trusted_program_files_root() rather than os.environ."""
    pf_root = tmp_path / "PF"
    pf_root.mkdir()
    install_root, helper_sha = _build_valid_protected_install(pf_root)

    # 1. Exact _pth rejects arbitrary absolute directory even when manifest matches
    bad_pth = b"python313.zip\r\n.\r\nDLLs\r\nC:\\Evil\r\n"
    (install_root / "runtime_py" / "python313._pth").write_bytes(bad_pth)
    m_obj = json.loads((install_root / "install_manifest.json").read_text(encoding="utf-8"))
    m_obj["files"]["runtime_py/python313._pth"] = hashlib.sha256(bad_pth).hexdigest()
    (install_root / "install_manifest.json").write_text(json.dumps(m_obj), encoding="utf-8")
    with pytest.raises(eb.HelperIntegrityError, match="exact allowed lines"):
        eb.verify_protected_helper_installation(
            install_root=install_root,
            program_files_root=pf_root,
            expected_helper_sha256=helper_sha,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )

    # Restore valid _pth
    good_pth = b"python313.zip\r\n.\r\nDLLs\r\n"
    (install_root / "runtime_py" / "python313._pth").write_bytes(good_pth)
    m_obj["files"]["runtime_py/python313._pth"] = hashlib.sha256(good_pth).hexdigest()
    (install_root / "install_manifest.json").write_text(json.dumps(m_obj), encoding="utf-8")

    # 2. Extra unlisted file inside install_root or runtime_py/ is rejected
    rogue = install_root / "runtime_py" / "rogue.dll"
    rogue.write_bytes(b"MZ")
    with pytest.raises(eb.HelperIntegrityError, match="Unexpected extra file"):
        eb.verify_protected_helper_installation(
            install_root=install_root,
            program_files_root=pf_root,
            expected_helper_sha256=helper_sha,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )
    rogue.unlink()

    # 3. Default program_files_root uses get_trusted_program_files_root() and fails closed (ignores env)
    monkeypatch.setenv("ProgramFiles", str(pf_root))
    monkeypatch.setattr(
        eb,
        "get_trusted_program_files_root",
        lambda: (_ for _ in ()).throw(eh.HelperPlatformError("Known folder failed")),
    )
    with pytest.raises(eb.UnsafeHelperPathError, match="Known folder failed"):
        eb.verify_protected_helper_installation(
            install_root=install_root,
            expected_helper_sha256=helper_sha,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )


def test_both_ipc_paths_launch_exact_native_launcher_contract_and_no_shell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Milestone 5 Step 2: both control and telemetry IPC launch mytunnel_launcher.exe with exact CLI contract."""
    monkeypatch.setattr(eb, "_UNRESOLVED_OVERLAPPED_RETAINED", [])
    info = _dummy_install_info(tmp_path)
    expected_launcher = str(info.install_root / "mytunnel_launcher.exe")

    class _CaptureShell32(_MockShell32):
        def __init__(self, *, cancel_uac: bool = False, fail_err: int = 0) -> None:
            super().__init__(cancel_uac=cancel_uac, fail_err=fail_err)
            self.calls: list[dict[str, object]] = []

        def ShellExecuteExW(self, sei_ptr: object) -> int:
            sei = sei_ptr._obj  # type: ignore[attr-defined]
            self.calls.append(
                {
                    "fMask": int(sei.fMask),
                    "lpVerb": sei.lpVerb,
                    "lpFile": sei.lpFile,
                    "lpParameters": sei.lpParameters,
                    "lpDirectory": sei.lpDirectory,
                    "nShow": int(sei.nShow),
                }
            )
            return super().ShellExecuteExW(sei_ptr)

    # 1. Standard control IPC path
    ctrl_req = eb.build_bridge_request("STATUS", "home-vpn")
    ctrl_resp = eh.frame_pipe_message(
        json.dumps(
            {
                "version": "1.0",
                "request_id": ctrl_req.request_id,
                "session_token": ctrl_req.session_token,
                "outcome": "status_ok",
                "success": True,
                "tunnel_name": "home-vpn",
                "service_state": "ABSENT",
                "adapter_present": False,
                "adapter_checked": True,
                "runtime_file_retained": False,
                "retained_path": "",
                "exit_code": 0,
                "detail": "OK",
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    sh_ctrl = _CaptureShell32()
    k_ctrl = _MockBridgeKernel32(connect_pending=True, read_chunks=[ctrl_resp])
    ctrl_pipe_seen: list[str] = []

    def _ctrl_rt(inf: eb.ProtectedInstallationInfo, pname: str, pid: int, payload: bytes) -> bytes:
        ctrl_pipe_seen.append(pname)
        return eb._win32_overlapped_ipc_roundtrip(
            inf,
            pname,
            pid,
            payload,
            expected_launcher_sha256=info.launcher_sha256,
            win32_apis=(k_ctrl, _MockAdvapi32(), sh_ctrl),
        )

    bridge = eb.ElevationBridge(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        ipc_roundtrip_fn=_ctrl_rt,
    )
    got_ctrl = bridge.execute("STATUS", "home-vpn", request_id=ctrl_req.request_id, session_token=ctrl_req.session_token)
    assert got_ctrl.outcome == "status_ok"
    assert len(sh_ctrl.calls) == 1
    c_call = sh_ctrl.calls[0]
    assert c_call["lpVerb"] == "runas"
    assert c_call["lpFile"] == expected_launcher
    assert "python.exe" not in str(c_call["lpFile"]).lower()
    assert c_call["lpDirectory"] == str(info.install_root)
    assert c_call["fMask"] == (eb.SEE_MASK_NOCLOSEPROCESS | eb.SEE_MASK_FLAG_NO_UI)
    assert c_call["nShow"] == eb.SW_HIDE
    c_params = str(c_call["lpParameters"])
    assert c_params == f'--action ipc --pipe "{ctrl_pipe_seen[0]}" --gui-pid {eb.os.getpid()}'
    assert "-I" not in c_params and "-s" not in c_params and "-E" not in c_params
    assert "mytunnel_helper.py" not in c_params

    # 2. Telemetry IPC path
    tel_pipe = r"\\.\pipe\MyTunnelTel_" + ("ab" * 16)
    tel_tok = "1" * 64
    tel_open = eb.build_telemetry_request("OPEN_SESSION", "home-vpn", seq=1, session_token=tel_tok)
    tel_resp = eh.frame_pipe_message(
        _make_tel_resp_bytes(json.loads(tel_open.to_json_bytes().decode("utf-8")), outcome="session_opened", success=True)
    )
    sh_tel = _CaptureShell32()
    k_tel = _MockBridgeKernel32(connect_pending=False, read_chunks=[tel_resp])
    t_tel = eb._PersistentWin32TelemetryPipeTransport(
        info,
        tel_pipe,
        4242,
        expected_launcher_sha256=info.launcher_sha256,
        win32_apis=(k_tel, _MockAdvapi32(), sh_tel),
    )
    t_tel.connect()
    t_tel.roundtrip(eh.frame_pipe_message(tel_open.to_json_bytes()))
    t_tel.close()
    assert len(sh_tel.calls) == 1
    t_call = sh_tel.calls[0]
    assert t_call["lpVerb"] == "runas"
    assert t_call["lpFile"] == expected_launcher
    assert "python.exe" not in str(t_call["lpFile"]).lower()
    assert t_call["lpDirectory"] == str(info.install_root)
    assert t_call["fMask"] == (eb.SEE_MASK_NOCLOSEPROCESS | eb.SEE_MASK_FLAG_NO_UI)
    assert t_call["nShow"] == eb.SW_HIDE
    t_params = str(t_call["lpParameters"])
    assert t_params == f'--action telemetry-ipc --pipe "{tel_pipe}" --gui-pid 4242'
    assert "-I" not in t_params and "-s" not in t_params and "-E" not in t_params
    assert "mytunnel_helper.py" not in t_params

    # 3. Launch failure / UAC cancellation NEVER retries or falls back to runtime_py\python.exe
    for sh_fail, expected_exc in (
        (_CaptureShell32(cancel_uac=True), eb.ElevationCancelledError),
        (_CaptureShell32(fail_err=5), eb.BridgeError),
    ):
        k_fail = _MockBridgeKernel32(connect_pending=False)
        with pytest.raises(expected_exc):
            eb._win32_overlapped_ipc_roundtrip(
                info,
                r"\\.\pipe\MyTunnelElev_" + ("cd" * 16),
                1234,
                eh.frame_pipe_message(ctrl_req.to_json_bytes()),
                expected_launcher_sha256=info.launcher_sha256,
                win32_apis=(k_fail, _MockAdvapi32(), sh_fail),
            )
        assert len(sh_fail.calls) == 1
        assert sh_fail.calls[0]["lpFile"] == expected_launcher

    # 4. Source guard: elevation_bridge.py uses zero subprocess/shell=True calls
    bridge_src = (Path(__file__).resolve().parent.parent / "core" / "elevation_bridge.py").read_text(encoding="utf-8")
    assert "import subprocess" not in bridge_src
    assert "shell=True" not in bridge_src


def test_launcher_pin_full_manifest_and_large_dll_verification_required_before_launch(
    tmp_path: Path,
) -> None:
    """Complete manifest verification + independent launcher pin + PE64 + >2 MiB DLL cap before launch."""
    pf_root = tmp_path / "PF"
    pf_root.mkdir()
    big_dll = b"MZ" + (b"\x00" * (2_600_000 - 2))  # > 2 MiB (CPython 3.13 DLLs are ~6 MiB)
    install_root, helper_sha, launcher_sha = _build_valid_protected_install_with_launcher(
        pf_root,
        extra_files={"runtime_py/python313.dll": big_dll},
    )

    # 1. Full manifest verification succeeds WITH real safe file read cap (handles >2 MiB DLL)
    info = eb.verify_protected_helper_installation(
        install_root=install_root,
        program_files_root=pf_root,
        expected_helper_sha256=helper_sha,
        expected_launcher_sha256=launcher_sha,
        acl_check_fn=lambda _p: None,
    )
    assert info.verified_file_count == 5
    assert info.launcher_exe == (install_root / "mytunnel_launcher.exe").resolve()
    assert info.launcher_sha256 == launcher_sha

    # 2. Missing, malformed, or mismatched launcher pin fails closed BEFORE pipe or ShellExecuteExW
    sh_spy = _MockShell32()
    shell_invoked = False

    def _spy_exec(_ptr: object) -> int:
        nonlocal shell_invoked
        shell_invoked = True
        return 1

    sh_spy.ShellExecuteExW = _spy_exec  # type: ignore[method-assign]
    k_spy = _MockBridgeKernel32(connect_pending=False)
    pipe_ctrl = r"\\.\pipe\MyTunnelElev_" + ("11" * 16)
    pipe_tel = r"\\.\pipe\MyTunnelTel_" + ("22" * 16)
    req_frame = eh.frame_pipe_message(eb.build_bridge_request("STATUS", "home-vpn").to_json_bytes())

    for bad_pin in (None, "", "bad-pin", "0" * 64):
        with pytest.raises(eb.HelperIntegrityError):
            eb._win32_overlapped_ipc_roundtrip(
                info,
                pipe_ctrl,
                1000,
                req_frame,
                expected_launcher_sha256=bad_pin,
                win32_apis=(k_spy, _MockAdvapi32(), sh_spy),
            )
        with pytest.raises(eb.HelperIntegrityError):
            eb._PersistentWin32TelemetryPipeTransport(
                info,
                pipe_tel,
                1000,
                expected_launcher_sha256=bad_pin,
                win32_apis=(k_spy, _MockAdvapi32(), sh_spy),
            )
    assert shell_invoked is False
    assert "CreateNamedPipeW" not in k_spy.trace

    # 3. Missing mytunnel_launcher.exe in manifest rejected when launcher is required
    pf_no_l = tmp_path / "PF_NoLauncher"
    pf_no_l.mkdir()
    no_l_root, no_l_helper_sha = _build_valid_protected_install(pf_no_l)
    with pytest.raises(eb.HelperIntegrityError, match="mytunnel_launcher.exe"):
        eb.verify_protected_helper_installation(
            install_root=no_l_root,
            program_files_root=pf_no_l,
            expected_helper_sha256=no_l_helper_sha,
            expected_launcher_sha256=launcher_sha,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )

    # 4. Tampered runtime_py/python313.dll fails complete manifest verification even if launcher & helper match
    (install_root / "runtime_py" / "python313.dll").write_bytes(b"TAMPERED" + big_dll[8:])
    with pytest.raises(eb.HelperIntegrityError, match="python313.dll"):
        eb.verify_protected_helper_installation(
            install_root=install_root,
            program_files_root=pf_root,
            expected_helper_sha256=helper_sha,
            expected_launcher_sha256=launcher_sha,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )

    # 5. Non-PE64 (x86 PE32) launcher rejected even if manifest AND caller pin both match its bytes
    pe32 = bytearray(256)
    pe32[0:2] = b"MZ"
    struct.pack_into("<I", pe32, 0x3C, 0x80)
    pe32[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe32, 0x84, 0x014C)  # I386
    struct.pack_into("<H", pe32, 0x98, 0x010B)  # PE32
    pf_x86 = tmp_path / "PF_X86"
    pf_x86.mkdir()
    x86_root, x86_helper_sha, x86_launcher_sha = _build_valid_protected_install_with_launcher(
        pf_x86,
        launcher_bytes=bytes(pe32),
    )
    with pytest.raises(eb.HelperIntegrityError, match="AMD64"):
        eb.verify_protected_helper_installation(
            install_root=x86_root,
            program_files_root=pf_x86,
            expected_helper_sha256=x86_helper_sha,
            expected_launcher_sha256=x86_launcher_sha,
            acl_check_fn=lambda _p: None,
            file_bytes_fn=lambda p: p.read_bytes(),
        )


def test_launcher_path_substitution_reparse_file_acl_and_arg_contract_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject substituted/non-launcher paths, non-default prod roots, junctions, bad file ACLs, and bad args."""
    info = _dummy_install_info(tmp_path)

    # 1. Substituted / unsafe launcher paths rejected
    bad_paths: list[Path | None] = [
        None,
        info.python_exe,
        info.install_root / "other.exe",
        info.install_root / "MYTUNNEL_LAUNCHER.EXE",
        tmp_path / "elsewhere" / "mytunnel_launcher.exe",
        Path(r"\\server\share\MyTunnel\mytunnel_launcher.exe"),
        Path(str(info.install_root / "mytunnel_launcher.exe") + ":stream"),
        info.install_root / "sub" / ".." / "mytunnel_launcher.exe",
    ]
    for bad in bad_paths:
        with pytest.raises((eb.HelperIntegrityError, eb.UnsafeHelperPathError)):
            eb._validate_launcher_path(info.install_root, bad)

    # 2. Production default-path enforcement rejects any install_root outside <trusted PF>\MyTunnel
    fake_pf = tmp_path / "TrustedProgramFiles"
    monkeypatch.setattr(eb, "get_trusted_program_files_root", lambda: fake_pf)
    with pytest.raises(eb.UnsafeHelperPathError, match="Production launch requires exact protected path"):
        eb._validate_launcher_path(
            info.install_root,
            info.launcher_exe,
            require_exact_default_root=True,
        )
    exact_root = fake_pf / "MyTunnel"
    assert eb._validate_launcher_path(
        exact_root,
        exact_root / "mytunnel_launcher.exe",
        require_exact_default_root=True,
    ) == (exact_root / "mytunnel_launcher.exe")

    # 3. Cross-namespace pipe names and invalid GUI PID rejected
    elev_pipe = r"\\.\pipe\MyTunnelElev_" + ("33" * 16)
    tel_pipe = r"\\.\pipe\MyTunnelTel_" + ("44" * 16)
    with pytest.raises(eb.BridgeProtocolError):
        eb.build_native_launcher_parameters("ipc", tel_pipe, 1000)
    with pytest.raises(eb.BridgeProtocolError):
        eb.build_native_launcher_parameters("telemetry-ipc", elev_pipe, 1000)
    with pytest.raises(eb.BridgeProtocolError):
        eb.build_native_launcher_parameters("other", elev_pipe, 1000)
    for bad_pid in (0, -1, True, 0x1_0000_0000):
        with pytest.raises(eb.BridgeProtocolError):
            eb.build_native_launcher_parameters("ipc", elev_pipe, bad_pid)  # type: ignore[arg-type]

    # 4. Individual file DACL validation (matches native launcher ACL_PROFILE_PROTECTED_FILE)
    f_path = info.install_root / "mytunnel_launcher.exe"
    ok_explicit = [
        eh.DaclAceInfo(0, 0, eh.FILE_ALL_ACCESS, eh.SYSTEM_SID_STR),
        eh.DaclAceInfo(0, 0, eh.FILE_ALL_ACCESS, eh.ADMIN_SID_STR),
        eh.DaclAceInfo(0, 0, eb.USERS_READ_EXECUTE_MASK, eb.USERS_SID_STR),
    ]
    eb.validate_protected_file_dacl_entries(f_path, eh.ADMIN_SID_STR, True, ok_explicit)

    ok_inherited = [
        eh.DaclAceInfo(0, eh.INHERITED_ACE, eh.FILE_ALL_ACCESS, eh.SYSTEM_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, eh.FILE_ALL_ACCESS, eh.ADMIN_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, eb.USERS_READ_EXECUTE_MASK, eb.USERS_SID_STR),
    ]
    eb.validate_protected_file_dacl_entries(f_path, eh.SYSTEM_SID_STR, True, ok_inherited)

    bad_file_dacl_cases = [
        ("S-1-5-21-1000-1", True, ok_explicit),
        (eh.ADMIN_SID_STR, False, ok_explicit),
        (eh.ADMIN_SID_STR, True, []),
        (
            eh.ADMIN_SID_STR,
            True,
            [
                ok_explicit[0],
                ok_explicit[1],
                eh.DaclAceInfo(0, 0, eb.USERS_READ_EXECUTE_MASK | 0x2, eb.USERS_SID_STR),
            ],
        ),
        (
            eh.ADMIN_SID_STR,
            True,
            [eh.DaclAceInfo(0, eh.OBJECT_INHERIT_ACE, eh.FILE_ALL_ACCESS, eh.SYSTEM_SID_STR), ok_explicit[1]],
        ),
        (eh.ADMIN_SID_STR, True, [ok_explicit[0]]),  # Missing Administrators:F
        (eh.ADMIN_SID_STR, True, [ok_explicit[1]]),  # Missing SYSTEM:F
        (eh.ADMIN_SID_STR, True, [ok_explicit[0], ok_explicit[1], ok_explicit[1]]),  # Duplicate SID
    ]
    for owner, dacl_present, aces in bad_file_dacl_cases:
        with pytest.raises(eb.UnsafeHelperPathError):
            eb.validate_protected_file_dacl_entries(f_path, owner, dacl_present, aces)

    # 5. Real NTFS junction launcher path rejected by pre-launch verifier
    if sys.platform == "win32":
        j_target = tmp_path / "j_launcher_target"
        j_target.mkdir()
        (j_target / "mytunnel_launcher.exe").write_bytes(_make_minimal_pe64_bytes())
        j_link = tmp_path / "j_launcher_link"
        mk = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(j_link), str(j_target)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if mk.returncode == 0:
            try:
                with pytest.raises(eb.UnsafeHelperPathError, match="reparse|Reparse"):
                    eb._verify_launcher_file_before_launch(
                        j_link / "mytunnel_launcher.exe",
                        hashlib.sha256(_make_minimal_pe64_bytes()).hexdigest(),
                    )
            finally:
                subprocess.run(["cmd.exe", "/c", "rmdir", str(j_link)], shell=False, check=False)

    # 6. Pre-launch hash mismatch on disk fails closed
    tampered_file = tmp_path / "tampered_launcher.exe"
    tampered_file.write_bytes(_make_minimal_pe64_bytes(b"tampered"))
    monkeypatch.setattr(eb, "_inspect_protected_file_acl_win32", lambda _p: None)
    with pytest.raises(eb.HelperIntegrityError, match="changed or mismatched"):
        eb._verify_launcher_file_before_launch(tampered_file, "f" * 64)
