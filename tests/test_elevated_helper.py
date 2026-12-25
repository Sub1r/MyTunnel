"""Unit tests for `core.elevated_helper` (Step 2 foundation, non-admin safe)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import elevated_helper as eh


def _dummy_conf() -> tuple[str, str]:
    fake_priv = base64.b64encode(os.urandom(32)).decode("ascii")
    fake_pub = base64.b64encode(os.urandom(32)).decode("ascii")
    text = (
        "[Interface]\n"
        f"PrivateKey = {fake_priv}\n"
        "Address = 10.254.254.2/32\n"
        "[Peer]\n"
        f"PublicKey = {fake_pub}\n"
        "Endpoint = 192.0.2.1:51820\n"
        "AllowedIPs = 10.254.254.3/32\n"
    )
    return text, fake_priv


def test_validate_tunnel_name_and_pipe_name() -> None:
    assert eh.validate_tunnel_name("home-vpn_01") == "home-vpn_01"

    for bad_tunnel in ("", "../escape", r"..\escape", "a/b", "a\\b", "x" * 33, "bad name", "C:drive"):
        with pytest.raises(eh.HelperError) as exc_info:
            eh.validate_tunnel_name(bad_tunnel)
        assert exc_info.value.exit_code == eh.EXIT_INVALID_REQUEST

    valid_pipe = r"\\.\pipe\MyTunnelElev_" + ("a1" * 16)
    assert eh.validate_pipe_name(valid_pipe) == valid_pipe

    for bad_pipe in ("", r"\\.\pipe\other", r"\\server\pipe\MyTunnelElev_" + ("a" * 32), "bad"):
        with pytest.raises(eh.HelperError) as exc_info:
            eh.validate_pipe_name(bad_pipe)
        assert exc_info.value.exit_code == eh.EXIT_INVALID_REQUEST


def test_resolve_contained_path_rejects_traversal(tmp_path: Path) -> None:
    ok = eh.resolve_contained_path(tmp_path, "alpha.conf.dpapi")
    assert ok == (tmp_path / "alpha.conf.dpapi").resolve()

    for bad_name in ("../evil.dpapi", r"sub\evil.dpapi", "a/b", "C:x", ".", "..", "a\x00b"):
        with pytest.raises(eh.HelperError) as exc_info:
            eh.resolve_contained_path(tmp_path, bad_name)
        assert exc_info.value.exit_code == eh.EXIT_INVALID_REQUEST


def test_sanitize_detail_and_helper_result_payload_scrub_secrets() -> None:
    conf, fake_priv = _dummy_conf()
    raw_msg = f"Failed handling PrivateKey = {fake_priv} and key {fake_priv} inside config"
    payload = eh.HelperResultPayload(
        outcome="service_install_failed",
        success=False,
        tunnel_name="home-vpn",
        service_state="STOPPED",
        adapter_present=False,
        runtime_file_retained=False,
        exit_code=eh.EXIT_SERVICE_INSTALL_FAILED,
        detail=raw_msg,
    )
    decoded = json.loads(payload.to_json_bytes().decode("utf-8"))
    assert fake_priv not in decoded["detail"]
    assert "REDACTED" in decoded["detail"]
    assert decoded["outcome"] == "service_install_failed"

    # Untrusted / malformed structured fields must be constrained and scrubbed
    unsafe_payload = eh.HelperResultPayload(
        outcome="Bad Outcome!\nInjected",
        success=False,
        tunnel_name="../escape",
        service_state="BAD\n[Peer]",
        adapter_present=False,
        runtime_file_retained=True,
        retained_path=f"C:\\bad\\PrivateKey={fake_priv}\nnext",
        exit_code=9,
        detail=f"[Interface]\r\nPresharedKey = {fake_priv}\n{conf}",
    )
    sanitized_bytes = unsafe_payload.to_json_bytes()
    sanitized_json = json.loads(sanitized_bytes.decode("utf-8"))
    assert sanitized_json["outcome"] == "invalid_outcome"
    assert sanitized_json["tunnel_name"] == "[INVALID_TUNNEL]"
    assert sanitized_json["service_state"] == "Unknown"
    assert "\n" not in sanitized_json["retained_path"]
    assert "\r" not in sanitized_json["retained_path"]
    assert "\n" not in sanitized_json["detail"]
    assert fake_priv not in sanitized_bytes.decode("utf-8")
    assert "[Interface]" not in sanitized_json["detail"]
    assert "[Peer]" not in sanitized_json["detail"]


def test_validate_config_safety_blocks_forbidden_directives() -> None:
    conf, _ = _dummy_conf()
    assert eh.validate_config_safety(conf) == conf

    for directive in ("PreUp", "PostUp", "PreDown", "PostDown", "Table"):
        bad = conf + f"\n{directive} = calc.exe\n"
        with pytest.raises(eh.HelperError) as exc_info:
            eh.validate_config_safety(bad)
        assert exc_info.value.exit_code == eh.EXIT_CONFIG_VALIDATION
        assert directive in str(exc_info.value)


def test_harden_process_dll_search_success_and_unavailable_failure() -> None:
    called_flags: list[int] = []

    class FakeKernel32:
        def SetDefaultDllDirectories(self, flags: int) -> int:
            called_flags.append(flags)
            return 1

    eh.harden_process_dll_search(kernel32=FakeKernel32())
    assert called_flags == [eh.LOAD_LIBRARY_SEARCH_SYSTEM32 | eh.LOAD_LIBRARY_SEARCH_APPLICATION_DIR]

    class MissingApiKernel32:
        pass

    with pytest.raises(eh.HelperPlatformError) as exc_info:
        eh.harden_process_dll_search(kernel32=MissingApiKernel32())
    assert exc_info.value.exit_code == eh.EXIT_PLATFORM_UNAVAILABLE

    class FailingKernel32:
        def SetDefaultDllDirectories(self, _flags: int) -> int:
            return 0

    with pytest.raises(eh.HelperPlatformError):
        eh.harden_process_dll_search(kernel32=FailingKernel32())


def test_ensure_secure_runtime_hierarchy_rejects_reparse_point_and_user_owner(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Real Win32 reparse/owner check requires win32.")

    # 1. Existing user-owned directory must be rejected by GetSecurityInfo owner check
    user_owned = tmp_path / "user_owned_progdata"
    user_owned.mkdir()
    with pytest.raises(eh.UnsafeRuntimeDirectoryError) as owner_exc:
        eh.ensure_secure_runtime_hierarchy(program_data_root=user_owned)
    assert owner_exc.value.exit_code == eh.EXIT_RUNTIME_DIR_UNSAFE

    # 2. Real NTFS directory junction must be detected and rejected as a reparse point
    target_dir = tmp_path / "real_target"
    target_dir.mkdir()
    junction_dir = tmp_path / "MyTunnel"
    mk = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction_dir), str(target_dir)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if mk.returncode == 0:
        try:
            assert eh.is_reparse_point(junction_dir) is True
            with pytest.raises(eh.UnsafeRuntimeDirectoryError) as rep_exc:
                eh.ensure_protected_directory(junction_dir)
            assert "reparse point" in str(rep_exc.value).lower()
        finally:
            subprocess.run(["cmd.exe", "/c", "rmdir", str(junction_dir)], shell=False, check=False)


class _FakeProtectedWin32Ops:
    """In-memory Win32 runtime-directory / reparse stand-in for non-admin unit tests."""

    def __init__(self, *, unsafe_dirs: set[Path] | None = None, reparse_paths: set[Path] | None = None) -> None:
        self.created: list[Path] = []
        self.unsafe_dirs = unsafe_dirs or set()
        self.reparse_paths = reparse_paths or set()

    def is_reparse_point(self, path: Path) -> bool:
        return path in self.reparse_paths

    def ensure_protected_directory(self, path: Path) -> None:
        if path in self.unsafe_dirs:
            raise eh.UnsafeRuntimeDirectoryError(f"Simulated unsafe dir '{path}'.")
        path.mkdir(parents=True, exist_ok=True)
        self.created.append(path)

    def validate_existing_protected_directory(self, path: Path) -> None:
        if path in self.unsafe_dirs or not path.exists():
            raise eh.UnsafeRuntimeDirectoryError(f"Simulated unsafe/missing dir '{path}'.")


def test_is_reparse_point_fails_closed_on_attribute_inspection_failure(tmp_path: Path) -> None:
    target = tmp_path / "missing_or_locked"

    class _AttrKernel32:
        def GetFileAttributesW(self, _path: str) -> int:
            return eh.INVALID_FILE_ATTRIBUTES

    # Error 5 (Access Denied) must ALWAYS raise even when allow_missing=True
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Win32 error 5"):
        eh.is_reparse_point(
            target,
            allow_missing=True,
            kernel32=_AttrKernel32(),
            get_last_error_fn=lambda: 5,
        )

    # Error 2 (File Not Found) must raise when allow_missing=False
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Win32 error 2"):
        eh.is_reparse_point(
            target,
            allow_missing=False,
            kernel32=_AttrKernel32(),
            get_last_error_fn=lambda: eh.ERROR_FILE_NOT_FOUND,
        )

    # Only allow_missing=True + error 2/3 cleanly returns False
    assert (
        eh.is_reparse_point(
            target,
            allow_missing=True,
            kernel32=_AttrKernel32(),
            get_last_error_fn=lambda: eh.ERROR_FILE_NOT_FOUND,
        )
        is False
    )
    assert (
        eh.is_reparse_point(
            target,
            allow_missing=True,
            kernel32=_AttrKernel32(),
            get_last_error_fn=lambda: eh.ERROR_PATH_NOT_FOUND,
        )
        is False
    )


def test_validate_dacl_entries_enforces_owner_protected_dacl_and_exact_fullcontrol(tmp_path: Path) -> None:
    req_aces = [
        eh.DaclAceInfo(ace_type=0, ace_flags=eh.REQUIRED_INHERIT_FLAGS, mask=eh.FILE_ALL_ACCESS, sid="S-1-5-18"),
        eh.DaclAceInfo(ace_type=0, ace_flags=eh.REQUIRED_INHERIT_FLAGS, mask=eh.FILE_ALL_ACCESS, sid="S-1-5-32-544"),
    ]
    eh.validate_dacl_entries(tmp_path, owner_sid="S-1-5-18", dacl_protected=True, aces=req_aces)

    bad_cases: list[tuple[str, str, bool, list[eh.DaclAceInfo] | None]] = [
        ("owner", "S-1-5-21-999-1001", True, req_aces),
        ("not protected", "S-1-5-18", False, req_aces),
        ("missing dacl", "S-1-5-18", True, None),
        ("empty dacl", "S-1-5-18", True, []),
        (
            "unexpected sid",
            "S-1-5-18",
            True,
            [*req_aces, eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, eh.FILE_ALL_ACCESS, "S-1-5-32-545")],
        ),
        (
            "deny ace",
            "S-1-5-18",
            True,
            [*req_aces, eh.DaclAceInfo(1, eh.REQUIRED_INHERIT_FLAGS, eh.FILE_ALL_ACCESS, "S-1-5-18")],
        ),
        (
            "inherited ace",
            "S-1-5-18",
            True,
            [
                eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS | eh.INHERITED_ACE, eh.FILE_ALL_ACCESS, "S-1-5-18"),
                req_aces[1],
            ],
        ),
        (
            "inherit only ace",
            "S-1-5-18",
            True,
            [
                eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS | eh.INHERIT_ONLY_ACE, eh.FILE_ALL_ACCESS, "S-1-5-18"),
                req_aces[1],
            ],
        ),
        (
            "no propagate inherit ace",
            "S-1-5-18",
            True,
            [
                eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS | eh.NO_PROPAGATE_INHERIT_ACE, eh.FILE_ALL_ACCESS, "S-1-5-18"),
                req_aces[1],
            ],
        ),
        (
            "unsupported flag bits",
            "S-1-5-18",
            True,
            [eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS | 0x40, eh.FILE_ALL_ACCESS, "S-1-5-18"), req_aces[1]],
        ),
        (
            "duplicate sid ace",
            "S-1-5-18",
            True,
            [req_aces[0], req_aces[0], req_aces[1]],
        ),
        (
            "missing inherit flags",
            "S-1-5-18",
            True,
            [eh.DaclAceInfo(0, 0, eh.FILE_ALL_ACCESS, "S-1-5-18"), req_aces[1]],
        ),
        (
            "incomplete mask",
            "S-1-5-18",
            True,
            [eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, 0x001200A9, "S-1-5-18"), req_aces[1]],
        ),
        (
            "unexpected extra mask bits",
            "S-1-5-18",
            True,
            [eh.DaclAceInfo(0, eh.REQUIRED_INHERIT_FLAGS, eh.FILE_ALL_ACCESS | 0x02000000, "S-1-5-18"), req_aces[1]],
        ),
        ("missing administrators ace", "S-1-5-18", True, [req_aces[0]]),
    ]
    for label, owner, protected, aces in bad_cases:
        with pytest.raises(eh.UnsafeRuntimeDirectoryError) as exc_info:
            eh.validate_dacl_entries(tmp_path, owner, protected, aces)
        assert exc_info.value.exit_code == eh.EXIT_RUNTIME_DIR_UNSAFE, label


def test_ensure_secure_runtime_hierarchy_with_mocked_win32_ops(tmp_path: Path) -> None:
    fake_ops = _FakeProtectedWin32Ops()
    runtime = eh.ensure_secure_runtime_hierarchy(program_data_root=tmp_path, win32_ops=fake_ops)
    assert runtime == tmp_path / "MyTunnel" / "runtime"
    assert fake_ops.created == [tmp_path / "MyTunnel", tmp_path / "MyTunnel" / "runtime"]


def test_handle_based_runtime_file_read_and_delete_fail_closed(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Real Win32 handle-based file operations require Windows.")

    sample = tmp_path / "alpha.conf.dpapi"
    sample.write_bytes(b"secret-dpapi-bytes")

    # 1. Handle-based read returns exact bytes without path TOCTOU
    assert eh.read_safe_regular_file_bytes(sample) == b"secret-dpapi-bytes"

    # 2. Exclusive sharing lock must fail closed while another handle holds write access
    with sample.open("r+b") as _writer:
        with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Win32 error 32"):
            eh.delete_safe_regular_file(sample, allow_missing=False)
        with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Win32 error 32"):
            eh.read_safe_regular_file_bytes(sample)
    assert sample.exists()

    # 3. Missing file raises when allow_missing=False, returns False when allow_missing=True
    missing = tmp_path / "absent.conf.dpapi"
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Win32 error 2"):
        eh.delete_safe_regular_file(missing, allow_missing=False)
    assert eh.delete_safe_regular_file(missing, allow_missing=True) is False

    # 4. NTFS directory junction masquerading as a runtime file is rejected via handle attributes
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    fake_file_junction = tmp_path / "evil.conf.dpapi"
    mk = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(fake_file_junction), str(real_dir)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if mk.returncode == 0:
        try:
            with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
                eh.delete_safe_regular_file(fake_file_junction, allow_missing=False)
            with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
                eh.read_safe_regular_file_bytes(fake_file_junction)
        finally:
            subprocess.run(["cmd.exe", "/c", "rmdir", str(fake_file_junction)], shell=False, check=False)

    # 5. Handle-based SetFileInformationByHandle deletion succeeds atomically on the open handle
    assert eh.delete_safe_regular_file(sample, allow_missing=False) is True
    assert not sample.exists()

    # 6. Mocked kernel32 failures fail closed without touching the target file
    sample2 = tmp_path / "beta.conf.dpapi"
    sample2.write_bytes(b"keep-me")

    class _BadDispositionKernel32:
        def __init__(self, *, pipe_type: bool = False, bad_final: bool = False, fail_disp: bool = False) -> None:
            self._pipe = pipe_type
            self._bad_final = bad_final
            self._fail_disp = fail_disp
            self.closed = False

        def get_last_error(self) -> int:
            return 5

        def CreateFileW(self, *_args: object) -> int:
            return 99

        def GetFileType(self, _h: int) -> int:
            return 2 if self._pipe else eh.FILE_TYPE_DISK

        def GetFileInformationByHandle(self, _h: int, info_ptr: object) -> int:
            import ctypes
            info = ctypes.cast(info_ptr, ctypes.POINTER(eh._BY_HANDLE_FILE_INFORMATION)).contents  # type: ignore[arg-type]
            info.dwFileAttributes = 0x20
            info.nNumberOfLinks = 1
            return 1

        def GetFinalPathNameByHandleW(self, _h: int, buf: object, _size: int, _flags: int) -> int:
            txt = r"\\?\C:\Evil\elsewhere.conf.dpapi" if self._bad_final else ("\\\\?\\" + str(sample2.resolve()))
            buf.value = txt  # type: ignore[attr-defined]
            return len(txt)

        def SetFileInformationByHandle(self, _h: int, _cls: int, _buf: object, _sz: int) -> int:
            return 0 if self._fail_disp else 1

        def CloseHandle(self, _h: int) -> int:
            self.closed = True
            return 1

    k_pipe = _BadDispositionKernel32(pipe_type=True)
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="regular disk file"):
        eh.delete_safe_regular_file(sample2, kernel32=k_pipe)
    assert k_pipe.closed and sample2.exists()

    k_path = _BadDispositionKernel32(bad_final=True)
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="path mismatch"):
        eh.delete_safe_regular_file(sample2, kernel32=k_path)
    assert k_path.closed and sample2.exists()

    k_disp = _BadDispositionKernel32(fail_disp=True)
    with pytest.raises(eh.HelperError) as disp_exc:
        eh.delete_safe_regular_file(sample2, kernel32=k_disp)
    assert disp_exc.value.exit_code == eh.EXIT_CLEANUP_FAILED
    assert k_disp.closed and sample2.exists()


def test_authoritative_scm_and_adapter_inspectors() -> None:
    # 1. SCM inspector returns exists=False only on ERROR_SERVICE_DOES_NOT_EXIST (1060)
    class _ScmAdvapi32:
        def __init__(self, err: int) -> None:
            self._err = err

        def get_last_error(self) -> int:
            return self._err

        def OpenSCManagerW(self, *_a: object) -> int:
            return 11

        def OpenServiceW(self, *_a: object) -> int:
            return 0

        def QueryServiceStatusEx(self, *_a: object) -> int:
            return 0

        def QueryServiceConfigW(self, *_a: object) -> int:
            return 0

        def CloseServiceHandle(self, _h: int) -> int:
            return 1

    absent = eh.inspect_service_via_scm("WireGuardTunnel$home", advapi32=_ScmAdvapi32(eh.ERROR_SERVICE_DOES_NOT_EXIST))
    assert absent.exists is False and absent.state_name == "ABSENT"

    with pytest.raises(eh.HelperError) as scm_err:
        eh.inspect_service_via_scm("WireGuardTunnel$home", advapi32=_ScmAdvapi32(eh.ERROR_ACCESS_DENIED))
    assert scm_err.value.exit_code == eh.EXIT_PLATFORM_UNAVAILABLE

    # 2. Adapter inspector fails closed on GetAdaptersAddresses API failure
    class _BadIphlpapi:
        def GetAdaptersAddresses(self, *_a: object) -> int:
            return 5

    with pytest.raises(eh.HelperPlatformError):
        eh.inspect_adapter_via_win32("home", iphlpapi=_BadIphlpapi())

    # Real read-only non-admin host check on Windows for a non-existent tunnel
    if sys.platform == "win32":
        res = eh.inspect_adapter_via_win32("zz-mytunnel-absent-99")
        assert res.checked is True
        assert res.present is False


def test_safe_delete_runtime_files_refuses_when_service_or_adapter_active(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Real Win32 handle-based runtime file cleanup requires Windows.")

    fake_ops = _FakeProtectedWin32Ops()
    dpapi_file = tmp_path / "home.conf.dpapi"
    owner_file = tmp_path / "home.owner.json"
    dpapi_file.write_bytes(b"encrypted-dpapi")
    owner_file.write_text("{}", encoding="utf-8")

    svc_absent = lambda name: eh.ServiceInspection(exists=False, service_name=name, state_code=0, state_name="ABSENT")
    svc_present = lambda name: eh.ServiceInspection(exists=True, service_name=name, state_code=eh.SERVICE_RUNNING, state_name="RUNNING")
    adp_absent = lambda _tun: eh.AdapterInspection(checked=True, present=False)
    adp_present = lambda _tun: eh.AdapterInspection(checked=True, present=True)
    adp_inconclusive = lambda _tun: eh.AdapterInspection(checked=False, present=False)

    # 1. Missing probes must NEVER delete runtime files
    res_no_probes = eh.safe_delete_runtime_files(tmp_path, "home", win32_ops=fake_ops)
    assert res_no_probes.deleted is False
    assert res_no_probes.retained_path == str(dpapi_file.resolve())
    assert dpapi_file.exists() and owner_file.exists()

    res_no_adp = eh.safe_delete_runtime_files(tmp_path, "home", service_inspector_fn=svc_absent, win32_ops=fake_ops)
    assert res_no_adp.deleted is False and dpapi_file.exists()

    # 2. Failed probes must retain files safely
    def _boom(_arg: str) -> object:
        raise RuntimeError("SCM unavailable")

    res_svc_fail = eh.safe_delete_runtime_files(
        tmp_path, "home", service_inspector_fn=_boom, adapter_inspector_fn=adp_absent, win32_ops=fake_ops  # type: ignore[arg-type]
    )
    assert res_svc_fail.deleted is False and dpapi_file.exists()

    res_adp_fail = eh.safe_delete_runtime_files(
        tmp_path, "home", service_inspector_fn=svc_absent, adapter_inspector_fn=_boom, win32_ops=fake_ops  # type: ignore[arg-type]
    )
    assert res_adp_fail.deleted is False and dpapi_file.exists()

    # 3. Inconclusive adapter check must retain files
    res_inc = eh.safe_delete_runtime_files(
        tmp_path, "home", service_inspector_fn=svc_absent, adapter_inspector_fn=adp_inconclusive, win32_ops=fake_ops
    )
    assert res_inc.deleted is False and dpapi_file.exists()

    # 4. Present SCM service or present adapter must retain files
    probed_services: list[str] = []
    res_svc_active = eh.safe_delete_runtime_files(
        tmp_path,
        "home",
        service_inspector_fn=lambda name: (probed_services.append(name), svc_present(name))[1],
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
    )
    assert probed_services == ["WireGuardTunnel$home"]
    assert res_svc_active.deleted is False and dpapi_file.exists()

    res_adp_active = eh.safe_delete_runtime_files(
        tmp_path, "home", service_inspector_fn=svc_absent, adapter_inspector_fn=adp_present, win32_ops=fake_ops
    )
    assert res_adp_active.deleted is False and dpapi_file.exists()

    # 5. Reparse point runtime file raises security error even when probes confirm absence
    reparse_ops = _FakeProtectedWin32Ops(reparse_paths={dpapi_file.resolve()})
    with pytest.raises(eh.UnsafeRuntimeDirectoryError):
        eh.safe_delete_runtime_files(
            tmp_path,
            "home",
            service_inspector_fn=svc_absent,
            adapter_inspector_fn=adp_absent,
            win32_ops=reparse_ops,
        )
    assert dpapi_file.exists()

    # 6. Deletes via handle only when both authoritative probes confirm absence
    res_ok = eh.safe_delete_runtime_files(
        tmp_path,
        "home",
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
    )
    assert res_ok.deleted is True
    assert res_ok.retained_path == ""
    assert not dpapi_file.exists() and not owner_file.exists()


def test_safe_delete_runtime_files_post_check_rejects_dangling_reparse_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32":
        pytest.skip("Real Win32 dangling reparse-point check requires Windows.")

    fake_ops = _FakeProtectedWin32Ops()
    svc_absent = lambda name: eh.ServiceInspection(exists=False, service_name=name, state_code=0, state_name="ABSENT")
    adp_absent = lambda _tun: eh.AdapterInspection(checked=True, present=False)

    # 1. Dangling NTFS junction: Path.exists() is False, but handle check MUST fail closed
    dangling_target = tmp_path / "gone_target"
    dangling_target.mkdir()
    dangling_dpapi = tmp_path / "home.conf.dpapi"
    mk = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(dangling_dpapi), str(dangling_target)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if mk.returncode == 0:
        dangling_target.rmdir()
        try:
            # Verify Python's Path.exists() reports the dangling junction as absent!
            assert dangling_dpapi.exists() is False

            # Handle-based validation must NOT be fooled: must raise UnsafeRuntimeDirectoryError
            with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
                eh.assert_safe_regular_file(dangling_dpapi, allow_missing=True)

            # Simulate post-delete TOCTOU: delete step skipped, final verification must reject dangling junction
            monkeypatch.setattr(eh, "delete_safe_regular_file", lambda *_a, **_kw: True)
            with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
                eh.safe_delete_runtime_files(
                    tmp_path,
                    "home",
                    service_inspector_fn=svc_absent,
                    adapter_inspector_fn=adp_absent,
                    win32_ops=fake_ops,
                )
        finally:
            subprocess.run(["cmd.exe", "/c", "rmdir", str(dangling_dpapi)], shell=False, check=False)

    # 2. If regular file unexpectedly still remains after delete call, post-check returns retained
    monkeypatch.undo()
    leftover = tmp_path / "leftover.conf.dpapi"
    leftover.write_bytes(b"still-here")
    monkeypatch.setattr(eh, "delete_safe_regular_file", lambda *_a, **_kw: True)
    res_leftover = eh.safe_delete_runtime_files(
        tmp_path,
        "leftover",
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
    )
    assert res_leftover.deleted is False
    assert res_leftover.retained_path == str(leftover.resolve())
    assert "still exist" in res_leftover.reason.lower()


def test_protect_runtime_config_uses_machine_scope_and_tunnel_name(tmp_path: Path) -> None:
    conf, fake_priv = _dummy_conf()
    captured: list[tuple[str, bool]] = []

    def fake_protect(data: bytes, descr: str, local_machine: bool) -> bytes:
        captured.append((descr, local_machine))
        return b"MACHINE_DPAPI:" + data[::-1]

    blob = eh.protect_runtime_config(conf.encode("utf-8"), "work-vpn", protect_fn=fake_protect)
    assert captured == [("work-vpn", True)]
    assert fake_priv.encode("utf-8") not in blob


def test_verify_service_ownership_checks_all_four_factors(tmp_path: Path) -> None:
    fake_ops = _FakeProtectedWin32Ops()
    wg_exe = tmp_path / "wireguard.exe"
    wg_exe.write_bytes(b"MZ")
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir()
    dpapi_path = runtime_dir / "home.conf.dpapi"
    dpapi_path.write_bytes(b"dpapi-blob")
    dpapi_hash = hashlib.sha256(dpapi_path.read_bytes()).hexdigest()

    owner_path = runtime_dir / "home.owner.json"
    owner_path.write_text(
        json.dumps(
            {
                "managed_by": "MyTunnel",
                "tunnel_name": "home",
                "service_name": "WireGuardTunnel$home",
                "runtime_dpapi_sha256": dpapi_hash,
            }
        ),
        encoding="utf-8",
    )

    valid_inspection = eh.ServiceInspection(
        exists=True,
        service_name="WireGuardTunnel$home",
        state_code=eh.SERVICE_RUNNING,
        state_name="RUNNING",
        binary_path=f'"{wg_exe}" /tunnelservice "{dpapi_path}"',
        start_name="LocalSystem",
    )
    ok, _reason = eh.verify_service_ownership("home", valid_inspection, wg_exe, runtime_dir, win32_ops=fake_ops)
    assert ok is True

    # Real non-admin runtime dir must fail closed when no mock win32_ops is provided
    if sys.platform == "win32":
        ok_unsafe, reason_unsafe = eh.verify_service_ownership("home", valid_inspection, wg_exe, runtime_dir)
        assert ok_unsafe is False
        assert "unsafe owner" in reason_unsafe.lower()

    # Mismatched SCM service_name must be rejected
    bad_svc_name = eh.ServiceInspection(
        exists=True,
        service_name="WireGuardTunnel$other",
        state_code=eh.SERVICE_RUNNING,
        state_name="RUNNING",
        binary_path=f'"{wg_exe}" /tunnelservice "{dpapi_path}"',
        start_name="LocalSystem",
    )
    ok_svc, reason_svc = eh.verify_service_ownership("home", bad_svc_name, wg_exe, runtime_dir, win32_ops=fake_ops)
    assert ok_svc is False
    assert "service name" in reason_svc.lower()

    # Empty or non-LocalSystem start_name must be rejected
    bad_account = eh.ServiceInspection(
        exists=True,
        service_name="WireGuardTunnel$home",
        state_code=eh.SERVICE_RUNNING,
        state_name="RUNNING",
        binary_path=f'"{wg_exe}" /tunnelservice "{dpapi_path}"',
        start_name="",
    )
    ok_acct, reason_acct = eh.verify_service_ownership("home", bad_account, wg_exe, runtime_dir, win32_ops=fake_ops)
    assert ok_acct is False
    assert "localsystem" in reason_acct.lower()

    # External WireGuard service pointing to Data\Configurations must be rejected
    external_inspection = eh.ServiceInspection(
        exists=True,
        service_name="WireGuardTunnel$home",
        state_code=eh.SERVICE_RUNNING,
        state_name="RUNNING",
        binary_path=f'"{wg_exe}" /tunnelservice "C:\\Program Files\\WireGuard\\Data\\Configurations\\home.conf.dpapi"',
        start_name="LocalSystem",
    )
    ok_ext, reason_ext = eh.verify_service_ownership("home", external_inspection, wg_exe, runtime_dir, win32_ops=fake_ops)
    assert ok_ext is False
    assert "outside MyTunnel" in reason_ext

    # Reparse-point .owner.json must be rejected
    reparse_owner_ops = _FakeProtectedWin32Ops(reparse_paths={owner_path.resolve()})
    ok_rep, reason_rep = eh.verify_service_ownership("home", valid_inspection, wg_exe, runtime_dir, win32_ops=reparse_owner_ops)
    assert ok_rep is False
    assert "reparse" in reason_rep.lower()

    # Invalid sha256 format in metadata must be rejected
    owner_path.write_text(
        json.dumps(
            {
                "managed_by": "MyTunnel",
                "tunnel_name": "home",
                "service_name": "WireGuardTunnel$home",
                "runtime_dpapi_sha256": "not-sha256",
            }
        ),
        encoding="utf-8",
    )
    ok_fmt, _ = eh.verify_service_ownership("home", valid_inspection, wg_exe, runtime_dir, win32_ops=fake_ops)
    assert ok_fmt is False

    # Restore valid metadata, then tamper DPAPI blob -> hash mismatch must be rejected
    owner_path.write_text(
        json.dumps(
            {
                "managed_by": "MyTunnel",
                "tunnel_name": "home",
                "service_name": "WireGuardTunnel$home",
                "runtime_dpapi_sha256": dpapi_hash,
            }
        ),
        encoding="utf-8",
    )
    dpapi_path.write_bytes(b"tampered-blob")
    ok_hash, reason_hash = eh.verify_service_ownership("home", valid_inspection, wg_exe, runtime_dir, win32_ops=fake_ops)
    assert ok_hash is False
    assert "hash" in reason_hash.lower()


def test_pipe_framing_and_server_pid_verification() -> None:
    payload = b"hello-pipe"
    framed = eh.frame_pipe_message(payload)
    offset = 0

    def read_exact(n: int) -> bytes:
        nonlocal offset
        chunk = framed[offset : offset + n]
        offset += n
        return chunk

    assert eh.read_framed_pipe_message(read_exact) == payload

    # Oversized length prefix rejected
    with pytest.raises(eh.HelperError):
        eh.read_framed_pipe_message(lambda _n: b"\x01\x00\x00\x00")

    # Server PID verification
    class FakePipeKernel32:
        def __init__(self, pid: int) -> None:
            self._pid = pid

        def GetNamedPipeServerProcessId(self, _handle: int, pid_out: object) -> int:
            pid_out._obj.value = self._pid  # type: ignore[attr-defined]
            return 1

    eh.verify_named_pipe_server_pid(123, expected_gui_pid=4567, kernel32=FakePipeKernel32(4567))
    with pytest.raises(eh.HelperError):
        eh.verify_named_pipe_server_pid(123, expected_gui_pid=4567, kernel32=FakePipeKernel32(9999))


def test_cli_step2_rejects_invalid_requests_and_returns_not_implemented_for_connect() -> None:
    # Invalid tunnel name rejected cleanly
    rc_bad = eh.main(["--action", "connect", "--tunnel", "../bad"])
    assert rc_bad == eh.EXIT_INVALID_REQUEST

    # Invalid pipe name rejected cleanly
    rc_pipe = eh.main(["--action", "connect", "--tunnel", "good", "--pipe", r"\\.\pipe\evil"])
    assert rc_pipe == eh.EXIT_INVALID_REQUEST

    # Valid connect without --pipe returns explicit EXIT_NOT_IMPLEMENTED in CLI mode
    rc_connect = eh.main(["--action", "connect", "--tunnel", "good"])
    assert rc_connect == eh.EXIT_NOT_IMPLEMENTED

    # IPC mode without valid pipe/gui-pid rejects cleanly
    rc_ipc_bad = eh.main(["--action", "ipc", "--pipe", r"\\.\pipe\MyTunnelElev_" + ("a" * 32), "--gui-pid", "0"])
    assert rc_ipc_bad == eh.EXIT_INVALID_REQUEST


def test_step3_helper_connect_disconnect_status_and_ipc_validation(tmp_path: Path) -> None:
    conf, fake_priv = _dummy_conf()
    conf_bytes = conf.encode("utf-8")

    # 1. Config validation in helper blocks unsafe directives without leaking private keys
    with pytest.raises(eh.HelperError) as cfg_exc:
        eh.validate_and_normalize_connect_config(conf + "\nPostUp = calc.exe\n")
    assert cfg_exc.value.exit_code == eh.EXIT_CONFIG_VALIDATION
    assert fake_priv not in str(cfg_exc.value)

    # 2. Trusted wireguard.exe resolution rejects paths outside ProgramFiles
    pf_dir = tmp_path / "ProgramFiles"
    wg_dir = pf_dir / "WireGuard"
    wg_dir.mkdir(parents=True)
    wg_exe = wg_dir / "wireguard.exe"
    wg_exe.write_bytes(b"MZ")
    evil_dir = tmp_path / "OtherDir" / "WireGuard"
    evil_dir.mkdir(parents=True)
    (evil_dir / "wireguard.exe").write_bytes(b"MZ")

    assert eh.resolve_trusted_wireguard_exe(
        program_files_roots=(pf_dir,),
        acl_check_fn=lambda _p: None,
        exe_acl_check_fn=lambda _p: None,
    ) == wg_exe
    with pytest.raises(eh.HelperError):
        eh.resolve_trusted_wireguard_exe(
            program_files_roots=(tmp_path / "EmptyPF",),
            acl_check_fn=lambda _p: None,
            exe_acl_check_fn=lambda _p: None,
        )

    # 3. Handle-based runtime write/read/ownership/connect/disconnect with mocked Win32 dir + probes
    if sys.platform != "win32":
        return

    fake_ops = _FakeProtectedWin32Ops()
    progdata = tmp_path / "ProgramData"
    progdata.mkdir()

    service_installed = {"on": False}
    adapter_present = {"on": False}

    def _svc_probe(svc_name: str) -> eh.ServiceInspection:
        if service_installed["on"]:
            dp = progdata / "MyTunnel" / "runtime" / "home.conf.dpapi"
            return eh.ServiceInspection(
                exists=True,
                service_name=svc_name,
                state_code=eh.SERVICE_RUNNING,
                state_name="RUNNING",
                binary_path=f'"{wg_exe}" /tunnelservice "{dp}"',
                start_name="LocalSystem",
            )
        return eh.ServiceInspection(exists=False, service_name=svc_name, state_code=0, state_name="ABSENT")

    def _adp_probe(_tun: str) -> eh.AdapterInspection:
        return eh.AdapterInspection(checked=True, present=adapter_present["on"])

    def _fake_runner(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "/installtunnelservice" in cmd:
            service_installed["on"] = True
            adapter_present["on"] = True
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        if "/uninstalltunnelservice" in cmd:
            service_installed["on"] = False
            adapter_present["on"] = False
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="err")

    connect_res = eh.execute_connect_operation(
        "home",
        conf_bytes,
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=_svc_probe,
        adapter_inspector_fn=_adp_probe,
        protect_fn=lambda d, desc, lm: b"DPAPI_" + desc.encode() + b":" + d[::-1],
        runner_fn=_fake_runner,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=2,
    )
    assert connect_res.outcome == "connect_ok"
    assert connect_res.success is True
    assert connect_res.service_state == "RUNNING"
    assert connect_res.adapter_present is True
    dpapi_path = progdata / "MyTunnel" / "runtime" / "home.conf.dpapi"
    owner_path = progdata / "MyTunnel" / "runtime" / "home.owner.json"
    assert dpapi_path.exists() and owner_path.exists()
    assert fake_priv.encode("utf-8") not in dpapi_path.read_bytes()

    # 4. Disconnect deletes runtime files only after verified service + adapter absence
    disc_res = eh.execute_disconnect_operation(
        "home",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=_svc_probe,
        adapter_inspector_fn=_adp_probe,
        runner_fn=_fake_runner,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=2,
    )
    assert disc_res.outcome == "disconnect_ok"
    assert disc_res.success is True
    assert not dpapi_path.exists() and not owner_path.exists()

    # 5. Connect adapter missing after service starts rolls back service + returns adapter_detection_failed
    def _runner_no_adapter(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "/installtunnelservice" in cmd:
            service_installed["on"] = True
            adapter_present["on"] = False
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        if "/uninstalltunnelservice" in cmd:
            service_installed["on"] = False
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="")

    no_adp_res = eh.execute_connect_operation(
        "home",
        conf_bytes,
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=_svc_probe,
        adapter_inspector_fn=_adp_probe,
        protect_fn=lambda d, desc, lm: b"DPAPI_" + desc.encode() + b":" + d[::-1],
        runner_fn=_runner_no_adapter,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=2,
    )
    assert no_adp_res.outcome == "adapter_detection_failed"
    assert no_adp_res.success is False
    assert not service_installed["on"]
    assert not dpapi_path.exists()

    # 6. Process IPC dispatcher rejects bad schema & handles valid STATUS cleanly
    req_ok = json.dumps(
        {
            "version": "1.0",
            "request_id": "a" * 32,
            "session_token": "b" * 64,
            "operation": "STATUS",
            "tunnel_name": "home",
            "payload": {},
        }
    ).encode("utf-8")
    resp_ok = json.loads(
        eh.process_ipc_request_bytes(
            req_ok,
            status_fn=lambda t: eh.execute_status_operation(t, service_inspector_fn=_svc_probe, adapter_inspector_fn=_adp_probe),
        ).decode("utf-8")
    )
    assert resp_ok["outcome"] == "status_ok"
    assert resp_ok["adapter_checked"] is True
    assert resp_ok["request_id"] == "a" * 32
    assert resp_ok["session_token"] == "b" * 64

    # 7. Execute STATUS with inconclusive / failing adapter probe preserves adapter_checked=False
    st_inconclusive = eh.execute_status_operation(
        "home",
        service_inspector_fn=_svc_probe,
        adapter_inspector_fn=lambda _t: eh.AdapterInspection(checked=False, present=False),
    )
    assert st_inconclusive.adapter_checked is False
    assert st_inconclusive.adapter_present is False
    assert st_inconclusive.success is False

    st_boom = eh.execute_status_operation(
        "home",
        service_inspector_fn=_svc_probe,
        adapter_inspector_fn=lambda _t: (_ for _ in ()).throw(RuntimeError("iphlpapi error")),
    )
    assert st_boom.adapter_checked is False and st_boom.adapter_present is False


def test_orphaned_runtime_cleanup_requires_verified_metadata_and_hash(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Real Win32 handle-based orphan cleanup requires Windows.")

    fake_ops = _FakeProtectedWin32Ops()
    wg_dir = tmp_path / "PF" / "WireGuard"
    wg_dir.mkdir(parents=True)
    wg_exe = wg_dir / "wireguard.exe"
    wg_exe.write_bytes(b"MZ")

    progdata = tmp_path / "ProgramData"
    runtime_dir = progdata / "MyTunnel" / "runtime"
    runtime_dir.mkdir(parents=True)

    svc_absent = lambda name: eh.ServiceInspection(False, name, 0, "ABSENT")
    adp_absent = lambda _tun: eh.AdapterInspection(checked=True, present=False)

    dpapi_path = runtime_dir / "orphan.conf.dpapi"
    owner_path = runtime_dir / "orphan.owner.json"
    dpapi_bytes = b"DPAPI_ORPHAN_BLOB"
    valid_hash = hashlib.sha256(dpapi_bytes).hexdigest()

    # 1. Missing .owner.json -> refuse to delete .conf.dpapi
    dpapi_path.write_bytes(dpapi_bytes)
    res_no_meta = eh.execute_disconnect_operation(
        "orphan",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=1,
    )
    assert res_no_meta.outcome == "cleanup_failed" and res_no_meta.runtime_file_retained is True
    assert dpapi_path.exists()

    # 2. Corrupted JSON in .owner.json -> refuse deletion
    owner_path.write_text("{corrupt", encoding="utf-8")
    res_corrupt = eh.execute_disconnect_operation(
        "orphan",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=1,
    )
    assert res_corrupt.outcome == "cleanup_failed" and dpapi_path.exists()

    # 3. Hash mismatch / mismatched tunnel marker -> refuse deletion
    owner_path.write_text(
        json.dumps(
            {
                "managed_by": "MyTunnel",
                "tunnel_name": "orphan",
                "service_name": "WireGuardTunnel$orphan",
                "runtime_dpapi_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    res_hash = eh.execute_disconnect_operation(
        "orphan",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=1,
    )
    assert res_hash.outcome == "cleanup_failed" and dpapi_path.exists() and owner_path.exists()

    # 4. Inconclusive runtime_dir safety (unsafe owner) -> refuse deletion
    owner_path.write_text(
        json.dumps(
            {
                "managed_by": "MyTunnel",
                "tunnel_name": "orphan",
                "service_name": "WireGuardTunnel$orphan",
                "runtime_dpapi_sha256": valid_hash,
            }
        ),
        encoding="utf-8",
    )
    res_unsafe_dir = eh.execute_disconnect_operation(
        "orphan",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=_FakeProtectedWin32Ops(unsafe_dirs={runtime_dir}),
        sleep_fn=lambda _s: None,
        poll_attempts=1,
    )
    assert res_unsafe_dir.outcome == "cleanup_failed" and dpapi_path.exists() and owner_path.exists()

    # 5. Valid matching ownership metadata + SHA-256 + confirmed absence -> deletes cleanly
    res_valid = eh.execute_disconnect_operation(
        "orphan",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=1,
    )
    assert res_valid.outcome == "disconnect_ok" and res_valid.success is True
    assert not dpapi_path.exists() and not owner_path.exists()

    # 6. Already empty runtime dir (no files) -> returns disconnect_ok cleanly
    res_empty = eh.execute_disconnect_operation(
        "orphan",
        program_data_root=progdata,
        wireguard_exe_fn=lambda: wg_exe,
        service_inspector_fn=svc_absent,
        adapter_inspector_fn=adp_absent,
        win32_ops=fake_ops,
        sleep_fn=lambda _s: None,
        poll_attempts=1,
    )
    assert res_empty.outcome == "disconnect_ok" and res_empty.success is True


def test_helper_overlapped_ipc_read_timeout_partial_oversized_and_cleanup() -> None:
    import ctypes
    import struct

    class _FakeOverlappedKernel32:
        def __init__(self, chunks: list[bytes], *, timeout_on_read: bool = False, io_pending_once: bool = False) -> None:
            self._buf = bytearray(b"".join(chunks))
            self._pos = 0
            self._timeout = timeout_on_read
            self._aborted = False
            self._pending_once = io_pending_once
            self._pending_used = False
            self._pending_target: object | None = None
            self._pending_max = 0
            self.written = bytearray()
            self.closed_handles: list[int] = []
            self.cancelled_handles: list[int] = []
            self._last_err = 0

        def get_last_error(self) -> int:
            return self._last_err

        def GetNamedPipeServerProcessId(self, _h: int, pid_out: object) -> int:
            pid_out._obj.value = 1234  # type: ignore[attr-defined]
            return 1

        def CreateEventW(self, *_args: object) -> int:
            return 77

        def ResetEvent(self, _ev: int) -> int:
            return 1

        def ReadFile(self, _h: int, buf: object, n: int, read_out: object, _ov: object) -> int:
            if self._timeout or (self._pending_once and not self._pending_used):
                self._pending_used = True
                self._pending_target = buf
                self._pending_max = n
                self._last_err = eh.ERROR_IO_PENDING
                return 0
            avail = self._buf[self._pos : self._pos + n]
            self._pos += len(avail)
            for idx, b in enumerate(avail):
                buf[idx] = b  # type: ignore[index]
            read_out._obj.value = len(avail)  # type: ignore[attr-defined]
            return 1

        def WaitForSingleObject(self, _ev: int, _ms: int) -> int:
            if self._aborted:
                return eh.WAIT_OBJECT_0
            if self._timeout:
                return eh.WAIT_TIMEOUT
            return eh.WAIT_OBJECT_0

        def GetOverlappedResult(self, _h: int, _ov: object, xfer_out: object, _wait: int) -> int:
            if self._aborted:
                self._last_err = eh.ERROR_OPERATION_ABORTED
                return 0
            if self._timeout:
                return 0
            avail = self._buf[self._pos : self._pos + min(2, self._pending_max)]
            self._pos += len(avail)
            for idx, b in enumerate(avail):
                self._pending_target[idx] = b  # type: ignore[index]
            xfer_out._obj.value = len(avail)  # type: ignore[attr-defined]
            return 1

        def CancelIoEx(self, h: int, _ov: object) -> int:
            self.cancelled_handles.append(h)
            self._aborted = True
            return 1

        def WriteFile(self, _h: int, c_buf: object, n: int, written_out: object, _ov: object) -> int:
            self.written.extend(ctypes.string_at(c_buf, n))  # type: ignore[arg-type]
            written_out._obj.value = n  # type: ignore[attr-defined]
            return 1

        def CloseHandle(self, h: int) -> int:
            self.closed_handles.append(h)
            return 1

    # 1. Timeout triggers CancelIoEx -> ERROR_OPERATION_ABORTED, closes pipe (55) then event (77)
    k_to = _FakeOverlappedKernel32([], timeout_on_read=True)
    with pytest.raises(eh.HelperError, match="Timed out"):
        eh._execute_ipc_handle_exchange(55, 1234, kernel32=k_to, io_timeout_s=0.2)
    assert k_to.cancelled_handles == [55]
    assert k_to.closed_handles == [55, 77]

    # 2. Partial / truncated frame containing secrets closes handles without leaking request data
    _conf, priv_secret = _dummy_conf()
    partial_payload = f"PrivateKey = {priv_secret}\nsession_token=deadbeef".encode("utf-8")
    partial_frame = struct.pack("!I", 200) + partial_payload
    k_part = _FakeOverlappedKernel32([partial_frame])
    with pytest.raises(eh.HelperError, match="before complete frame") as part_exc:
        eh._execute_ipc_handle_exchange(55, 1234, kernel32=k_part, io_timeout_s=1.0)
    assert priv_secret not in str(part_exc.value)
    assert "deadbeef" not in str(part_exc.value)
    assert set(k_part.closed_handles) == {55, 77}

    # 3. Oversized length prefix rejected cleanly before payload read; handles closed
    oversized_hdr = struct.pack("!I", eh.MAX_PIPE_PAYLOAD_BYTES + 1) + b"ignored"
    k_big = _FakeOverlappedKernel32([oversized_hdr])
    with pytest.raises(eh.HelperError, match="outside allowed range"):
        eh._execute_ipc_handle_exchange(55, 1234, kernel32=k_big, io_timeout_s=1.0)
    assert set(k_big.closed_handles) == {55, 77}

    # 4. Successful framed request (exercising ERROR_IO_PENDING -> WAIT_OBJECT_0 -> GetOverlappedResult)
    req_bytes = json.dumps(
        {
            "version": "1.0",
            "request_id": "a" * 32,
            "session_token": "b" * 64,
            "operation": "STATUS",
            "tunnel_name": "home",
            "payload": {},
        }
    ).encode("utf-8")
    good_frame = eh.frame_pipe_message(req_bytes)
    k_ok = _FakeOverlappedKernel32([good_frame], io_pending_once=True)
    res_ok = eh._execute_ipc_handle_exchange(
        55,
        1234,
        kernel32=k_ok,
        process_request_fn=lambda raw: eh.process_ipc_request_bytes(
            raw,
            status_fn=lambda t: eh.HelperResultPayload(
                outcome="status_ok",
                success=True,
                tunnel_name=t,
                service_state="ABSENT",
                adapter_present=False,
                adapter_checked=True,
                exit_code=0,
                detail="Absent.",
            ),
        ),
        io_timeout_s=2.0,
    )
    assert res_ok.outcome == "status_ok"
    assert res_ok.adapter_checked is True
    assert len(k_ok.written) > 4
    assert set(k_ok.closed_handles) == {55, 77}


def test_overlapped_read_and_write_cancellation_lifecycle_and_resource_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mocked kernel32 lifecycle tests (distinct from live Win32 integration testing)."""
    import ctypes
    import gc
    import weakref

    monkeypatch.setattr(eh, "_UNRESOLVED_OVERLAPPED_RETAINED", [])
    exit_calls: list[int] = []
    monkeypatch.setattr(eh.os, "_exit", lambda code: exit_calls.append(code))

    class _LifecycleKernel32:
        def __init__(
            self,
            *,
            timeout_op: str | None,
            cancel_ok: bool = True,
            cancel_err: int = 0,
            cancel_wait_rc: int = eh.WAIT_OBJECT_0,
            gor_ok_after_cancel: bool = False,
            gor_err_after_cancel: int = eh.ERROR_OPERATION_ABORTED,
            read_frame: bytes = b"",
        ) -> None:
            self.timeout_op = timeout_op
            self.cancel_ok = cancel_ok
            self.cancel_err = cancel_err
            self.cancel_wait_rc = cancel_wait_rc
            self.gor_ok_after_cancel = gor_ok_after_cancel
            self.gor_err_after_cancel = gor_err_after_cancel
            self._read_buf = bytearray(read_frame)
            self._read_pos = 0
            self._last_err = 0
            self._in_cancel_phase = False
            self.trace: list[str] = []
            self.wait_timeouts_ms: list[int] = []
            self.cancel_wait_ms_observed: list[int] = []
            self.ov_addresses: list[int] = []
            self.buf_addresses: list[int] = []
            self.ov_weakrefs: list[weakref.ref[object]] = []
            self.buf_weakrefs: list[weakref.ref[object]] = []
            self.closed_at_gor: list[int] = []
            self.closed_handles: list[int] = []
            self.pending_ov_ptr: int | None = None
            self.reset_after_pending = False

        def get_last_error(self) -> int:
            return self._last_err

        def GetNamedPipeServerProcessId(self, _h: int, pid_out: object) -> int:
            pid_out._obj.value = 1234  # type: ignore[attr-defined]
            return 1

        def CreateEventW(self, *_args: object) -> int:
            self.trace.append("CreateEventW")
            return 77

        def ResetEvent(self, _ev: int) -> int:
            if self.pending_ov_ptr is not None:
                self.reset_after_pending = True
            self.trace.append("ResetEvent")
            return 1

        def ReadFile(self, _h: int, buf: object, n: int, read_out: object, ov_ptr: object) -> int:
            ov_obj = ov_ptr._obj  # type: ignore[attr-defined]
            ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
            buf_addr = ctypes.addressof(buf)  # type: ignore[arg-type]
            self.ov_addresses.append(ov_addr)
            self.buf_addresses.append(buf_addr)
            self.ov_weakrefs.append(weakref.ref(ov_obj))
            self.buf_weakrefs.append(weakref.ref(buf))
            self.trace.append("ReadFile")
            if self.timeout_op == "read":
                self.pending_ov_ptr = ov_addr
                self._last_err = eh.ERROR_IO_PENDING
                return 0
            avail = self._read_buf[self._read_pos : self._read_pos + n]
            self._read_pos += len(avail)
            for idx, b in enumerate(avail):
                buf[idx] = b  # type: ignore[index]
            read_out._obj.value = len(avail)  # type: ignore[attr-defined]
            return 1

        def WriteFile(self, _h: int, buf: object, n: int, write_out: object, ov_ptr: object) -> int:
            ov_obj = ov_ptr._obj  # type: ignore[attr-defined]
            ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
            buf_addr = ctypes.addressof(buf)  # type: ignore[arg-type]
            self.ov_addresses.append(ov_addr)
            self.buf_addresses.append(buf_addr)
            self.ov_weakrefs.append(weakref.ref(ov_obj))
            self.buf_weakrefs.append(weakref.ref(buf))
            self.trace.append("WriteFile")
            if self.timeout_op == "write":
                self.pending_ov_ptr = ov_addr
                self._last_err = eh.ERROR_IO_PENDING
                return 0
            write_out._obj.value = n  # type: ignore[attr-defined]
            return 1

        def WaitForSingleObject(self, _ev: int, ms: int) -> int:
            self.wait_timeouts_ms.append(ms)
            if not self._in_cancel_phase:
                self.trace.append("Wait_Normal_TIMEOUT")
                return eh.WAIT_TIMEOUT
            self.cancel_wait_ms_observed.append(ms)
            self.trace.append(f"Wait_Cancel_{self.cancel_wait_rc}")
            return self.cancel_wait_rc

        def CancelIoEx(self, _h: int, ov_ptr: object) -> int:
            ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
            assert ov_addr == self.pending_ov_ptr
            assert len(self.closed_handles) == 0  # Handle & event MUST still be open
            self._in_cancel_phase = True
            self.trace.append("CancelIoEx")
            if not self.cancel_ok:
                self._last_err = self.cancel_err
                return 0
            return 1

        def GetOverlappedResult(self, _h: int, ov_ptr: object, xfer_out: object, _wait: int) -> int:
            ov_addr = ctypes.cast(ov_ptr, ctypes.c_void_p).value or 0  # type: ignore[arg-type]
            assert ov_addr == self.pending_ov_ptr
            self.closed_at_gor = list(self.closed_handles)
            self.trace.append("GetOverlappedResult")
            if self.gor_ok_after_cancel:
                self.pending_ov_ptr = None
                xfer_out._obj.value = 4  # type: ignore[attr-defined]
                return 1
            if self.gor_err_after_cancel != eh.ERROR_IO_INCOMPLETE:
                self.pending_ov_ptr = None
            self._last_err = self.gor_err_after_cancel
            return 0

        def CloseHandle(self, h: int) -> int:
            self.trace.append(f"CloseHandle_{h}")
            self.closed_handles.append(h)
            return 1

    def _status_frame() -> bytes:
        req_bytes = json.dumps(
            {
                "version": "1.0",
                "request_id": "a" * 32,
                "session_token": "b" * 64,
                "operation": "STATUS",
                "tunnel_name": "home",
                "payload": {},
            }
        ).encode("utf-8")
        return eh.frame_pipe_message(req_bytes)

    def _dispatch_ok(raw: bytes) -> bytes:
        return eh.process_ipc_request_bytes(
            raw,
            status_fn=lambda t: eh.HelperResultPayload(
                outcome="status_ok",
                success=True,
                tunnel_name=t,
                service_state="ABSENT",
                adapter_present=False,
                adapter_checked=True,
                exit_code=0,
                detail="OK",
            ),
        )

    # 1. Cancellation API failure (ERROR_ACCESS_DENIED) followed by successful completion detection
    #    MUST use bounded `cancel_wait_ms` (not 0), preserve Win32 error 5, close [55, 77], NOT exit.
    exit_calls.clear()
    retained_case1: list[tuple[object, object]] = []
    k_c_fail_done = _LifecycleKernel32(
        timeout_op="read",
        cancel_ok=False,
        cancel_err=eh.ERROR_ACCESS_DENIED,
        cancel_wait_rc=eh.WAIT_OBJECT_0,
        gor_ok_after_cancel=True,
    )
    with pytest.raises(eh.HelperError) as exc1:
        eh._execute_ipc_handle_exchange(
            55,
            1234,
            kernel32=k_c_fail_done,
            io_timeout_s=1.0,
            cancel_wait_ms=250,
            retained_pending_ios=retained_case1,
        )
    assert not isinstance(exc1.value, eh.UnresolvedOverlappedIoError)
    assert "CancelIoEx failed (Win32 error 5)" in str(exc1.value)
    assert "completed cleanly" in str(exc1.value)
    assert k_c_fail_done.cancel_wait_ms_observed == [250]  # Bounded wait, never 0!
    assert k_c_fail_done.closed_at_gor == []
    assert k_c_fail_done.closed_handles == [55, 77]
    assert retained_case1 == []
    assert eh._UNRESOLVED_OVERLAPPED_RETAINED == []
    assert exit_calls == []

    # 2. Cancellation API failure (ERROR_ACCESS_DENIED) followed by ERROR_OPERATION_ABORTED (995)
    exit_calls.clear()
    retained_case2: list[tuple[object, object]] = []
    k_c_fail_abort = _LifecycleKernel32(
        timeout_op="read",
        cancel_ok=False,
        cancel_err=eh.ERROR_ACCESS_DENIED,
        cancel_wait_rc=eh.WAIT_OBJECT_0,
        gor_ok_after_cancel=False,
        gor_err_after_cancel=eh.ERROR_OPERATION_ABORTED,
    )
    with pytest.raises(eh.HelperError) as exc2:
        eh._execute_ipc_handle_exchange(
            55,
            1234,
            kernel32=k_c_fail_abort,
            io_timeout_s=1.0,
            cancel_wait_ms=300,
            retained_pending_ios=retained_case2,
        )
    assert not isinstance(exc2.value, eh.UnresolvedOverlappedIoError)
    assert "CancelIoEx failed (Win32 error 5)" in str(exc2.value)
    assert "completed with ERROR_OPERATION_ABORTED" in str(exc2.value)
    assert k_c_fail_abort.cancel_wait_ms_observed == [300]
    assert k_c_fail_abort.closed_handles == [55, 77]
    assert retained_case2 == []
    assert eh._UNRESOLVED_OVERLAPPED_RETAINED == []
    assert exit_calls == []

    # 3. Cancellation completion timeout (CancelIoEx succeeds, Wait returns WAIT_TIMEOUT)
    #    MUST raise UnresolvedOverlappedIoError, NOT claim cancellation succeeded, keep (ov, buf) & event alive, and invoke os._exit
    exit_calls.clear()
    retained_case3: list[tuple[object, object]] = []
    k_cancel_timeout = _LifecycleKernel32(
        timeout_op="read",
        cancel_ok=True,
        cancel_wait_rc=eh.WAIT_TIMEOUT,
    )
    with pytest.raises(eh.UnresolvedOverlappedIoError) as exc3:
        eh._execute_ipc_handle_exchange(
            55,
            1234,
            kernel32=k_cancel_timeout,
            io_timeout_s=1.0,
            cancel_wait_ms=250,
            retained_pending_ios=retained_case3,
        )
    assert "completion could not be confirmed within 250 ms timeout" in str(exc3.value)
    assert k_cancel_timeout.cancel_wait_ms_observed == [250]
    assert exit_calls == [eh.EXIT_UNRESOLVED_IPC_IO]

    # 3b. ERROR_IO_INCOMPLETE after Wait_OBJECT_0 is ALSO unconfirmed completion (never claim completed)
    exit_calls.clear()
    retained_case3b: list[tuple[object, object]] = []
    k_io_incomplete = _LifecycleKernel32(
        timeout_op="read",
        cancel_ok=False,
        cancel_err=eh.ERROR_ACCESS_DENIED,
        cancel_wait_rc=eh.WAIT_OBJECT_0,
        gor_ok_after_cancel=False,
        gor_err_after_cancel=eh.ERROR_IO_INCOMPLETE,
    )
    with pytest.raises(eh.UnresolvedOverlappedIoError) as exc3b:
        eh._execute_ipc_handle_exchange(
            55,
            1234,
            kernel32=k_io_incomplete,
            io_timeout_s=1.0,
            cancel_wait_ms=250,
            retained_pending_ios=retained_case3b,
        )
    assert "CancelIoEx failed (Win32 error 5)" in str(exc3b.value)
    assert "ERROR_IO_INCOMPLETE" in str(exc3b.value)
    assert exit_calls == [eh.EXIT_UNRESOLVED_IPC_IO]

    # 4 & 5. Unconfirmed I/O never releases OVERLAPPED or buffer even AFTER pipe handle closes + GC,
    #        and pipe-handle closure (CloseHandle_55) is NOT treated as completion proof.
    gc.collect()
    assert len(retained_case3) == 1
    assert len(retained_case3b) == 1
    assert k_cancel_timeout.ov_weakrefs[0]() is not None
    assert k_cancel_timeout.buf_weakrefs[0]() is not None
    assert k_io_incomplete.ov_weakrefs[0]() is not None
    assert k_io_incomplete.buf_weakrefs[0]() is not None
    # Verify event_handle (77) was NOT closed on unconfirmed I/O, even though pipe handle (55) closed:
    assert k_cancel_timeout.closed_handles == [55]
    assert k_io_incomplete.closed_handles == [55]
    assert 77 not in k_cancel_timeout.closed_handles
    assert 77 not in k_io_incomplete.closed_handles
    # Process-level registry still holds all unconfirmed (ov, buf, event_handle) tuples:
    assert len(eh._UNRESOLVED_OVERLAPPED_RETAINED) == 2

    # Explicitly trace ordering: CloseHandle_55 runs, yet retained_case5 stays populated and os._exit runs AFTER CloseHandle_55!
    trace_steps: list[str] = []
    retained_case5: list[tuple[object, object]] = []
    k_pipe_close_not_proof = _LifecycleKernel32(
        timeout_op="write",
        cancel_ok=False,
        cancel_err=eh.ERROR_ACCESS_DENIED,
        cancel_wait_rc=eh.WAIT_TIMEOUT,
        read_frame=_status_frame(),
    )

    def _recording_exit(code: int, _msg: str) -> None:
        trace_steps.append(f"terminal_exit_{code}_retained={len(retained_case5)}")

    with pytest.raises(eh.UnresolvedOverlappedIoError):
        eh._execute_ipc_handle_exchange(
            55,
            1234,
            kernel32=k_pipe_close_not_proof,
            process_request_fn=_dispatch_ok,
            io_timeout_s=2.0,
            cancel_wait_ms=150,
            retained_pending_ios=retained_case5,
            unresolved_terminal_fn=_recording_exit,
        )
    gc.collect()
    assert k_pipe_close_not_proof.closed_handles == [55]  # Event handle 77 NOT closed
    assert len(retained_case5) == 1  # NOT cleared when CloseHandle(55) ran!
    assert k_pipe_close_not_proof.ov_weakrefs[-1]() is not None
    assert k_pipe_close_not_proof.buf_weakrefs[-1]() is not None
    assert trace_steps == [f"terminal_exit_{eh.EXIT_UNRESOLVED_IPC_IO}_retained=1"]
    assert k_pipe_close_not_proof.trace[-1] == "CloseHandle_55"

    # Also verify main() refuses normal exit if UnresolvedOverlappedIoError is raised
    exit_calls.clear()
    monkeypatch.setattr(
        eh,
        "run_helper",
        lambda _args: (_ for _ in ()).throw(eh.UnresolvedOverlappedIoError("unresolved test")),
    )
    eh.main(["--action", "ipc", "--pipe", r"\\.\pipe\MyTunnelElev_" + "0" * 32, "--gui-pid", "1234"])
    assert exit_calls == [eh.EXIT_UNRESOLVED_IPC_IO]

    # 6. Clean completion (both normal STATUS round-trip and clean ERROR_OPERATION_ABORTED cancel)
    #    closes resources in order [55, 77] and leaves _UNRESOLVED_OVERLAPPED_RETAINED unchanged.
    exit_calls.clear()
    before_retained_count = len(eh._UNRESOLVED_OVERLAPPED_RETAINED)
    k_clean_abort = _LifecycleKernel32(
        timeout_op="write",
        cancel_ok=True,
        gor_ok_after_cancel=False,
        gor_err_after_cancel=eh.ERROR_OPERATION_ABORTED,
        read_frame=_status_frame(),
    )
    retained_clean_abort: list[tuple[object, object]] = []
    with pytest.raises(eh.HelperError, match="ERROR_OPERATION_ABORTED"):
        eh._execute_ipc_handle_exchange(
            55,
            1234,
            kernel32=k_clean_abort,
            process_request_fn=_dispatch_ok,
            io_timeout_s=2.0,
            cancel_wait_ms=250,
            retained_pending_ios=retained_clean_abort,
        )
    assert k_clean_abort.closed_at_gor == []
    assert k_clean_abort.closed_handles == [55, 77]
    assert k_clean_abort.trace[-6:] == [
        "Wait_Normal_TIMEOUT",
        "CancelIoEx",
        "Wait_Cancel_0",
        "GetOverlappedResult",
        "CloseHandle_55",
        "CloseHandle_77",
    ]
    assert len(k_clean_abort.ov_addresses) == 3
    assert k_clean_abort.reset_after_pending is False
    assert retained_clean_abort == []
    assert len(eh._UNRESOLVED_OVERLAPPED_RETAINED) == before_retained_count
    assert exit_calls == []

    # 6b. CancelIoEx returning ERROR_NOT_FOUND (completed cleanly) and unexpected Win32 completion error (109)
    k_not_found_done = _LifecycleKernel32(
        timeout_op="read",
        cancel_ok=False,
        cancel_err=eh.ERROR_NOT_FOUND,
        gor_ok_after_cancel=True,
    )
    with pytest.raises(eh.HelperError, match="completed during cancellation"):
        eh._execute_ipc_handle_exchange(55, 1234, kernel32=k_not_found_done, io_timeout_s=1.0, cancel_wait_ms=250)
    assert k_not_found_done.closed_handles == [55, 77]
    assert exit_calls == []

    k_unexpected_comp = _LifecycleKernel32(
        timeout_op="read",
        cancel_ok=True,
        gor_ok_after_cancel=False,
        gor_err_after_cancel=109,
    )
    with pytest.raises(eh.HelperError, match="unexpected Win32 error 109"):
        eh._execute_ipc_handle_exchange(55, 1234, kernel32=k_unexpected_comp, io_timeout_s=1.0, cancel_wait_ms=250)
    assert k_unexpected_comp.closed_handles == [55, 77]
    assert exit_calls == []

    # Clean non-error round-trip (timeout_op=None): also closes [55, 77] in exact order
    k_clean_ok = _LifecycleKernel32(timeout_op=None, read_frame=_status_frame())
    res_clean = eh._execute_ipc_handle_exchange(
        55,
        1234,
        kernel32=k_clean_ok,
        process_request_fn=_dispatch_ok,
        io_timeout_s=2.0,
    )
    assert res_clean.outcome == "status_ok"
    assert k_clean_ok.closed_handles == [55, 77]
    assert k_clean_ok.trace[-2:] == ["CloseHandle_55", "CloseHandle_77"]
    assert exit_calls == []


def test_main_redacts_secrets_in_unexpected_and_helper_error_paths(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _conf, fake_priv = _dummy_conf()

    def _boom_runtime(_args: object) -> eh.HelperResultPayload:
        raise RuntimeError(f"Secret leak! [Interface] PrivateKey = {fake_priv}")

    monkeypatch.setattr(eh, "run_helper", _boom_runtime)
    rc_unexpected = eh.main(["--action", "connect", "--tunnel", "good"])
    captured = capsys.readouterr()
    assert rc_unexpected == eh.EXIT_INVALID_REQUEST
    assert "RuntimeError" in captured.err
    assert fake_priv not in captured.err
    assert "Secret leak" not in captured.err
    assert "[Interface]" not in captured.err

    def _boom_helper(_args: object) -> eh.HelperResultPayload:
        raise eh.HelperError(
            f"[Peer]\nPrivateKey = {fake_priv}",
            exit_code=eh.EXIT_CONFIG_VALIDATION,
        )

    monkeypatch.setattr(eh, "run_helper", _boom_helper)
    rc_helper = eh.main(["--action", "connect", "--tunnel", "good"])
    captured2 = capsys.readouterr()
    assert rc_helper == eh.EXIT_CONFIG_VALIDATION
    assert fake_priv not in captured2.err
    assert "REDACTED" in captured2.err
    assert "\n" not in captured2.err.strip()


def _make_tel_req(
    operation: str,
    tunnel: str,
    *,
    seq: int,
    token: str,
    req_id: str,
    payload: dict[str, object] | None = None,
) -> bytes:
    return json.dumps(
        {
            "version": eh.PROTOCOL_VERSION,
            "request_id": req_id,
            "session_token": token,
            "seq": seq,
            "operation": operation,
            "tunnel_name": tunnel,
            "payload": {} if payload is None else payload,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _make_owned_runtime_fixture(tmp_path: Path) -> tuple[Path, Path, Path, Path, eh.ServiceInspection, _FakeProtectedWin32Ops]:
    pf = tmp_path / "ProgramFiles"
    wg_dir = pf / "WireGuard"
    wg_dir.mkdir(parents=True)
    wg_gui = wg_dir / "wireguard.exe"
    wg_cli = wg_dir / "wg.exe"
    wg_gui.write_bytes(b"MZ-gui")
    wg_cli.write_bytes(b"MZ-cli")

    prog_data = tmp_path / "ProgramData"
    rt_dir = prog_data / "MyTunnel" / "runtime"
    rt_dir.mkdir(parents=True)
    dpapi_bytes = b"DPAPI-BLOB-123"
    dpapi_path = rt_dir / "home-vpn.conf.dpapi"
    dpapi_path.write_bytes(dpapi_bytes)
    owner_path = rt_dir / "home-vpn.owner.json"
    owner_path.write_text(
        json.dumps(
            {
                "managed_by": "MyTunnel",
                "tunnel_name": "home-vpn",
                "service_name": "WireGuardTunnel$home-vpn",
                "runtime_dpapi_sha256": hashlib.sha256(dpapi_bytes).hexdigest(),
            }
        ),
        encoding="utf-8",
    )

    svc = eh.ServiceInspection(
        exists=True,
        service_name="WireGuardTunnel$home-vpn",
        state_code=eh.SERVICE_RUNNING,
        state_name="RUNNING",
        binary_path=f'"{wg_gui}" /tunnelservice "{dpapi_path}"',
        start_name="LocalSystem",
    )

    class _Ops(_FakeProtectedWin32Ops):
        def assert_safe_regular_file(self, path: Path, allow_missing: bool = False) -> bool:
            if path in self.reparse_paths:
                raise eh.UnsafeRuntimeDirectoryError(f"Reparse point: {path}")
            if not path.exists():
                if allow_missing:
                    return False
                raise eh.UnsafeRuntimeDirectoryError(f"Missing: {path}")
            return True

        def read_safe_regular_file_bytes(self, path: Path, max_bytes: int = 1048576) -> bytes:
            data = path.read_bytes()
            assert len(data) <= max_bytes
            return data

    return pf, wg_gui, wg_cli, prog_data, svc, _Ops()


def test_resolve_trusted_wg_exe_and_dacl_validation(tmp_path: Path) -> None:
    pf, wg_gui, wg_cli, _pd, _svc, ops = _make_owned_runtime_fixture(tmp_path)

    # 1. Valid sibling resolution
    resolved = eh.resolve_trusted_wg_exe(
        program_files_roots=(pf,),
        wireguard_exe_fn=lambda: wg_gui,
        win32_ops=ops,
        acl_check_fn=lambda _d: None,
        exe_acl_check_fn=lambda _e: None,
    )
    assert resolved == wg_cli

    # 2. Reparse point on WireGuard directory rejected
    ops.reparse_paths.add(wg_gui.parent)
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
        eh.resolve_trusted_wg_exe(
            program_files_roots=(pf,),
            wireguard_exe_fn=lambda: wg_gui,
            win32_ops=ops,
            acl_check_fn=lambda _d: None,
            exe_acl_check_fn=lambda _e: None,
        )
    ops.reparse_paths.clear()

    # 3. Outside Program Files rejected
    evil_dir = tmp_path / "Evil"
    evil_dir.mkdir()
    evil_gui = evil_dir / "wireguard.exe"
    evil_gui.write_bytes(b"MZ")
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Program Files"):
        eh.resolve_trusted_wg_exe(
            program_files_roots=(pf,),
            wireguard_exe_fn=lambda: evil_gui,
            win32_ops=ops,
            acl_check_fn=lambda _d: None,
            exe_acl_check_fn=lambda _e: None,
        )

    # 4. Missing sibling wg.exe raises EXIT_WG_MISSING
    wg_cli.unlink()
    with pytest.raises(eh.HelperError) as miss_exc:
        eh.resolve_trusted_wg_exe(
            program_files_roots=(pf,),
            wireguard_exe_fn=lambda: wg_gui,
            win32_ops=ops,
            acl_check_fn=lambda _d: None,
            exe_acl_check_fn=lambda _e: None,
        )
    assert miss_exc.value.exit_code == eh.EXIT_WG_MISSING

    # 5. WireGuard directory ACL validator accepts standard Windows 11 Program Files DACL
    valid_aces = [
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001F01FF, eh.TRUSTED_INSTALLER_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001F01FF, eh.SYSTEM_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001F01FF, eh.ADMIN_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE | eh.INHERIT_ONLY_ACE | 0x03, 0x001F01FF, eh.CREATOR_OWNER_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001200A9, "S-1-5-32-545"),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0xA0000000, "S-1-15-2-1"),
    ]
    eh.validate_wireguard_install_dacl_entries(wg_gui.parent, eh.TRUSTED_INSTALLER_SID_STR, valid_aces)

    with pytest.raises(eh.UnsafeRuntimeDirectoryError):
        eh.validate_wireguard_install_dacl_entries(wg_gui.parent, "S-1-5-21-1-2-3-1001", valid_aces)
    with pytest.raises(eh.UnsafeRuntimeDirectoryError):
        eh.validate_wireguard_install_dacl_entries(
            wg_gui.parent,
            eh.SYSTEM_SID_STR,
            valid_aces + [eh.DaclAceInfo(0, 0, 0x00000002, "S-1-5-32-545")],
        )
    with pytest.raises(eh.UnsafeRuntimeDirectoryError):
        eh.validate_wireguard_install_dacl_entries(
            wg_gui.parent,
            eh.SYSTEM_SID_STR,
            [eh.DaclAceInfo(0, 0, 0x001F01FF, eh.CREATOR_OWNER_SID_STR)],
        )


def test_telemetry_command_allowlist_and_bounded_popen_runner(tmp_path: Path) -> None:
    import io

    wg_exe = tmp_path / "wg.exe"
    wg_exe.write_bytes(b"MZ")
    pub = base64.b64encode(b"\x22" * 32).decode("ascii")

    # 1. Exact allowlist
    assert eh.build_telemetry_wg_command(wg_exe, "home-vpn", "latest-handshakes") == [
        str(wg_exe),
        "show",
        "home-vpn",
        "latest-handshakes",
    ]
    assert eh.build_telemetry_wg_command(wg_exe, "home-vpn", "transfer") == [
        str(wg_exe),
        "show",
        "home-vpn",
        "transfer",
    ]
    for bad_sub in ("dump", "showconf", "set", "latest-handshakes extra", "--help", ""):
        with pytest.raises(eh.HelperError) as exc_sub:
            eh.build_telemetry_wg_command(wg_exe, "home-vpn", bad_sub)
        assert exc_sub.value.exit_code == eh.EXIT_TELEMETRY_REJECTED
    with pytest.raises(eh.HelperError):
        eh.build_telemetry_wg_command(tmp_path / "cmd.exe", "home-vpn", "transfer")

    # 2. Fake Popen verifying shell=False, DEVNULL, CREATE_NO_WINDOW, cwd, minimal env
    seen_calls: list[tuple[list[str], dict[str, object]]] = []

    class _FakeProc:
        def __init__(
            self,
            out_data: bytes = b"",
            err_data: bytes = b"",
            *,
            rc: int | None = 0,
            hang: bool = False,
        ) -> None:
            self._out = io.BytesIO(out_data)
            self._err = io.BytesIO(err_data)
            self.stdout = self._out
            self.stderr = self._err
            self.returncode = rc
            self._hang = hang
            self.terminated = False
            self.killed = False

        def poll(self) -> int | None:
            if self._hang and not self.terminated and not self.killed:
                return None
            return self.returncode

        def terminate(self) -> None:
            self.terminated = True
            self.returncode = -15

        def kill(self) -> None:
            self.killed = True
            self.returncode = -9

        def wait(self, timeout: float | None = None) -> int:
            return int(self.returncode or 0)

    def _ok_popen(cmd: list[str], **kwargs: object) -> _FakeProc:
        seen_calls.append((cmd, kwargs))
        return _FakeProc(out_data=f"{pub}\t1700000000\n".encode("ascii"))

    out = eh.run_bounded_wg_telemetry_command(wg_exe, "home-vpn", "latest-handshakes", popen_fn=_ok_popen)
    assert out == f"{pub}\t1700000000\n"
    cmd_seen, kw_seen = seen_calls[0]
    assert cmd_seen == [str(wg_exe), "show", "home-vpn", "latest-handshakes"]
    assert kw_seen["shell"] is False
    assert kw_seen["stdin"] is subprocess.DEVNULL
    assert kw_seen["stdout"] is subprocess.PIPE
    assert kw_seen["stderr"] is subprocess.PIPE
    assert kw_seen["cwd"] == str(wg_exe.parent)
    assert kw_seen["creationflags"] == eh.CREATE_NO_WINDOW
    env_seen = kw_seen["env"]
    assert isinstance(env_seen, dict)
    assert set(env_seen.keys()) == {"SystemRoot", "WINDIR", "PATH"}

    # 3. Stdout overflow terminates and reaps child without leaking raw output
    ov_proc = _FakeProc(out_data=b"A" * 1024, hang=True)
    with pytest.raises(eh.HelperError) as ov_exc:
        eh.run_bounded_wg_telemetry_command(
            wg_exe,
            "home-vpn",
            "transfer",
            max_stdout_bytes=128,
            popen_fn=lambda *_a, **_kw: ov_proc,
        )
    assert ov_exc.value.exit_code == eh.EXIT_TELEMETRY_OUTPUT_LIMIT
    assert ov_proc.terminated or ov_proc.killed
    assert "AAAA" not in str(ov_exc.value)

    # 4. Stderr overflow terminates and reaps child
    err_ov_proc = _FakeProc(err_data=b"E" * 1024, hang=True)
    with pytest.raises(eh.HelperError) as eov_exc:
        eh.run_bounded_wg_telemetry_command(
            wg_exe,
            "home-vpn",
            "transfer",
            max_stderr_bytes=64,
            popen_fn=lambda *_a, **_kw: err_ov_proc,
        )
    assert eov_exc.value.exit_code == eh.EXIT_TELEMETRY_OUTPUT_LIMIT
    assert err_ov_proc.terminated or err_ov_proc.killed

    # 5. Timeout terminates and reaps child
    hang_proc = _FakeProc(hang=True)
    with pytest.raises(eh.HelperError, match="timed out"):
        eh.run_bounded_wg_telemetry_command(
            wg_exe,
            "home-vpn",
            "transfer",
            timeout_s=0.06,
            popen_fn=lambda *_a, **_kw: hang_proc,
        )
    assert hang_proc.terminated or hang_proc.killed

    # 6. Non-zero exit code hides raw stderr/stdout
    fail_proc = _FakeProc(out_data=f"secret {pub}".encode("ascii"), err_data=b"raw-stderr-detail", rc=5)
    with pytest.raises(eh.HelperError) as fail_exc:
        eh.run_bounded_wg_telemetry_command(
            wg_exe, "home-vpn", "transfer", popen_fn=lambda *_a, **_kw: fail_proc
        )
    assert "5" in str(fail_exc.value)
    assert pub not in str(fail_exc.value)
    assert "raw-stderr-detail" not in str(fail_exc.value)

    # 7. Non-ASCII and NUL rejected
    for bad_bytes in (b"\xff\xfe", f"{pub}\x0010\n".encode("ascii"), f"{pub}\x0710\n".encode("ascii")):
        bp = _FakeProc(out_data=bad_bytes, rc=0)
        with pytest.raises(eh.HelperError):
            eh.run_bounded_wg_telemetry_command(wg_exe, "home-vpn", "transfer", popen_fn=lambda *_a, _p=bp, **_kw: _p)


def test_telemetry_session_auth_ownership_replay_and_isolation(tmp_path: Path) -> None:
    pf, wg_gui, wg_cli, prog_data, svc, ops = _make_owned_runtime_fixture(tmp_path)
    pub = base64.b64encode(b"\x33" * 32).decode("ascii")
    token = "a1" * 32
    other_token = "b2" * 32

    valid_tel_pipe = r"\\.\pipe\MyTunnelTel_" + ("c3" * 16)
    assert eh.validate_telemetry_pipe_name(valid_tel_pipe) == valid_tel_pipe
    with pytest.raises(eh.HelperError):
        eh.validate_telemetry_pipe_name(r"\\.\pipe\MyTunnelElev_" + ("c3" * 16))

    # Reject non-telemetry CLI pipe cross-use
    with pytest.raises(eh.HelperError):
        eh.run_helper(
            eh.parse_args(
                ["--action", "telemetry-ipc", "--pipe", r"\\.\pipe\MyTunnelElev_" + ("0" * 32), "--gui-pid", "1234"]
            )
        )

    cur_svc = {"svc": svc}
    wg_calls: list[tuple[Path, str, str]] = []

    def _runner(exe: Path, tun: str, sub: str) -> str:
        wg_calls.append((exe, tun, sub))
        return f"{pub}\t1700000100\n" if sub == "latest-handshakes" else f"{pub}\t100\t200\n"

    session = eh.TelemetrySessionState()
    # OPEN_SESSION with seq != 1 rejected
    bad_seq = json.loads(
        eh.process_telemetry_request_bytes(
            _make_tel_req("OPEN_SESSION", "home-vpn", seq=2, token=token, req_id="01" * 16),
            eh.TelemetrySessionState(),
            program_data_root=prog_data,
            wireguard_exe_fn=lambda: wg_gui,
            wg_exe_fn=lambda: wg_cli,
            service_inspector_fn=lambda _n: cur_svc["svc"],
            wg_runner_fn=_runner,
            win32_ops=ops,
        ).decode("utf-8")
    )
    assert bad_seq["outcome"] == "session_rejected"

    # External unowned service rejected at OPEN_SESSION
    ext_svc = eh.ServiceInspection(
        exists=True,
        service_name="WireGuardTunnel$home-vpn",
        state_code=eh.SERVICE_RUNNING,
        state_name="RUNNING",
        binary_path=r'"C:\Other\wireguard.exe" /tunnelservice "C:\Other\x.conf"',
        start_name="LocalSystem",
    )
    unowned_open = json.loads(
        eh.process_telemetry_request_bytes(
            _make_tel_req("OPEN_SESSION", "home-vpn", seq=1, token=token, req_id="02" * 16),
            eh.TelemetrySessionState(),
            program_data_root=prog_data,
            wireguard_exe_fn=lambda: wg_gui,
            wg_exe_fn=lambda: wg_cli,
            service_inspector_fn=lambda _n: ext_svc,
            wg_runner_fn=_runner,
            win32_ops=ops,
        ).decode("utf-8")
    )
    assert unowned_open["outcome"] == "not_owned"
    assert unowned_open["latest_handshakes"] == ""
    assert unowned_open["transfer"] == ""

    # Valid OPEN_SESSION + two POLL_TELEMETRY calls + CLOSE_SESSION over one session
    r_open = json.loads(
        eh.process_telemetry_request_bytes(
            _make_tel_req("OPEN_SESSION", "home-vpn", seq=1, token=token, req_id="10" * 16),
            session,
            program_data_root=prog_data,
            wireguard_exe_fn=lambda: wg_gui,
            wg_exe_fn=lambda: wg_cli,
            service_inspector_fn=lambda _n: cur_svc["svc"],
            wg_runner_fn=_runner,
            win32_ops=ops,
        ).decode("utf-8")
    )
    assert r_open["outcome"] == "session_opened"
    assert r_open["success"] is True

    for s_num, rid in ((2, "11" * 16), (3, "12" * 16)):
        r_poll = json.loads(
            eh.process_telemetry_request_bytes(
                _make_tel_req("POLL_TELEMETRY", "home-vpn", seq=s_num, token=token, req_id=rid),
                session,
                program_data_root=prog_data,
                wireguard_exe_fn=lambda: wg_gui,
                wg_exe_fn=lambda: wg_cli,
                service_inspector_fn=lambda _n: cur_svc["svc"],
                wg_runner_fn=_runner,
                win32_ops=ops,
            ).decode("utf-8")
        )
        assert r_poll["outcome"] == "telemetry_ok"
        assert r_poll["latest_handshakes"] == f"{pub}\t1700000100\n"
        assert r_poll["transfer"] == f"{pub}\t100\t200\n"
        assert pub not in r_poll["detail"]

    assert wg_calls == [
        (wg_cli, "home-vpn", "latest-handshakes"),
        (wg_cli, "home-vpn", "transfer"),
        (wg_cli, "home-vpn", "latest-handshakes"),
        (wg_cli, "home-vpn", "transfer"),
    ]

    # Control operations, non-empty payload, wrong token, wrong tunnel, replayed seq/req_id all rejected
    for bad_raw in (
        _make_tel_req("DISCONNECT", "home-vpn", seq=4, token=token, req_id="20" * 16),
        _make_tel_req("CONNECT", "home-vpn", seq=4, token=token, req_id="21" * 16),
        _make_tel_req("POLL_TELEMETRY", "home-vpn", seq=4, token=token, req_id="22" * 16, payload={"extra": 1}),
        _make_tel_req("POLL_TELEMETRY", "home-vpn", seq=4, token=other_token, req_id="23" * 16),
        _make_tel_req("POLL_TELEMETRY", "other-tun", seq=4, token=token, req_id="24" * 16),
        _make_tel_req("POLL_TELEMETRY", "home-vpn", seq=3, token=token, req_id="25" * 16),
        _make_tel_req("POLL_TELEMETRY", "home-vpn", seq=4, token=token, req_id="12" * 16),
    ):
        tmp_session = eh.TelemetrySessionState()
        tmp_session.opened = True
        tmp_session.bound_token = token
        tmp_session.bound_tunnel = "home-vpn"
        tmp_session.last_seq = 3
        tmp_session.record_request_id("12" * 16)
        rej = json.loads(
            eh.process_telemetry_request_bytes(
                bad_raw,
                tmp_session,
                program_data_root=prog_data,
                wireguard_exe_fn=lambda: wg_gui,
                wg_exe_fn=lambda: wg_cli,
                service_inspector_fn=lambda _n: cur_svc["svc"],
                wg_runner_fn=_runner,
                win32_ops=ops,
            ).decode("utf-8")
        )
        assert rej["outcome"] == "session_rejected"
        assert tmp_session.fatal_error is True

    # Ownership replaced before next poll -> rejected cleanly with not_owned
    cur_svc["svc"] = ext_svc
    r_lost = json.loads(
        eh.process_telemetry_request_bytes(
            _make_tel_req("POLL_TELEMETRY", "home-vpn", seq=4, token=token, req_id="30" * 16),
            session,
            program_data_root=prog_data,
            wireguard_exe_fn=lambda: wg_gui,
            wg_exe_fn=lambda: wg_cli,
            service_inspector_fn=lambda _n: cur_svc["svc"],
            wg_runner_fn=_runner,
            win32_ops=ops,
        ).decode("utf-8")
    )
    assert r_lost["outcome"] == "not_owned"
    assert r_lost["latest_handshakes"] == ""
    assert r_lost["transfer"] == ""
    assert session.fatal_error is True

    # CLOSE_SESSION returns session_closed
    session2 = eh.TelemetrySessionState()
    session2.opened = True
    session2.bound_token = token
    session2.bound_tunnel = "home-vpn"
    session2.last_seq = 1
    r_close = json.loads(
        eh.process_telemetry_request_bytes(
            _make_tel_req("CLOSE_SESSION", "home-vpn", seq=2, token=token, req_id="40" * 16),
            session2,
            program_data_root=prog_data,
            wireguard_exe_fn=lambda: wg_gui,
            wg_exe_fn=lambda: wg_cli,
            service_inspector_fn=lambda _n: svc,
            wg_runner_fn=_runner,
            win32_ops=ops,
        ).decode("utf-8")
    )
    assert r_close["outcome"] == "session_closed"
    assert session2.closed is True


def test_telemetry_ipc_loop_multi_frame_disconnect_gui_exit_and_idle_timeout() -> None:
    import ctypes

    class _LoopKernel32:
        def __init__(
            self,
            frames: list[bytes],
            *,
            broken_pipe: bool = False,
            gui_exited: bool = False,
            idle_timeout: bool = False,
        ) -> None:
            self._read_buf = bytearray(b"".join(frames))
            self._broken_pipe = broken_pipe
            self._gui_exited = gui_exited
            self._idle_timeout = idle_timeout
            self.written = bytearray()
            self.closed: list[int] = []
            self._last_err = 0
            self._in_cancel = False

        def get_last_error(self) -> int:
            return self._last_err

        def GetNamedPipeServerProcessId(self, _h: int, pid_ptr: object) -> int:
            pid_ptr._obj.value = 4321
            return 1

        def OpenProcess(self, access: int, _inherit: int, pid: int) -> int:
            assert access == eh.PROCESS_SYNCHRONIZE
            assert pid == 4321
            return 99

        def CreateEventW(self, *_a: object) -> int:
            return 77

        def ResetEvent(self, _h: int) -> int:
            return 1

        def ReadFile(self, _h: int, buf: object, size: int, xfer_ptr: object, _ov_ptr: object) -> int:
            if self._read_buf:
                take = min(size, len(self._read_buf))
                ctypes.memmove(ctypes.addressof(buf), bytes(self._read_buf[:take]), take)
                del self._read_buf[:take]
                xfer_ptr._obj.value = take
                return 1
            if self._broken_pipe:
                self._last_err = eh.ERROR_BROKEN_PIPE
                return 0
            self._last_err = eh.ERROR_IO_PENDING
            return 0

        def WriteFile(self, _h: int, buf: object, size: int, xfer_ptr: object, _ov_ptr: object) -> int:
            self.written.extend(ctypes.string_at(ctypes.addressof(buf), size))
            xfer_ptr._obj.value = size
            return 1

        def WaitForMultipleObjects(self, _count: int, _handles: object, _all: int, _ms: int) -> int:
            if self._gui_exited:
                return eh.WAIT_OBJECT_0 + 1
            return eh.WAIT_TIMEOUT

        def WaitForSingleObject(self, _h: int, _ms: int) -> int:
            if self._in_cancel:
                return eh.WAIT_OBJECT_0
            return eh.WAIT_TIMEOUT if self._idle_timeout else eh.WAIT_OBJECT_0

        def CancelIoEx(self, _h: int, _ov: object) -> int:
            self._in_cancel = True
            return 1

        def GetOverlappedResult(self, _h: int, _ov: object, _x: object, _wait: int) -> int:
            self._last_err = eh.ERROR_OPERATION_ABORTED
            return 0

        def CloseHandle(self, handle: int) -> int:
            self.closed.append(handle)
            return 1

    token = "a1" * 32
    f_open = eh.frame_pipe_message(_make_tel_req("OPEN_SESSION", "home-vpn", seq=1, token=token, req_id="01" * 16))
    f_poll = eh.frame_pipe_message(_make_tel_req("POLL_TELEMETRY", "home-vpn", seq=2, token=token, req_id="02" * 16))
    f_close = eh.frame_pipe_message(_make_tel_req("CLOSE_SESSION", "home-vpn", seq=3, token=token, req_id="03" * 16))

    handled_ops: list[str] = []

    def _stub_handler(raw: bytes, state: eh.TelemetrySessionState) -> bytes:
        obj = json.loads(raw.decode("utf-8"))
        handled_ops.append(obj["operation"])
        if obj["operation"] == "OPEN_SESSION":
            state.opened = True
            state.bound_tunnel = "home-vpn"
            outcome = "session_opened"
        elif obj["operation"] == "POLL_TELEMETRY":
            outcome = "telemetry_ok"
        else:
            state.closed = True
            outcome = "session_closed"
        return json.dumps({"outcome": outcome}).encode("utf-8")

    # 1. Normal multi-frame loop -> exits 0 and closes gui_proc(99), pipe(55), event(77)
    k_ok = _LoopKernel32([f_open, f_poll, f_close])
    res_ok = eh._execute_telemetry_ipc_loop(
        55, 4321, kernel32=k_ok, request_handler_fn=_stub_handler, unresolved_terminal_fn=None
    )
    assert res_ok.outcome == "session_closed"
    assert res_ok.exit_code == eh.EXIT_SUCCESS
    assert handled_ops == ["OPEN_SESSION", "POLL_TELEMETRY", "CLOSE_SESSION"]
    assert k_ok.closed == [99, 55, 77]

    # 2. Broken pipe -> exits cleanly
    k_bp = _LoopKernel32([f_open], broken_pipe=True)
    res_bp = eh._execute_telemetry_ipc_loop(
        55, 4321, kernel32=k_bp, request_handler_fn=_stub_handler, unresolved_terminal_fn=None
    )
    assert res_bp.outcome == "session_closed"
    assert res_bp.exit_code == eh.EXIT_SUCCESS
    assert k_bp.closed == [99, 55, 77]

    # 3. GUI exit signal -> cancels read and exits cleanly
    k_gx = _LoopKernel32([], gui_exited=True)
    res_gx = eh._execute_telemetry_ipc_loop(
        55, 4321, kernel32=k_gx, request_handler_fn=_stub_handler, unresolved_terminal_fn=None
    )
    assert res_gx.outcome == "session_closed"
    assert res_gx.exit_code == eh.EXIT_SUCCESS
    assert k_gx.closed == [99, 55, 77]

    # 4. Idle timeout -> cancels read and exits cleanly
    k_to = _LoopKernel32([], idle_timeout=True)
    res_to = eh._execute_telemetry_ipc_loop(
        55, 4321, kernel32=k_to, request_handler_fn=_stub_handler, open_timeout_s=0.1, unresolved_terminal_fn=None
    )
    assert res_to.outcome == "session_closed"
    assert res_to.exit_code == eh.EXIT_SUCCESS
    assert k_to.closed == [99, 55, 77]


def test_real_windll_get_named_pipe_server_pid_signature_and_env_hardening(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ctypes

    # 1. Mock method is never mutated by verify_named_pipe_server_pid or _configure_file_kernel32_api
    class _UnmutatedMock:
        def GetNamedPipeServerProcessId(self, _h: int, pid_out: object) -> int:
            pid_out._obj.value = 2222  # type: ignore[attr-defined]
            return 1

    mock_k32 = _UnmutatedMock()
    eh._configure_file_kernel32_api(mock_k32)
    eh.verify_named_pipe_server_pid(10, expected_gui_pid=2222, kernel32=mock_k32)
    assert not hasattr(mock_k32.GetNamedPipeServerProcessId, "argtypes")
    assert not hasattr(mock_k32.GetNamedPipeServerProcessId, "restype")

    # 2. Real WinDLL gets exact argtypes/restype even when passed into verify_named_pipe_server_pid
    if sys.platform == "win32":
        k_cfg = ctypes.WinDLL("kernel32", use_last_error=True)
        eh._configure_file_kernel32_api(k_cfg)
        assert list(k_cfg.GetNamedPipeServerProcessId.argtypes) == [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        assert k_cfg.GetNamedPipeServerProcessId.restype is ctypes.c_int

        k_direct = ctypes.WinDLL("kernel32", use_last_error=True)
        # Clear any existing binding on this fresh WinDLL wrapper to prove non-None path binds it.
        k_direct.GetNamedPipeServerProcessId.argtypes = None
        k_direct.GetNamedPipeServerProcessId.restype = ctypes.c_void_p
        with pytest.raises(eh.HelperError, match="GetNamedPipeServerProcessId failed"):
            eh.verify_named_pipe_server_pid(0x100000001, expected_gui_pid=1234, kernel32=k_direct)
        assert list(k_direct.GetNamedPipeServerProcessId.argtypes) == [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        assert k_direct.GetNamedPipeServerProcessId.restype is ctypes.c_int

    # 3. _build_minimal_wg_env() fails closed on Windows when GetWindowsDirectoryW fails
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", r"C:\PoisonedWindows")

    class _FailWinDir:
        def __init__(self, rc: int = 0, exc: Exception | None = None) -> None:
            self._rc = rc
            self._exc = exc

            class _Fn:
                def __init__(self, outer: _FailWinDir) -> None:
                    self._outer = outer
                    self.argtypes = None
                    self.restype = None

                def __call__(self, _buf: object, _sz: int) -> int:
                    if self._outer._exc is not None:
                        raise self._outer._exc
                    return self._outer._rc

            self.GetWindowsDirectoryW = _Fn(self)

    for bad_dll in (_FailWinDir(rc=0), _FailWinDir(rc=999), _FailWinDir(exc=OSError("boom"))):
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, _d=bad_dll, **_kw: _d)
        with pytest.raises(eh.HelperPlatformError):
            eh._build_minimal_wg_env()

    # Non-Windows mocked-test compatibility preserved
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    env_non_win = eh._build_minimal_wg_env()
    assert env_non_win == {
        "SystemRoot": r"C:\Windows",
        "WINDIR": r"C:\Windows",
        "PATH": r"C:\Windows\System32",
    }


def test_terminate_and_reap_process_verification_and_failure_paths(tmp_path: Path) -> None:
    import io

    class _ConfigurableProc:
        def __init__(
            self,
            *,
            term_wait_timeout: bool = False,
            term_exits: bool = True,
            kill_exits: bool = True,
            kill_exc: Exception | None = None,
            kill_wait_timeout: bool = False,
            stdout_data: bytes = b"",
            stderr_data: bytes = b"",
        ) -> None:
            self._term_wait_timeout = term_wait_timeout
            self._term_exits = term_exits
            self._kill_exits = kill_exits
            self._kill_exc = kill_exc
            self._kill_wait_timeout = kill_wait_timeout
            self.terminated = False
            self.killed = False
            self.returncode: int | None = None
            self.wait_timeouts: list[float] = []
            self.stdout = io.BytesIO(stdout_data)
            self.stderr = io.BytesIO(stderr_data)

        def poll(self) -> int | None:
            return self.returncode

        def terminate(self) -> None:
            self.terminated = True
            if self._term_exits and not self._term_wait_timeout:
                self.returncode = -15

        def kill(self) -> None:
            self.killed = True
            if self._kill_exc is not None:
                raise self._kill_exc
            if self._kill_exits and not self._kill_wait_timeout:
                self.returncode = -9

        def wait(self, timeout: float | None = None) -> int:
            assert timeout is not None and timeout > 0
            self.wait_timeouts.append(timeout)
            if not self.killed and self._term_wait_timeout:
                raise subprocess.TimeoutExpired(cmd="wg.exe", timeout=timeout)
            if self.killed and self._kill_wait_timeout:
                raise subprocess.TimeoutExpired(cmd="wg.exe", timeout=timeout)
            return int(self.returncode or 0)

    # 1. Normal terminate and reap (kill not called)
    p1 = _ConfigurableProc()
    eh._terminate_and_reap_process(p1, terminate_timeout_s=0.1, kill_timeout_s=0.2)
    assert p1.terminated is True
    assert p1.killed is False
    assert p1.wait_timeouts == [0.1]

    # 2. Terminate timeout followed by successful kill and reap
    p2 = _ConfigurableProc(term_wait_timeout=True)
    eh._terminate_and_reap_process(p2, terminate_timeout_s=0.1, kill_timeout_s=0.2)
    assert p2.terminated is True
    assert p2.killed is True
    assert p2.wait_timeouts == [0.1, 0.2]

    # 3. Kill failure raises sanitized HelperError
    p3 = _ConfigurableProc(term_wait_timeout=True, kill_exc=OSError("raw-kill-secret"))
    with pytest.raises(eh.HelperError) as exc_kill:
        eh._terminate_and_reap_process(p3, terminate_timeout_s=0.1, kill_timeout_s=0.2)
    assert exc_kill.value.exit_code == eh.EXIT_TELEMETRY_COMMAND_FAILED
    assert "OSError" in str(exc_kill.value)
    assert "raw-kill-secret" not in str(exc_kill.value)

    # 4. Final wait timeout after kill raises HelperError
    p4 = _ConfigurableProc(term_wait_timeout=True, kill_wait_timeout=True)
    with pytest.raises(eh.HelperError, match="Timed out waiting"):
        eh._terminate_and_reap_process(p4, terminate_timeout_s=0.1, kill_timeout_s=0.2)

    # 5. Unconfirmed process exit (wait returns without setting exit code) fails closed
    p5 = _ConfigurableProc(term_exits=False, kill_exits=False)
    with pytest.raises(eh.HelperError, match="could not be confirmed"):
        eh._terminate_and_reap_process(p5, terminate_timeout_s=0.1, kill_timeout_s=0.2)

    # 6. run_bounded_wg_telemetry_command propagates unconfirmed termination without leaking raw output
    wg_exe = tmp_path / "wg.exe"
    wg_exe.write_bytes(b"MZ")
    p6 = _ConfigurableProc(
        term_exits=False,
        kill_exits=False,
        stdout_data=b"SECRET_STDOUT_DATA",
        stderr_data=b"SECRET_STDERR_DATA",
    )
    with pytest.raises(eh.HelperError) as exc_run:
        eh.run_bounded_wg_telemetry_command(
            wg_exe,
            "home-vpn",
            "transfer",
            timeout_s=0.06,
            popen_fn=lambda *_a, **_kw: p6,
        )
    assert "could not be confirmed" in str(exc_run.value)
    assert "SECRET_STDOUT_DATA" not in str(exc_run.value)
    assert "SECRET_STDERR_DATA" not in str(exc_run.value)


def test_m4_m5_known_folders_dll_bootstrap_and_wireguard_parent_acls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M-4 & M-5 regressions: SHGetKnownFolderPath validation/fail-closed, early DLL bootstrap
    ordering, and parent + WireGuard directory ACL/reparse verification."""
    import ctypes

    # 1. Early DLL bootstrap executes before subprocess/hashlib/ipaddress/secrets imports
    helper_src = Path(eh.__file__).read_text(encoding="utf-8")
    idx_boot = helper_src.index("_bootstrap_dll_search_if_main()")
    for sensitive_import in ("import hashlib", "import ipaddress", "import secrets", "import subprocess"):
        assert idx_boot < helper_src.index(sensitive_import), f"{sensitive_import} preceded DLL bootstrap"

    # Unit-test _bootstrap_dll_search_if_main() failure path
    class _FailDllK32:
        class _Fn:
            argtypes = None
            restype = None

            def __call__(self, _flags: int) -> int:
                return 0

        SetDefaultDllDirectories = _Fn()

    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FailDllK32())
    if sys.platform == "win32":
        with pytest.raises(RuntimeError, match="SetDefaultDllDirectories failed"):
            eh._bootstrap_dll_search_if_main()  # noqa: SLF001
    monkeypatch.undo()

    # 2. resolve_known_folder_path() validates HRESULT, path safety, reparse points, and frees CoTaskMem
    freed: list[int] = []

    class _FakeOle32:
        def CoTaskMemFree(self, ptr: object) -> None:
            freed.append(int(ptr.value) if hasattr(ptr, "value") else int(ptr))  # type: ignore[arg-type]

    class _FakeShell32:
        def __init__(self, hr: int, text: str | None) -> None:
            self._hr = hr
            self._buf = ctypes.create_unicode_buffer(text) if text is not None else None

        def SHGetKnownFolderPath(self, _guid: object, _flags: int, _tok: object, out_ptr: object) -> int:
            if self._buf is not None:
                out_ptr._obj.value = ctypes.addressof(self._buf)  # type: ignore[attr-defined]
            return self._hr

    class _OkK32:
        def GetFileAttributesW(self, _p: str) -> int:
            return 0x10  # FILE_ATTRIBUTE_DIRECTORY (no reparse)

    class _ReparseK32:
        def GetFileAttributesW(self, _p: str) -> int:
            return 0x410  # DIRECTORY | REPARSE_POINT

    # Failed HRESULT fails closed
    with pytest.raises(eh.HelperPlatformError, match="HRESULT"):
        eh.resolve_known_folder_path(
            eh.FOLDERID_PROGRAM_FILES,
            label="ProgramFiles",
            shell32=_FakeShell32(-2147467259, None),
            ole32=_FakeOle32(),
            kernel32=_OkK32(),
        )

    # UNC path and ADS path rejected (and CoTaskMemFree still called)
    for bad_path in (r"\\evil-server\share", r"C:\Windows:ads", r"C:\Program Files\..\Evil"):
        freed.clear()
        with pytest.raises(eh.UnsafeRuntimeDirectoryError):
            eh.resolve_known_folder_path(
                eh.FOLDERID_PROGRAM_FILES,
                label="ProgramFiles",
                shell32=_FakeShell32(0, bad_path),
                ole32=_FakeOle32(),
                kernel32=_OkK32(),
                allow_missing=True,
            )
        assert len(freed) == 1

    # Reparse point rejected
    valid_dir = tmp_path / "KFValid"
    valid_dir.mkdir()
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
        eh.resolve_known_folder_path(
            eh.FOLDERID_PROGRAM_DATA,
            label="ProgramData",
            shell32=_FakeShell32(0, str(valid_dir)),
            ole32=_FakeOle32(),
            kernel32=_ReparseK32(),
        )

    # Valid path passes and frees CoTaskMem
    freed.clear()
    got_kf = eh.resolve_known_folder_path(
        eh.FOLDERID_PROGRAM_DATA,
        label="ProgramData",
        shell32=_FakeShell32(0, str(valid_dir)),
        ole32=_FakeOle32(),
        kernel32=_OkK32(),
    )
    assert got_kf == valid_dir
    assert len(freed) == 1

    # Real Windows known-folder helpers ignore poisoned environment variables
    if sys.platform == "win32":
        monkeypatch.setenv("ProgramData", r"C:\PoisonedProgramData")
        monkeypatch.setenv("ProgramFiles", r"C:\PoisonedProgramFiles")
        real_pd = eh.get_trusted_program_data_root()
        real_pf = eh.get_trusted_program_files_root()
        assert "Poisoned" not in str(real_pd)
        assert "Poisoned" not in str(real_pf)
        assert real_pd.is_dir() and real_pf.is_dir()

    # 3. resolve_trusted_wireguard_exe() & resolve_trusted_wg_exe() check ACLs on BOTH parent & WireGuard dir
    pf, wg_gui, wg_cli, _pd, _svc, ops = _make_owned_runtime_fixture(tmp_path)
    checked_dirs: list[Path] = []
    checked_exes: list[Path] = []
    assert eh.resolve_trusted_wireguard_exe(
        program_files_roots=(pf,),
        win32_ops=ops,
        acl_check_fn=lambda d: checked_dirs.append(d),
        exe_acl_check_fn=lambda e: checked_exes.append(e),
    ) == wg_gui
    assert checked_dirs == [pf, wg_gui.parent]
    assert checked_exes == [wg_gui]

    # Unsafe ACL on parent directory fails closed
    def _reject_parent(d: Path) -> None:
        if d == pf:
            raise eh.UnsafeRuntimeDirectoryError("Unsafe parent ACL")

    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unsafe parent ACL"):
        eh.resolve_trusted_wireguard_exe(
            program_files_roots=(pf,),
            win32_ops=ops,
            acl_check_fn=_reject_parent,
            exe_acl_check_fn=lambda _e: None,
        )

    checked_dirs.clear()
    checked_exes.clear()
    assert eh.resolve_trusted_wg_exe(
        program_files_roots=(pf,),
        wireguard_exe_fn=lambda: wg_gui,
        win32_ops=ops,
        acl_check_fn=lambda d: checked_dirs.append(d),
        exe_acl_check_fn=lambda e: checked_exes.append(e),
    ) == wg_cli
    assert checked_dirs == [pf, wg_gui.parent]
    assert checked_exes == [wg_cli]

    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unsafe parent ACL"):
        eh.resolve_trusted_wg_exe(
            program_files_roots=(pf,),
            wireguard_exe_fn=lambda: wg_gui,
            win32_ops=ops,
            acl_check_fn=_reject_parent,
            exe_acl_check_fn=lambda _e: None,
        )


def test_wireguard_executable_handle_acl_validation_and_pre_exec_rejection(tmp_path: Path) -> None:
    """Issue 2 regressions: direct handle-based owner/DACL inspection on wireguard.exe and wg.exe."""
    import ctypes

    exe_path = tmp_path / "wireguard.exe"
    exe_path.write_bytes(b"MZ")

    # 1. Pure DACL validator tests
    safe_aces = [
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001F01FF, eh.TRUSTED_INSTALLER_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001F01FF, eh.SYSTEM_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001F01FF, eh.ADMIN_SID_STR),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001200A9, "S-1-5-32-545"),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001200A9, "S-1-15-2-1"),
        eh.DaclAceInfo(0, eh.INHERITED_ACE, 0x001200A9, "S-1-15-2-2"),
    ]
    eh.validate_wireguard_executable_dacl_entries(exe_path, eh.SYSTEM_SID_STR, safe_aces)
    eh.validate_wireguard_executable_dacl_entries(exe_path, eh.ADMIN_SID_STR, safe_aces)
    eh.validate_wireguard_executable_dacl_entries(exe_path, eh.TRUSTED_INSTALLER_SID_STR, safe_aces)

    # Unexpected owner rejected
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unsafe owner"):
        eh.validate_wireguard_executable_dacl_entries(exe_path, "S-1-5-21-1-2-3-1001", safe_aces)

    # NULL / empty DACL rejected
    for bad_dacl in (None, []):
        with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="DACL"):
            eh.validate_wireguard_executable_dacl_entries(exe_path, eh.SYSTEM_SID_STR, bad_dacl)

    # Every dangerous right granted to Users (write, append, delete, WRITE_DAC, WRITE_OWNER, GW, GA)
    for bad_mask in (0x2, 0x4, 0x10, 0x100, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000, 0x001F01FF):
        with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="unsafe write/modify/delete/ACL"):
            eh.validate_wireguard_executable_dacl_entries(
                exe_path,
                eh.SYSTEM_SID_STR,
                safe_aces + [eh.DaclAceInfo(0, 0, bad_mask, "S-1-5-32-545")],
            )

    # Effective CREATOR OWNER on file and unknown SID rejected
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="CREATOR OWNER"):
        eh.validate_wireguard_executable_dacl_entries(
            exe_path,
            eh.SYSTEM_SID_STR,
            safe_aces + [eh.DaclAceInfo(0, 0, 0x001F01FF, eh.CREATOR_OWNER_SID_STR)],
        )
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unauthorized allow SID"):
        eh.validate_wireguard_executable_dacl_entries(
            exe_path,
            eh.SYSTEM_SID_STR,
            safe_aces + [eh.DaclAceInfo(0, 0, 0x001200A9, "S-1-5-21-1-2-3-1001")],
        )

    # 2. Mocked Win32 handle-based inspection of _inspect_wireguard_exe_acl_win32
    class _FakeExeKernel32:
        def __init__(self, *, attrs: int = 0x20, file_type: int = eh.FILE_TYPE_DISK) -> None:
            self._attrs = attrs
            self._file_type = file_type
            self.create_calls: list[tuple[int, int, int]] = []
            self.closed: list[int] = []
            self.freed: list[int] = []

        def get_last_error(self) -> int:
            return 0

        def CreateFileW(
            self, _p: str, access: int, share: int, _sa: object, _disp: int, flags: int, _t: object
        ) -> int:
            self.create_calls.append((access, share, flags))
            return 77

        def GetFileType(self, _h: int) -> int:
            return self._file_type

        def GetFileInformationByHandle(self, _h: int, info_ptr: object) -> int:
            info = info_ptr._obj  # type: ignore[attr-defined]
            info.dwFileAttributes = self._attrs
            info.nNumberOfLinks = 1
            return 1

        def GetFinalPathNameByHandleW(self, _h: int, buf: object, _n: int, _flags: int) -> int:
            text = "\\\\?\\" + str(exe_path.parent.resolve() / exe_path.name)
            buf.value = text  # type: ignore[attr-defined]
            return len(text)

        def LocalFree(self, ptr: object) -> int:
            self.freed.append(ctypes.cast(ptr, ctypes.c_void_p).value or 0)  # type: ignore[arg-type]
            return 0

        def CloseHandle(self, h: int) -> int:
            self.closed.append(h)
            return 1

    class _FakeExeAdvapi32:
        def __init__(
            self,
            *,
            owner_sid: str = eh.SYSTEM_SID_STR,
            null_dacl: bool = False,
            sec_info_rc: int = 0,
            acl_info_ok: int = 1,
            get_ace_ok: int = 1,
            aces: list[tuple[int, int, int, str]] | None = None,
        ) -> None:
            self._owner_sid = owner_sid
            self._null_dacl = null_dacl
            self._sec_info_rc = sec_info_rc
            self._acl_info_ok = acl_info_ok
            self._get_ace_ok = get_ace_ok
            self._aces = aces if aces is not None else [(0, eh.INHERITED_ACE, 0x001F01FF, eh.SYSTEM_SID_STR)]
            self._sid_map: dict[int, str] = {0x100: owner_sid}
            self._ace_structs: list[tuple[object, int]] = []
            for idx, (atype, aflags, amask, asid) in enumerate(self._aces):
                sid_token = 0x200 + idx
                self._sid_map[sid_token] = asid
                raw = bytearray(ctypes.sizeof(eh._ACCESS_ALLOWED_ACE) + 8)
                hdr = eh._ACCESS_ALLOWED_ACE.from_buffer(raw)
                hdr.AceType = atype
                hdr.AceFlags = aflags
                hdr.AceSize = len(raw)
                hdr.Mask = amask
                buf_c = (ctypes.c_ubyte * len(raw)).from_buffer(raw)
                self._ace_structs.append((buf_c, sid_token))

        def GetSecurityInfo(
            self,
            handle: int,
            _obj_type: int,
            _flags: int,
            owner_out: object,
            _g: object,
            dacl_out: object,
            _s: object,
            sd_out: object,
        ) -> int:
            assert handle == 77  # Inspected through exact opened handle
            if self._sec_info_rc != 0:
                return self._sec_info_rc
            owner_out._obj.value = 0x100  # type: ignore[attr-defined]
            dacl_out._obj.value = 0 if self._null_dacl else 0x500  # type: ignore[attr-defined]
            sd_out._obj.value = 0x900  # type: ignore[attr-defined]
            return 0

        def GetAclInformation(self, _dacl: object, info_ptr: object, _sz: int, _cls: int) -> int:
            if not self._acl_info_ok:
                return 0
            info_ptr._obj.AceCount = len(self._ace_structs)  # type: ignore[attr-defined]
            return 1

        def GetAce(self, _dacl: object, idx: int, out_ptr: object) -> int:
            if not self._get_ace_ok:
                return 0
            buf_c, _sid_tok = self._ace_structs[idx]
            out_ptr._obj.value = ctypes.addressof(buf_c)  # type: ignore[attr-defined]
            return 1

        def ConvertSidToStringSidW(self, sid_ptr: object, out_str: object) -> int:
            addr = int(sid_ptr.value) if hasattr(sid_ptr, "value") else int(sid_ptr)  # type: ignore[attr-defined]
            if addr == 0x100:
                out_str._obj.value = self._owner_sid  # type: ignore[attr-defined]
                return 1
            for buf_c, sid_tok in self._ace_structs:
                if addr == ctypes.addressof(buf_c) + 8:
                    out_str._obj.value = self._sid_map[sid_tok]  # type: ignore[attr-defined]
                    return 1
            return 0

    # Safe executable ACL passes; verifies non-reparse + read-only share mode + handle closed
    k_ok = _FakeExeKernel32()
    a_ok = _FakeExeAdvapi32(
        owner_sid=eh.TRUSTED_INSTALLER_SID_STR,
        aces=[
            (0, eh.INHERITED_ACE, 0x001F01FF, eh.SYSTEM_SID_STR),
            (0, eh.INHERITED_ACE, 0x001F01FF, eh.ADMIN_SID_STR),
            (0, eh.INHERITED_ACE, 0x001200A9, "S-1-5-32-545"),
        ],
    )
    assert eh._inspect_wireguard_exe_acl_win32(exe_path, kernel32=k_ok, advapi32=a_ok) is True  # noqa: SLF001
    access, share, flags = k_ok.create_calls[0]
    assert share == eh.FILE_SHARE_READ
    assert flags & eh.FILE_FLAG_OPEN_REPARSE_POINT
    assert k_ok.closed == [77]

    # File reparse point rejected and handle closed
    k_rep = _FakeExeKernel32(attrs=eh.FILE_ATTRIBUTE_REPARSE_POINT | 0x20)
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="reparse point"):
        eh._inspect_wireguard_exe_acl_win32(exe_path, kernel32=k_rep, advapi32=a_ok)  # noqa: SLF001
    assert k_rep.closed == [77]

    # NULL DACL rejected
    k_null = _FakeExeKernel32()
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="NULL DACL"):
        eh._inspect_wireguard_exe_acl_win32(exe_path, kernel32=k_null, advapi32=_FakeExeAdvapi32(null_dacl=True))  # noqa: SLF001
    assert k_null.closed == [77]

    # Unexpected owner rejected
    k_own = _FakeExeKernel32()
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unsafe owner"):
        eh._inspect_wireguard_exe_acl_win32(
            exe_path, kernel32=k_own, advapi32=_FakeExeAdvapi32(owner_sid="S-1-5-21-1-2-3-1001")
        )  # noqa: SLF001
    assert k_own.closed == [77]

    # GetSecurityInfo / GetAclInformation / GetAce failures fail closed
    for adv_fail in (
        _FakeExeAdvapi32(sec_info_rc=5),
        _FakeExeAdvapi32(acl_info_ok=0),
        _FakeExeAdvapi32(get_ace_ok=0),
    ):
        k_fail = _FakeExeKernel32()
        with pytest.raises(eh.UnsafeRuntimeDirectoryError):
            eh._inspect_wireguard_exe_acl_win32(exe_path, kernel32=k_fail, advapi32=adv_fail)  # noqa: SLF001
        assert k_fail.closed == [77]

    # 3. Unsafe executable is rejected BEFORE runner execution (connect & wg telemetry)
    pf, wg_gui, wg_cli, prog_data, _svc, ops = _make_owned_runtime_fixture(tmp_path)
    conf_text, _priv = _dummy_conf()
    runner_called = {"n": 0}
    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unsafe executable ACL"):
        eh.execute_connect_operation(
            "home",
            conf_text.encode("utf-8"),
            program_data_root=prog_data,
            wireguard_exe_fn=lambda: eh.resolve_trusted_wireguard_exe(
                program_files_roots=(pf,),
                win32_ops=ops,
                acl_check_fn=lambda _d: None,
                exe_acl_check_fn=lambda _e: (_ for _ in ()).throw(
                    eh.UnsafeRuntimeDirectoryError("Unsafe executable ACL")
                ),
            ),
            runner_fn=lambda *_a, **_kw: runner_called.__setitem__("n", runner_called["n"] + 1),
            win32_ops=ops,
        )
    assert runner_called["n"] == 0

    with pytest.raises(eh.UnsafeRuntimeDirectoryError, match="Unsafe wg.exe ACL"):
        eh.resolve_trusted_wg_exe(
            program_files_roots=(pf,),
            wireguard_exe_fn=lambda: wg_gui,
            win32_ops=ops,
            acl_check_fn=lambda _d: None,
            exe_acl_check_fn=lambda _e: (_ for _ in ()).throw(
                eh.UnsafeRuntimeDirectoryError("Unsafe wg.exe ACL")
            ),
        )

    # 4. Read-only check against real installed WireGuard 1.1.1 executables (NO execution, NO elevation)
    if sys.platform == "win32":
        real_wg_gui = Path(r"C:\Program Files\WireGuard\wireguard.exe")
        real_wg_cli = Path(r"C:\Program Files\WireGuard\wg.exe")
        if real_wg_gui.exists():
            assert eh._inspect_wireguard_exe_acl_win32(real_wg_gui) is True  # noqa: SLF001
        if real_wg_cli.exists():
            assert eh._inspect_wireguard_exe_acl_win32(real_wg_cli) is True  # noqa: SLF001
