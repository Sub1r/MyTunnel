"""Tests for `core.wireguard_manager` (Milestone 2 installation & permission detection)."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

from core import elevated_helper as eh
from core import elevation_bridge as eb
from core.config_manager import ConfigManager
from core.wireguard_manager import (
    RegistryWireGuardHint,
    TunnelStatusSnapshot,
    WireGuardManager,
    WireGuardWorker,
    read_windows_pe_version,
)
from models.connection import ConnectionState, HelperOperationResult, HelperOutcome


def test_wireguard_default_install_dirs_are_absolute_windows_paths() -> None:
    assert len(WireGuardManager.DEFAULT_INSTALL_DIRS) >= 1
    for path in WireGuardManager.DEFAULT_INSTALL_DIRS:
        assert path.is_absolute()
        assert "WireGuard" in str(path)


def test_detects_missing_wireguard_gracefully(tmp_path: Path) -> None:
    manager = WireGuardManager(
        env={"ProgramFiles": str(tmp_path / "NoPF"), "LOCALAPPDATA": str(tmp_path / "NoLocal")},
        registry_probe=lambda: [],
        which_fn=lambda _name: None,
        admin_check_fn=lambda: False,
    )
    # Bypass default fallback C:\Program Files paths in case host has WireGuard installed
    manager.DEFAULT_INSTALL_DIRS = (tmp_path / "MissingDefault",)

    result = manager.detect_installation()
    assert result.installed is False
    assert result.install_dir is None
    assert result.wireguard_exe is None
    assert result.wg_exe is None
    assert result.version == "Not installed"
    assert result.is_admin is False
    assert "UAC elevation" in result.permission_status
    assert "wireguard.com/install" in result.detail


def test_detects_wireguard_via_registry_and_pe_version(tmp_path: Path) -> None:
    wg_dir = tmp_path / "CustomWireGuard"
    wg_dir.mkdir()
    gui_exe = wg_dir / "wireguard.exe"
    cli_exe = wg_dir / "wg.exe"
    gui_exe.write_bytes(b"MZ")
    cli_exe.write_bytes(b"MZ")

    hints = [
        RegistryWireGuardHint(
            install_dir=wg_dir,
            wireguard_exe=gui_exe,
            version="0.5.3",
            source="Registry (Uninstall)",
        )
    ]
    manager = WireGuardManager(
        env={},
        registry_probe=lambda: hints,
        which_fn=lambda _name: None,
        pe_version_fn=lambda _path: "0.5.3.0",
        admin_check_fn=lambda: True,
    )

    result = manager.detect_installation()
    assert result.installed is True
    assert result.install_dir == wg_dir
    assert result.wireguard_exe == gui_exe
    assert result.wg_exe == cli_exe
    assert result.version == "0.5.3"
    assert result.is_admin is True
    assert "Administrator" in result.permission_status
    assert "Registry" in result.detection_source


def test_detects_wireguard_via_env_path_and_wg_cli_version_fallback(tmp_path: Path) -> None:
    pf_dir = tmp_path / "ProgramFiles"
    wg_dir = pf_dir / "WireGuard"
    wg_dir.mkdir(parents=True)
    gui_exe = wg_dir / "wireguard.exe"
    cli_exe = wg_dir / "wg.exe"
    gui_exe.write_bytes(b"MZ")
    cli_exe.write_bytes(b"MZ")

    captured_calls: list[tuple[list[str], bool]] = []

    def fake_runner(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_calls.append((cmd, bool(kwargs.get("shell"))))
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout="wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/\n",
            stderr="",
        )

    manager = WireGuardManager(
        env={"ProgramFiles": str(pf_dir)},
        registry_probe=lambda: [],
        which_fn=lambda _name: None,
        pe_version_fn=lambda _path: None,
        admin_check_fn=lambda: False,
        runner=fake_runner,
    )

    result = manager.detect_installation()
    assert result.installed is True
    assert result.wireguard_exe == gui_exe
    assert result.wg_exe == cli_exe
    assert "1.0.20210914" in result.version
    assert len(captured_calls) == 1
    assert captured_calls[0][1] is False  # Never shell=True


def test_read_windows_pe_version_on_python_executable() -> None:
    if sys.platform != "win32":
        return
    ver = read_windows_pe_version(Path(sys.executable))
    assert ver is not None
    assert ver.startswith("3.13")


def _installed_hint(tmp_path: Path) -> RegistryWireGuardHint:
    wg_dir = tmp_path / "ProgramFiles" / "WireGuard"
    wg_dir.mkdir(parents=True, exist_ok=True)
    wg_exe = wg_dir / "wireguard.exe"
    if not wg_exe.exists():
        wg_exe.write_bytes(b"MZ")
    return RegistryWireGuardHint(
        install_dir=wg_dir,
        wireguard_exe=wg_exe,
        version="1.1.1",
        source="MockRegistry",
    )


def _setup_cfg_mgr(tmp_path: Path, profile_name: str = "home") -> tuple[ConfigManager, str]:
    priv = base64.b64encode(b"\x11" * 32).decode("ascii")
    pub = base64.b64encode(b"\x22" * 32).decode("ascii")
    conf_file = tmp_path / f"{profile_name}.conf"
    conf_file.write_text(
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        "Address = 10.254.254.2/32\n"
        "[Peer]\n"
        f"PublicKey = {pub}\n"
        "Endpoint = 192.0.2.1:51820\n"
        "AllowedIPs = 10.254.254.3/32\n",
        encoding="utf-8",
    )
    cfg = ConfigManager(
        vault_dir=tmp_path / "vault",
        protect_fn=lambda b: b"DPAPI:" + b,
        unprotect_fn=lambda b: b[6:],
    )
    cfg.import_profile(conf_file)
    return cfg, priv


class _StubBridge:
    def __init__(self, handler: object) -> None:
        self.calls: list[tuple[str, str, bytes | None]] = []
        self._handler = handler

    def execute(
        self,
        operation: str,
        tunnel_name: str,
        *,
        config_bytes: bytes | None = None,
    ) -> eb.BridgeResponse:
        self.calls.append((operation, tunnel_name, config_bytes))
        return self._handler(operation, tunnel_name, config_bytes)  # type: ignore[operator]


def test_manager_successful_connect_and_disconnect_transitions(tmp_path: Path) -> None:
    cfg, priv = _setup_cfg_mgr(tmp_path, "home")
    observed_during_call: list[ConnectionState] = []

    def _ok_handler(op: str, tun: str, cfg_b: bytes | None) -> eb.BridgeResponse:
        observed_during_call.append(mgr.state)
        if op == "CONNECT":
            assert cfg_b is not None and priv.encode("utf-8") in cfg_b
            return eb.BridgeResponse(
                version="1.0",
                request_id="a" * 32,
                session_token="b" * 64,
                outcome="connect_ok",
                success=True,
                tunnel_name=tun,
                service_state="RUNNING",
                adapter_present=True,
                adapter_checked=True,
                runtime_file_retained=True,
                retained_path=r"C:\ProgramData\MyTunnel\runtime\home.conf.dpapi",
                exit_code=0,
                detail="Running.",
            )
        return eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="disconnect_ok",
            success=True,
            tunnel_name=tun,
            service_state="ABSENT",
            adapter_present=False,
            adapter_checked=True,
            runtime_file_retained=False,
            retained_path="",
            exit_code=0,
            detail="Cleaned.",
        )

    bridge = _StubBridge(_ok_handler)
    mgr = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        admin_check_fn=lambda: False,
        config_manager=cfg,
        elevation_bridge=bridge,  # type: ignore[arg-type]
    )

    c_res = mgr.connect("home")
    assert c_res.success is True
    assert c_res.outcome == HelperOutcome.CONNECT_OK
    assert observed_during_call[0] == ConnectionState.CONNECTING
    # Step 3 reports TUNNEL_ACTIVE cleanly and NEVER HANDSHAKE_ESTABLISHED
    assert mgr.state == ConnectionState.TUNNEL_ACTIVE
    assert mgr.active_tunnel_name == "home"

    d_res = mgr.disconnect("home")
    assert d_res.success is True
    assert d_res.outcome == HelperOutcome.DISCONNECT_OK
    assert mgr.state == ConnectionState.DISCONNECTED
    assert mgr.active_tunnel_name is None
    assert mgr.cleanup_warning is None


def test_manager_rejects_invalid_profile_and_corrupt_config_without_sticking_in_connecting(tmp_path: Path) -> None:
    cfg, priv = _setup_cfg_mgr(tmp_path, "home")
    bridge = _StubBridge(lambda *_a: (_ for _ in ()).throw(AssertionError("Bridge must not run")))
    mgr = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=bridge,  # type: ignore[arg-type]
    )

    # 1. Invalid / missing profile
    res_missing = mgr.connect("nonexistent-vpn")
    assert res_missing.success is False
    assert mgr.state == ConnectionState.CONNECTION_FAILED
    assert bridge.calls == []

    # 2. Tampered profile vault containing PreUp is rejected before helper without leaking key
    dpapi_file = cfg.vault_dir / "home.conf.dpapi"
    tampered_plain = (
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        "Address = 10.254.254.2/32\n"
        "PreUp = calc.exe\n"
        "[Peer]\n"
        "PublicKey = " + base64.b64encode(b"\x22" * 32).decode("ascii") + "\n"
        "Endpoint = 192.0.2.1:51820\n"
        "AllowedIPs = 10.254.254.3/32\n"
    ).encode("utf-8")
    dpapi_file.write_bytes(b"DPAPI:" + tampered_plain)

    res_bad_cfg = mgr.connect("home")
    assert res_bad_cfg.success is False
    assert priv not in res_bad_cfg.detail
    assert mgr.state == ConnectionState.CONNECTION_FAILED
    assert mgr.state != ConnectionState.CONNECTING
    assert bridge.calls == []


def test_manager_handles_helper_rejection_timeout_and_uac_cancel_without_connecting_stuck(tmp_path: Path) -> None:
    cfg, _ = _setup_cfg_mgr(tmp_path, "home")

    # 1. Helper timeout -> CONNECTION_FAILED
    timeout_bridge = _StubBridge(lambda *_a: (_ for _ in ()).throw(eb.BridgeTimeoutError()))
    mgr_to = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=timeout_bridge,  # type: ignore[arg-type]
    )
    res_to = mgr_to.connect("home")
    assert res_to.success is False
    assert mgr_to.state == ConnectionState.CONNECTION_FAILED

    # 2. Helper UAC cancelled -> DISCONNECTED (not CONNECTION_FAILED or CONNECTING)
    cancel_bridge = _StubBridge(lambda *_a: (_ for _ in ()).throw(eb.ElevationCancelledError()))
    mgr_cancel = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=cancel_bridge,  # type: ignore[arg-type]
    )
    res_cancel = mgr_cancel.connect("home")
    assert res_cancel.outcome == HelperOutcome.UAC_CANCELLED
    assert mgr_cancel.state == ConnectionState.DISCONNECTED

    # 3. Helper inconsistency: success=True without adapter_present must fail closed
    false_ok_bridge = _StubBridge(
        lambda *_a: eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="connect_ok",
            success=True,
            tunnel_name="home",
            service_state="RUNNING",
            adapter_present=False,
            adapter_checked=True,
            detail="Missing adapter",
        )
    )
    mgr_inconsistent = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=false_ok_bridge,  # type: ignore[arg-type]
    )
    res_inc = mgr_inconsistent.connect("home")
    assert res_inc.success is False
    assert res_inc.outcome == HelperOutcome.ADAPTER_DETECTION_FAILED
    assert mgr_inconsistent.state == ConnectionState.CONNECTION_FAILED

    # 4. External tunnel NOT_OWNED rejection
    ext_bridge = _StubBridge(
        lambda *_a: eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="not_owned",
            success=False,
            tunnel_name="home",
            service_state="RUNNING",
            adapter_present=True,
            adapter_checked=True,
            exit_code=22,
            detail="External WireGuard tunnel is not owned by MyTunnel.",
        )
    )
    mgr_ext = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=ext_bridge,  # type: ignore[arg-type]
    )
    res_ext = mgr_ext.disconnect("home")
    assert res_ext.outcome == HelperOutcome.NOT_OWNED
    assert res_ext.success is False
    assert mgr_ext.state == ConnectionState.CONNECTION_FAILED


def test_manager_status_combinations_distinguish_service_and_adapter(tmp_path: Path) -> None:
    hint = _installed_hint(tmp_path)

    # 1. Service RUNNING + Adapter present -> TUNNEL_ACTIVE (handshake_verified=False)
    mgr_active = WireGuardManager(
        registry_probe=lambda: [hint],
        service_inspector_fn=lambda n: eh.ServiceInspection(True, n, eh.SERVICE_RUNNING, "RUNNING"),
        adapter_inspector_fn=lambda _t: eh.AdapterInspection(True, True),
    )
    s1 = mgr_active.query_tunnel_status("home")
    assert isinstance(s1, TunnelStatusSnapshot)
    assert s1.state == ConnectionState.TUNNEL_ACTIVE
    assert s1.state != ConnectionState.HANDSHAKE_ESTABLISHED
    assert s1.handshake_verified is False

    # 2. Service RUNNING + Adapter absent -> CONNECTION_FAILED (NOT TUNNEL_ACTIVE)
    mgr_no_adp = WireGuardManager(
        registry_probe=lambda: [hint],
        service_inspector_fn=lambda n: eh.ServiceInspection(True, n, eh.SERVICE_RUNNING, "RUNNING"),
        adapter_inspector_fn=lambda _t: eh.AdapterInspection(True, False),
    )
    s2 = mgr_no_adp.query_tunnel_status("home")
    assert s2.state == ConnectionState.CONNECTION_FAILED
    assert s2.service_exists is True and s2.adapter_present is False

    # 3. Service absent + Adapter present -> CONNECTION_FAILED (NOT TUNNEL_ACTIVE)
    mgr_no_svc = WireGuardManager(
        registry_probe=lambda: [hint],
        service_inspector_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_inspector_fn=lambda _t: eh.AdapterInspection(True, True),
    )
    s3 = mgr_no_svc.query_tunnel_status("home")
    assert s3.state == ConnectionState.CONNECTION_FAILED
    assert s3.service_exists is False and s3.adapter_present is True

    # 4. Confirmed both service and adapter absent -> DISCONNECTED
    mgr_disc = WireGuardManager(
        registry_probe=lambda: [hint],
        service_inspector_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_inspector_fn=lambda _t: eh.AdapterInspection(True, False),
    )
    s4 = mgr_disc.query_tunnel_status("home")
    assert s4.state == ConnectionState.DISCONNECTED
    assert s4.adapter_checked is True
    assert mgr_disc.query_service_state("home") == ConnectionState.DISCONNECTED

    # 5. Adapter inspection certainty across bridge & direct: inconclusive must NEVER map to DISCONNECTED or TUNNEL_ACTIVE
    bridge_abs_fail = _StubBridge(
        lambda *_a: eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="status_ok",
            success=False,
            tunnel_name="home",
            service_state="ABSENT",
            adapter_present=False,
            adapter_checked=False,
            exit_code=16,
            detail="Adapter check failed.",
        )
    )
    mgr_abs_fail = WireGuardManager(registry_probe=lambda: [hint], elevation_bridge=bridge_abs_fail)  # type: ignore[arg-type]
    s5 = mgr_abs_fail.query_tunnel_status("home", use_bridge=True)
    assert s5.state == ConnectionState.CONNECTION_FAILED
    assert s5.adapter_checked is False

    bridge_run_fail = _StubBridge(
        lambda *_a: eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="status_ok",
            success=False,
            tunnel_name="home",
            service_state="RUNNING",
            adapter_present=False,
            adapter_checked=False,
            exit_code=16,
            detail="Adapter check failed.",
        )
    )
    mgr_run_fail = WireGuardManager(registry_probe=lambda: [hint], elevation_bridge=bridge_run_fail)  # type: ignore[arg-type]
    s6 = mgr_run_fail.query_tunnel_status("home", use_bridge=True)
    assert s6.state == ConnectionState.CONNECTION_FAILED
    assert s6.service_state == "RUNNING"
    assert s6.adapter_checked is False

    bridge_abs_confirmed = _StubBridge(
        lambda *_a: eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="status_ok",
            success=True,
            tunnel_name="home",
            service_state="ABSENT",
            adapter_present=False,
            adapter_checked=True,
            exit_code=0,
            detail="Confirmed absent.",
        )
    )
    mgr_abs_ok = WireGuardManager(registry_probe=lambda: [hint], elevation_bridge=bridge_abs_confirmed)  # type: ignore[arg-type]
    s7 = mgr_abs_ok.query_tunnel_status("home", use_bridge=True)
    assert s7.state == ConnectionState.DISCONNECTED
    assert s7.adapter_checked is True


def test_manager_prevents_concurrent_connect_and_disconnect_and_releases_guard(tmp_path: Path) -> None:
    import threading

    cfg, _ = _setup_cfg_mgr(tmp_path, "home")
    entered = threading.Event()
    release = threading.Event()
    fail_first = {"raise": False}

    def _blocking_handler(op: str, tun: str, _b: bytes | None) -> eb.BridgeResponse:
        if op == "CONNECT" and fail_first["raise"]:
            raise eb.BridgeTimeoutError()
        if op == "CONNECT":
            entered.set()
            assert release.wait(timeout=3.0)
            return eb.BridgeResponse(
                version="1.0",
                request_id="a" * 32,
                session_token="b" * 64,
                outcome="connect_ok",
                success=True,
                tunnel_name=tun,
                service_state="RUNNING",
                adapter_present=True,
                adapter_checked=True,
                runtime_file_retained=True,
                detail="Active.",
            )
        return eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="disconnect_ok",
            success=True,
            tunnel_name=tun,
            service_state="ABSENT",
            adapter_present=False,
            adapter_checked=True,
            runtime_file_retained=False,
            detail="Removed.",
        )

    bridge = _StubBridge(_blocking_handler)
    mgr = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=bridge,  # type: ignore[arg-type]
    )

    first_res: list[HelperOperationResult] = []
    t = threading.Thread(target=lambda: first_res.append(mgr.connect("home")), daemon=True)
    t.start()
    assert entered.wait(timeout=2.0)

    # Reading state while IPC runs must NOT deadlock (lock is not held during blocking I/O)
    assert mgr.state == ConnectionState.CONNECTING

    # Overlapping Connect or Disconnect must fail immediately with controlled busy result
    dup_c = mgr.connect("home")
    dup_d = mgr.disconnect("home")
    assert dup_c.success is False and "already in progress" in dup_c.detail
    assert dup_d.success is False and "already in progress" in dup_d.detail
    assert mgr.state == ConnectionState.CONNECTING  # In-flight state undisturbed
    assert len(bridge.calls) == 1

    release.set()
    t.join(timeout=2.0)
    assert len(first_res) == 1 and first_res[0].success is True
    assert mgr.state == ConnectionState.TUNNEL_ACTIVE

    # Guard released cleanly on success -> subsequent disconnect works
    d_ok = mgr.disconnect("home")
    assert d_ok.success is True and mgr.state == ConnectionState.DISCONNECTED

    # Guard must ALSO release cleanly after an exception inside connect()
    fail_first["raise"] = True
    err_res = mgr.connect("home")
    assert err_res.success is False and mgr.state == ConnectionState.CONNECTION_FAILED
    fail_first["raise"] = False
    ok_after_err = mgr.connect("home")
    assert ok_after_err.success is True and mgr.state == ConnectionState.TUNNEL_ACTIVE


def test_manager_disconnect_retains_runtime_files_and_sets_cleanup_warning_on_failed_inspection(tmp_path: Path) -> None:
    cfg, _ = _setup_cfg_mgr(tmp_path, "home")
    progdata = tmp_path / "ProgramData"
    runtime_dir = progdata / "MyTunnel" / "runtime"
    runtime_dir.mkdir(parents=True)
    dpapi_path = runtime_dir / "home.conf.dpapi"
    owner_path = runtime_dir / "home.owner.json"
    dpapi_path.write_bytes(b"encrypted-dpapi")
    owner_path.write_text("{}", encoding="utf-8")

    class _FakeWin32Ops:
        def is_reparse_point(self, _p: Path) -> bool:
            return False

        def validate_existing_protected_directory(self, _p: Path) -> None:
            return None

    # Execute actual elevated_helper disconnect handler through the bridge where adapter check fails
    def _pipe_roundtrip(_inf: object, _pname: str, _pid: int, framed_req: bytes) -> bytes:
        idx = 0

        def _r(n: int) -> bytes:
            nonlocal idx
            chunk = framed_req[idx : idx + n]
            idx += n
            return chunk

        raw_req = eh.read_framed_pipe_message(_r)
        return eh.process_ipc_request_bytes(
            raw_req,
            disconnect_fn=lambda tun: eh.execute_disconnect_operation(
                tun,
                program_data_root=progdata,
                wireguard_exe_fn=lambda: _installed_hint(tmp_path).wireguard_exe or Path("wireguard.exe"),
                service_inspector_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
                adapter_inspector_fn=lambda _t: eh.AdapterInspection(checked=False, present=False),
                win32_ops=_FakeWin32Ops(),
                sleep_fn=lambda _s: None,
                poll_attempts=1,
            ),
        )

    info = eb.ProtectedInstallationInfo(
        install_root=tmp_path / "PF" / "MyTunnel",
        helper_path=tmp_path / "PF" / "MyTunnel" / "mytunnel_helper.py",
        python_exe=tmp_path / "PF" / "MyTunnel" / "runtime_py" / "python.exe",
        manifest_path=tmp_path / "PF" / "MyTunnel" / "install_manifest.json",
        helper_sha256="a" * 64,
        verified_file_count=4,
        launcher_exe=tmp_path / "PF" / "MyTunnel" / "mytunnel_launcher.exe",
        launcher_sha256="c" * 64,
    )
    bridge = eb.ElevationBridge(
        expected_helper_sha256=info.helper_sha256,
        expected_launcher_sha256=info.launcher_sha256,
        verify_install_fn=lambda: info,
        ipc_roundtrip_fn=_pipe_roundtrip,
    )
    mgr = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=bridge,
    )

    res = mgr.disconnect("home")
    assert res.success is False
    assert res.outcome == HelperOutcome.CLEANUP_FAILED
    assert res.runtime_file_retained is True
    assert dpapi_path.exists() and owner_path.exists()
    assert mgr.cleanup_warning is not None
    assert "home.conf.dpapi" in mgr.cleanup_warning


def test_wireguard_worker_runs_and_emits_signals_safely(tmp_path: Path) -> None:
    cfg, _ = _setup_cfg_mgr(tmp_path, "home")
    bridge = _StubBridge(
        lambda op, tun, _b: eb.BridgeResponse(
            version="1.0",
            request_id="a" * 32,
            session_token="b" * 64,
            outcome="connect_ok",
            success=True,
            tunnel_name=tun,
            service_state="RUNNING",
            adapter_present=True,
            adapter_checked=True,
            runtime_file_retained=True,
            detail="Active.",
        )
    )
    mgr = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=bridge,  # type: ignore[arg-type]
    )
    worker = WireGuardWorker(mgr)
    emitted_results: list[HelperOperationResult] = []
    emitted_states: list[ConnectionState] = []
    worker.operation_finished.connect(emitted_results.append)
    worker.state_updated.connect(emitted_states.append)

    worker.run_connect("home")
    assert len(emitted_results) == 1
    assert emitted_results[0].outcome == HelperOutcome.CONNECT_OK
    assert emitted_states == [ConnectionState.TUNNEL_ACTIVE]

    # Also test querying STATUS over ElevationBridge and thread-safe QThread execution
    status_bridge = _StubBridge(
        lambda op, tun, _b: eb.BridgeResponse(
            version="1.0",
            request_id="c" * 32,
            session_token="d" * 64,
            outcome="status_ok",
            success=True,
            tunnel_name=tun,
            service_state="RUNNING",
            adapter_present=True,
            adapter_checked=True,
            runtime_file_retained=True,
            detail="OK",
        )
    )
    mgr_status = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=status_bridge,  # type: ignore[arg-type]
    )
    snap_bridge = mgr_status.query_tunnel_status("home", use_bridge=True)
    assert snap_bridge.state == ConnectionState.TUNNEL_ACTIVE
    assert snap_bridge.handshake_verified is False

    import threading
    import time
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    mgr_bg = WireGuardManager(
        registry_probe=lambda: [_installed_hint(tmp_path)],
        config_manager=cfg,
        elevation_bridge=bridge,  # type: ignore[arg-type]
        service_inspector_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_inspector_fn=lambda _t: eh.AdapterInspection(True, False),
    )
    t_worker = WireGuardWorker(mgr_bg)
    done_evt = threading.Event()
    status_snapshots: list[TunnelStatusSnapshot] = []
    t_worker.status_ready.connect(lambda snap: (status_snapshots.append(snap), done_evt.set()))
    bg = threading.Thread(target=t_worker.run_status, args=("home",), kwargs={"use_bridge": False}, daemon=True)
    bg.start()
    deadline = time.monotonic() + 3.0
    while not done_evt.is_set() and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    bg.join(timeout=1.0)
    assert done_evt.is_set()
    assert len(status_snapshots) == 1
    assert status_snapshots[0].state == ConnectionState.DISCONNECTED
