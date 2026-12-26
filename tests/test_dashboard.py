"""Milestone 3, Step 4 tests for PySide6 dashboard worker integration and shutdown safety."""

from __future__ import annotations

import base64
import ctypes
import gc
import os
import threading
import time
import weakref
from pathlib import Path

import pytest
import shiboken6
from PySide6.QtCore import QEvent, QObject, Qt, QThread, QTimer
from PySide6.QtWidgets import QApplication, QMessageBox

from core import elevated_helper as eh
from core import elevation_bridge as eb
from core.config_manager import ConfigManager
from core.network_info import NetworkLookupError
from core.wireguard_manager import TunnelStatusSnapshot, WireGuardInstallation, WireGuardManager, WireGuardWorker
from models.connection import (
    AppSettings,
    ConnectionState,
    DashboardSnapshot,
    HelperOperationResult,
    HelperOutcome,
    PublicIPInfo,
)
from ui import dashboard as ui_dashboard
from ui.main_window import MainWindow


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _installed_wg() -> WireGuardInstallation:
    return WireGuardInstallation(
        installed=True,
        install_dir=Path(r"C:\Program Files\WireGuard"),
        wireguard_exe=Path(r"C:\Program Files\WireGuard\wireguard.exe"),
        wg_exe=Path(r"C:\Program Files\WireGuard\wg.exe"),
        version="1.1.1",
        is_admin=False,
        permission_status="Standard user (explicit UAC on Connect)",
        detection_source="Registry",
        detail="Detected WireGuard 1.1.1.",
    )


def _setup_cfg(tmp_path: Path, names: tuple[str, ...] = ("alpha", "beta")) -> tuple[ConfigManager, str]:
    priv = base64.b64encode(b"\x11" * 32).decode("ascii")
    pub = base64.b64encode(b"\x22" * 32).decode("ascii")
    cfg = ConfigManager(
        vault_dir=tmp_path / "vault",
        protect_fn=lambda b: b"DPAPI:" + b,
        unprotect_fn=lambda b: b[6:],
    )
    for idx, name in enumerate(names, start=1):
        conf = tmp_path / f"{name}.conf"
        conf.write_text(
            f"[Interface]\nPrivateKey = {priv}\nAddress = 10.254.254.{idx}/32\n"
            f"[Peer]\nPublicKey = {pub}\nEndpoint = 192.0.2.{idx}:51820\n"
            f"AllowedIPs = 10.254.254.{idx + 10}/32\n",
            encoding="utf-8",
        )
        cfg.import_profile(conf, profile_name=name, overwrite=False)
    return cfg, priv


def _pump_until(app: QApplication, predicate: object, timeout_s: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():  # type: ignore[operator]
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())  # type: ignore[operator]


class _MockBridge:
    def __init__(self, handler: object) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str]] = []

    def execute(self, op: str, tunnel_name: str, config_bytes: bytes | None = None) -> eb.BridgeResponse:
        self.calls.append((op, tunnel_name))
        return self._handler(op, tunnel_name, config_bytes)  # type: ignore[operator]


def _make_manager(
    tmp_path: Path,
    cfg: ConfigManager,
    bridge_handler: object,
    *,
    installed: bool = True,
    service_fn: object | None = None,
    adapter_fn: object | None = None,
) -> WireGuardManager:
    inst = _installed_wg() if installed else WireGuardInstallation(
        installed=False,
        version="Not installed",
        is_admin=False,
        permission_status="Standard user",
        detail="WireGuard not installed.",
    )

    class _ManagedMock(WireGuardManager):
        def detect_installation(self) -> WireGuardInstallation:
            return inst

    return _ManagedMock(
        config_manager=cfg,
        elevation_bridge=_MockBridge(bridge_handler),  # type: ignore[arg-type]
        service_inspector_fn=service_fn or (lambda n: eh.ServiceInspection(False, n, 0, "ABSENT")),
        adapter_inspector_fn=adapter_fn or (lambda _t: eh.AdapterInspection(True, False)),
    )


def test_connect_and_disconnect_run_in_background_qthread_and_clean_up_refs(
    qapp: QApplication, tmp_path: Path
) -> None:
    cfg, priv = _setup_cfg(tmp_path)
    gui_ident = threading.get_ident()
    observed_threads: list[tuple[str, int, bool]] = []
    block_connect = threading.Event()
    entered_connect = threading.Event()

    def _handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        observed_threads.append((op, threading.get_ident(), QThread.currentThread() is qapp.thread()))
        if op == "CONNECT":
            entered_connect.set()
            assert block_connect.wait(timeout=3.0)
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
                detail="Service RUNNING and Wintun adapter present.",
            )
        return eb.BridgeResponse(
            version="1.0",
            request_id="c" * 32,
            session_token="d" * 64,
            outcome="disconnect_ok",
            success=True,
            tunnel_name=tun,
            service_state="ABSENT",
            adapter_present=False,
            adapter_checked=True,
            runtime_file_retained=False,
            detail="Cleaned up cleanly.",
        )

    mgr = _make_manager(tmp_path, cfg, _handler)
    created_workers: list[weakref.ref[WireGuardWorker]] = []
    created_threads: list[weakref.ref[QThread]] = []

    def _factory(m: WireGuardManager) -> WireGuardWorker:
        w = WireGuardWorker(m)
        created_workers.append(weakref.ref(w))
        return w

    window = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        worker_factory=_factory,
    )
    try:
        dash = window.dashboard
        assert dash.status_badge.text() == "Disconnected"
        assert dash.connect_button.text() == "Connect"

        # Click Connect -> runs off GUI thread while UI stays responsive
        dash.connect_button.click()
        assert entered_connect.wait(timeout=2.0)

        job = next(iter(dash._jobs.values()))  # noqa: SLF001
        created_threads.append(weakref.ref(job["thread"]))  # type: ignore[arg-type]
        del job

        # UI controls disabled during operation & duplicate click ignored
        assert dash.status_badge.text() == "Connecting"
        assert dash.connect_button.text() == "Connecting…"
        assert dash.connect_button.isEnabled() is False
        assert dash.overview_profile_combo.isEnabled() is False
        assert dash.profile_list.isEnabled() is False
        assert dash.import_btn.isEnabled() is False
        assert dash.remove_btn.isEnabled() is False
        assert dash.rescan_btn.isEnabled() is False
        assert dash.dev_preview_cb.isEnabled() is False

        dash._on_connect_clicked()  # Duplicate call must be blocked
        assert len(dash._jobs) == 1  # noqa: SLF001

        # Verify GUI event loop remains responsive while worker is blocked
        timer_fired = {"ok": False}
        QTimer.singleShot(15, lambda: timer_fired.__setitem__("ok", True))
        dash.set_active_page(1)
        assert _pump_until(qapp, lambda: timer_fired["ok"], timeout_s=1.0)
        dash.set_active_page(0)

        # Profile selection, removal, and import blocked during active operation
        extra = tmp_path / "gamma.conf"
        extra.write_text((tmp_path / "alpha.conf").read_text(encoding="utf-8"), encoding="utf-8")
        dash.select_profile_by_index(1)
        assert dash._selected_profile_name == "alpha"  # noqa: SLF001
        assert dash.remove_selected_profile(skip_confirmation=True) is False
        assert dash.import_config_file(extra, overwrite=True) is None

        # Release Connect worker
        block_connect.set()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)

        assert observed_threads[0][0] == "CONNECT"
        assert observed_threads[0][1] != gui_ident
        assert observed_threads[0][2] is False  # Ran on background QThread, NOT GUI thread!

        assert dash.status_badge.text() == "Tunnel Active"
        assert dash.connect_button.text() == "Disconnect"
        assert dash.connect_button.isEnabled() is True
        assert dash.row_service_state.value_label.text() == "RUNNING"
        assert dash.row_adapter_status.value_label.text() == "Present (Verified)"
        assert dash.row_active_tunnel.value_label.text() == "alpha"
        assert "Handshake Established" not in dash.status_badge.text()

        # Click Disconnect -> runs off GUI thread -> Disconnected
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)

        assert observed_threads[1][0] == "DISCONNECT"
        assert observed_threads[1][1] != gui_ident
        assert observed_threads[1][2] is False
        assert dash.status_badge.text() == "Disconnected"
        assert dash.connect_button.text() == "Connect"
        assert dash.row_active_tunnel.value_label.text() == "None"
        assert dash._selected_profile_name == "alpha"  # Selected profile preserved!  # noqa: SLF001
        assert priv not in dash.log_viewer.toPlainText()

        # Pump DeferredDelete & GC to verify QThread and WireGuardWorker refs are released cleanly
        for _ in range(10):
            qapp.processEvents()
            qapp.sendPostedEvents()
        gc.collect()
        assert created_workers[0]() is None
        assert created_threads[0]() is None
    finally:
        block_connect.set()
        window.close()
        _pump_until(qapp, lambda: not window.dashboard.has_running_operations(), timeout_s=2.0)


def test_connect_and_disconnect_verification_failures_and_uac_cancel(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    mode = {"case": "false_active"}
    tunnel_still_up = {"up": True}

    def _handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        if op == "CONNECT":
            if mode["case"] == "false_active":
                return eb.BridgeResponse(
                    version="1.0",
                    request_id="a" * 32,
                    session_token="b" * 64,
                    outcome="connect_ok",
                    success=True,
                    tunnel_name=tun,
                    service_state="RUNNING",
                    adapter_present=False,
                    adapter_checked=True,
                    detail="Adapter missing despite RUNNING service.",
                )
            if mode["case"] == "uac_cancel":
                raise eb.ElevationCancelledError()
            if mode["case"] == "connect_ok":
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
                    detail="Connected.",
                )
            raise eb.BridgeTimeoutError("Timed out talking to helper.")

        if mode["case"] == "uac_cancel_disconnect":
            raise eb.ElevationCancelledError()
        if mode["case"] == "cleanup_fail":
            return eb.BridgeResponse(
                version="1.0",
                request_id="a" * 32,
                session_token="b" * 64,
                outcome="cleanup_failed",
                success=False,
                tunnel_name=tun,
                service_state="ABSENT",
                adapter_present=False,
                adapter_checked=False,
                runtime_file_retained=True,
                retained_path=r"C:\ProgramData\MyTunnel\runtime\alpha.conf.dpapi",
                detail="Adapter inspection inconclusive; runtime file retained.",
            )
        tunnel_still_up["up"] = False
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
            detail="Disconnected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _handler,
        service_fn=lambda n: eh.ServiceInspection(tunnel_still_up["up"], n, eh.SERVICE_RUNNING if tunnel_still_up["up"] else 0, "RUNNING" if tunnel_still_up["up"] else "ABSENT"),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_still_up["up"]),
    )
    monkeypatch.setattr(QMessageBox, "question", lambda *_a: QMessageBox.StandardButton.Yes)

    window = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=True),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash = window.dashboard

        # Wait — simulate clean start first without auto-active mock:
        tunnel_still_up["up"] = False
        dash.refresh_live_state()
        assert dash.status_badge.text() == "Disconnected"

        # 1. Incomplete evidence (service RUNNING but adapter absent) -> Connection Failed (NEVER Tunnel Active)
        mode["case"] = "false_active"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.connect_button.text() == "Connect"

        # 2. Failed Connect (bridge timeout) -> Connection Failed
        mode["case"] = "timeout"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert "Timed out" in dash.status_detail_label.text()

        # 3. UAC cancelled on Connect after previous CONNECTION_FAILED preserves CONNECTION_FAILED
        mode["case"] = "uac_cancel"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert "Timed out" in dash.status_detail_label.text()

        # From verified Disconnected, UAC cancelled on Connect remains Disconnected
        tunnel_still_up["up"] = False
        dash.refresh_live_state()
        assert dash.status_badge.text() == "Disconnected"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Disconnected"

        # 4. Real verified Connect -> Disconnect UAC cancelled keeps Tunnel Active!
        mode["case"] = "connect_ok"
        tunnel_still_up["up"] = True
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Tunnel Active"

        # If user declines confirmation prompt when confirm_before_disconnect=True, no worker starts
        monkeypatch.setattr(QMessageBox, "question", lambda *_a: QMessageBox.StandardButton.No)
        dash.connect_button.click()
        assert not dash.has_running_operations()
        assert dash.status_badge.text() == "Tunnel Active"

        # If user confirms prompt, UAC cancel during Disconnect keeps Tunnel Active (never Disconnected!)
        monkeypatch.setattr(QMessageBox, "question", lambda *_a: QMessageBox.StandardButton.Yes)
        mode["case"] = "uac_cancel_disconnect"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Tunnel Active"
        assert dash.connect_button.text() == "Disconnect"

        # 5. Cleanup failure -> Connection Failed + visible cleanup warning (NEVER Disconnected!)
        mode["case"] = "cleanup_fail"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.cleanup_warning_label.isHidden() is False
        assert "alpha.conf.dpapi" in dash.cleanup_warning_label.text()

        # 6. Support rendering HANDSHAKE_ESTABLISHED explicitly if supplied in snapshot, without generating it live
        dash.apply_snapshot(DashboardSnapshot(state=ConnectionState.HANDSHAKE_ESTABLISHED, active_tunnel_name="alpha"))
        assert dash.status_badge.text() == "Handshake Established"
        assert dash.connect_button.text() == "Disconnect"
    finally:
        window.close()


def test_inconclusive_inspection_worker_exceptions_dev_preview_and_safe_close(
    qapp: QApplication, tmp_path: Path
) -> None:
    cfg, priv = _setup_cfg(tmp_path, ("alpha",))

    # 1. Inconclusive adapter inspection (adapter_checked=False) must NEVER show Disconnected
    mgr_inc = _make_manager(
        tmp_path,
        cfg,
        lambda *_a: None,
        service_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_fn=lambda _t: eh.AdapterInspection(checked=False, present=False),
    )
    win_inc = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr_inc,
        config_manager=cfg,
    )
    try:
        dash_inc = win_inc.dashboard
        assert dash_inc.status_badge.text() == "Connection Failed"
        assert dash_inc.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"
    finally:
        win_inc.close()

    # 2. Worker exception does not crash GUI and redacts any PrivateKey strings
    class _ExplodingWorker(WireGuardWorker):
        def run_connect(self, _profile_name: str) -> None:
            self.operation_failed.emit(f"Crash! [Interface] PrivateKey = {priv}")

    win_err = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_make_manager(tmp_path, cfg, lambda *_a: None),
        config_manager=cfg,
        worker_factory=lambda m: _ExplodingWorker(m),
    )
    try:
        dash_err = win_err.dashboard
        dash_err.connect_button.click()
        assert _pump_until(qapp, lambda: not dash_err.has_running_operations(), timeout_s=2.0)
        assert dash_err.status_badge.text() == "Connection Failed"
        assert dash_err.connect_button.isEnabled() is True
        assert priv not in dash_err.status_detail_label.text()
        assert priv not in dash_err.log_viewer.toPlainText()
    finally:
        win_err.close()

    # 3. Development Preview stays strictly sample-only (never calls WireGuardManager bridge)
    bridge_calls_in_preview: list[object] = []
    win_prev = MainWindow(
        settings=AppSettings(development_preview_mode=True, confirm_before_disconnect=False),
        wireguard_manager=_make_manager(
            tmp_path, cfg, lambda *a: bridge_calls_in_preview.append(a)
        ),
        config_manager=cfg,
    )
    try:
        dash_prev = win_prev.dashboard
        assert dash_prev.dev_banner.isHidden() is False
        assert "SAMPLE" in dash_prev.status_badge.text()
        dash_prev.connect_button.click()
        assert dash_prev.status_badge.text() == "Disconnected (SAMPLE)"
        dash_prev.connect_button.click()
        assert dash_prev.status_badge.text() == "Tunnel Active (SAMPLE)"
        assert bridge_calls_in_preview == []
    finally:
        win_prev.close()

    # 4. Closing application while background worker QThread is running:
    #    must NOT destroy or terminate running QThread; defers cleanly until finished!
    started = threading.Event()
    release = threading.Event()

    def _blocking_connect(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        started.set()
        assert release.wait(timeout=4.0)
        return eb.BridgeResponse(
            version="1.0",
            request_id="e" * 32,
            session_token="f" * 64,
            outcome="connect_ok",
            success=True,
            tunnel_name=tun,
            service_state="RUNNING",
            adapter_present=True,
            adapter_checked=True,
            runtime_file_retained=True,
            detail="Finished during shutdown.",
        )

    win_close = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_make_manager(tmp_path, cfg, _blocking_connect),
        config_manager=cfg,
    )
    try:
        win_close.show()
        dash_close = win_close.dashboard
        dash_close.connect_button.click()
        assert started.wait(timeout=2.0)

        active_thread = next(iter(dash_close._jobs.values()))["thread"]  # noqa: SLF001
        assert isinstance(active_thread, QThread)
        assert active_thread.isRunning() is True

        # Trigger close during active operation -> hides cleanly, keeps QThread alive, blocks new ops!
        win_close.close()
        qapp.processEvents()
        assert win_close._pending_close is True  # noqa: SLF001
        assert win_close.isVisible() is False
        assert active_thread.isRunning() is True
        assert dash_close.has_running_operations() is True
        dash_close._on_connect_clicked()  # Must not start new operation during shutdown
        assert len(dash_close._jobs) == 1  # noqa: SLF001

        # Let worker complete -> thread stops naturally, refs cleaned up, pending close finishes
        release.set()
        assert _pump_until(qapp, lambda: not dash_close.has_running_operations(), timeout_s=3.0)
        assert active_thread.isRunning() is False
        assert win_close._pending_close is False  # noqa: SLF001
    finally:
        release.set()
        _pump_until(qapp, lambda: not win_close.dashboard.has_running_operations(), timeout_s=2.0)


def test_dashboard_guards_missing_wireguard_no_profile_unknown_status_and_unhandled_worker_crash(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_empty = ConfigManager(vault_dir=tmp_path / "empty_vault")
    warnings: list[str] = []
    infos: list[str] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _p, title, _t: warnings.append(title))
    monkeypatch.setattr(QMessageBox, "information", lambda _p, title, _t: infos.append(title))

    # 1. Missing WireGuard rejects Connect cleanly without starting any worker
    win_missing = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_make_manager(tmp_path, cfg_empty, lambda *_a: None, installed=False),
        config_manager=cfg_empty,
    )
    try:
        win_missing.dashboard.connect_button.click()
        assert warnings == ["WireGuard Not Installed"]
        assert not win_missing.dashboard.has_running_operations()
    finally:
        win_missing.close()

    # 2. Installed WireGuard with zero profiles rejects Connect cleanly
    win_noprof = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_make_manager(tmp_path, cfg_empty, lambda *_a: None, installed=True),
        config_manager=cfg_empty,
    )
    try:
        win_noprof.dashboard.connect_button.click()
        assert infos == ["No Profile Selected"]
        assert not win_noprof.dashboard.has_running_operations()

        # 3. Inconclusive Unknown service state via apply_status_snapshot never displays Disconnected
        win_noprof.dashboard.apply_status_snapshot(
            TunnelStatusSnapshot(
                state=ConnectionState.DISCONNECTED,
                tunnel_name="home",
                service_exists=False,
                service_state="Unknown",
                adapter_present=False,
                adapter_checked=True,
                detail="Unknown SCM state.",
            )
        )
        assert win_noprof.dashboard.status_badge.text() == "Connection Failed"
    finally:
        win_noprof.close()

    # 4. Unhandled exception escaping worker without emitting signals still resets Connecting cleanly
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))

    class _CrashingWorker(WireGuardWorker):
        def run_connect(self, _profile_name: str) -> None:
            raise RuntimeError("Unhandled crash before emitting signals!")

    win_crash = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_make_manager(tmp_path, cfg, lambda *_a: None, installed=True),
        config_manager=cfg,
        worker_factory=lambda m: _CrashingWorker(m),
    )
    try:
        dash_crash = win_crash.dashboard
        dash_crash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash_crash.has_running_operations(), timeout_s=2.0)
        assert dash_crash.status_badge.text() == "Connection Failed"
        assert dash_crash.connect_button.isEnabled() is True
    finally:
        win_crash.close()


def test_review_uac_cancel_preserves_evidence_and_unresolved_tunnel_locks_controls(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review Findings 1 & 2: UAC cancel preserves prior evidence; unresolved tunnels lock profile ops."""
    cfg, _priv = _setup_cfg(tmp_path, ("alpha", "beta"))
    probe_state = {"service_exists": False, "service_state": "ABSENT", "adapter_checked": False, "adapter_present": False}
    bridge_mode = {"case": "uac_cancel"}

    def _handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        if bridge_mode["case"] in ("uac_cancel", "uac_cancel_disconnect"):
            raise eb.ElevationCancelledError()
        if bridge_mode["case"] == "connect_ok":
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
                detail="Connected.",
            )
        if bridge_mode["case"] == "cleanup_fail":
            return eb.BridgeResponse(
                version="1.0",
                request_id="a" * 32,
                session_token="b" * 64,
                outcome="cleanup_failed",
                success=False,
                tunnel_name=tun,
                service_state="STOP_PENDING",
                adapter_present=False,
                adapter_checked=False,
                runtime_file_retained=True,
                retained_path=r"C:\ProgramData\MyTunnel\runtime\alpha.conf.dpapi",
                detail="Cleanup incomplete; adapter inspection inconclusive.",
            )
        if bridge_mode["case"] == "not_owned":
            return eb.BridgeResponse(
                version="1.0",
                request_id="a" * 32,
                session_token="b" * 64,
                outcome="not_owned",
                success=False,
                tunnel_name=tun,
                service_state="RUNNING",
                adapter_present=True,
                adapter_checked=True,
                runtime_file_retained=False,
                detail="External WireGuard tunnel is not owned by MyTunnel.",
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
            detail="Disconnected cleanly.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _handler,
        service_fn=lambda n: eh.ServiceInspection(
            bool(probe_state["service_exists"]),
            n,
            0,
            str(probe_state["service_state"]),
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(
            checked=bool(probe_state["adapter_checked"]),
            present=bool(probe_state["adapter_present"]),
        ),
    )
    monkeypatch.setattr(QMessageBox, "question", lambda *_a: QMessageBox.StandardButton.Yes)

    window = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash = window.dashboard

        # 1a. Initial status inconclusive (adapter_checked=False) + cancelled Connect -> stays CONNECTION_FAILED!
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"
        bridge_mode["case"] = "uac_cancel"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"
        assert dash.row_service_state.value_label.text() == "ABSENT"  # Preserved verbatim, not fabricated Absent (Verified)

        # 1b. Verified Disconnected + cancelled Connect -> stays Disconnected
        probe_state.update({"service_exists": False, "service_state": "ABSENT", "adapter_checked": True, "adapter_present": False})
        dash.refresh_live_state()
        assert dash.status_badge.text() == "Disconnected"
        assert dash.row_adapter_status.value_label.text() == "Absent (Verified)"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Disconnected"
        assert dash.row_adapter_status.value_label.text() == "Absent (Verified)"

        # 1c. Verified Tunnel Active + cancelled Disconnect -> stays Tunnel Active
        bridge_mode["case"] = "connect_ok"
        probe_state.update({"service_exists": True, "service_state": "RUNNING", "adapter_checked": True, "adapter_present": True})
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Tunnel Active"

        bridge_mode["case"] = "uac_cancel_disconnect"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Tunnel Active"
        assert dash.row_active_tunnel.value_label.text() == "alpha"
        assert dash.row_adapter_status.value_label.text() == "Present (Verified)"

        # 1d & 2. Cleanup failure enters unresolved state:
        #         - UAC cancel during Disconnect preserves unresolved state + cleanup_warning + uncertain adapter
        #         - Profile combo/list, import, remove, Dev Preview are disabled AND blocked via direct method calls
        bridge_mode["case"] = "cleanup_fail"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_active_tunnel.value_label.text() == "alpha"
        assert dash.cleanup_warning_label.isHidden() is False
        saved_warning = dash.cleanup_warning_label.text()

        # Verify visible controls locked (Disconnect + Re-Scan remain enabled)
        assert dash.connect_button.isEnabled() is True
        assert dash.connect_button.text() == "Disconnect"
        assert dash.rescan_btn.isEnabled() is True
        assert dash.overview_profile_combo.isEnabled() is False
        assert dash.profile_list.isEnabled() is False
        assert dash.import_btn.isEnabled() is False
        assert dash.remove_btn.isEnabled() is False
        assert dash.dev_preview_cb.isEnabled() is False

        # Verify direct method calls cannot bypass lock
        extra_conf = tmp_path / "extra_gamma.conf"
        extra_conf.write_text((tmp_path / "alpha.conf").read_text(encoding="utf-8"), encoding="utf-8")
        dash.select_profile_by_index(1)
        assert dash._selected_profile_name == "alpha"  # noqa: SLF001
        assert dash.import_config_file(extra_conf, overwrite=True) is None
        assert dash.remove_selected_profile(skip_confirmation=True) is False
        dash.dev_preview_cb.setChecked(True)
        assert dash.settings.development_preview_mode is False

        # UAC cancel while unresolved must preserve CONNECTION_FAILED, tunnel name, cleanup warning & uncertain adapter
        bridge_mode["case"] = "uac_cancel_disconnect"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_active_tunnel.value_label.text() == "alpha"
        assert dash.cleanup_warning_label.text() == saved_warning
        assert dash.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"
        assert dash.overview_profile_combo.isEnabled() is False

        # NOT_OWNED Disconnect establishes external ownership (no retained file) and unlocks profile controls.
        # Because HelperOperationResult omits adapter_checked, adapter status must stay "Not checked".
        bridge_mode["case"] = "not_owned"
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_active_tunnel.value_label.text() == "None"
        assert dash.row_adapter_status.value_label.text() == "Not checked"
        assert dash.overview_profile_combo.isEnabled() is True
        assert dash.import_btn.isEnabled() is True
        assert dash.remove_btn.isEnabled() is True
        assert dash.dev_preview_cb.isEnabled() is True

        # Authoritative absence re-scan transitions to Disconnected & unlocks after an
        # unresolved Disconnect timeout (no cleanup_warning set; service/adapter subsequently absent).
        rescan_dir = tmp_path / "rescan_unlock"
        rescan_dir.mkdir()
        cfg2, _ = _setup_cfg(rescan_dir, ("alpha", "beta"))
        probe2 = {"service_exists": True, "service_state": "RUNNING", "adapter_checked": True, "adapter_present": True}

        def _handler2(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
            if op == "CONNECT":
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
                    detail="Connected.",
                )
            raise eb.BridgeTimeoutError("Disconnect IPC timed out.")

        mgr2 = _make_manager(
            rescan_dir,
            cfg2,
            _handler2,
            service_fn=lambda n: eh.ServiceInspection(bool(probe2["service_exists"]), n, 0, str(probe2["service_state"])),
            adapter_fn=lambda _t: eh.AdapterInspection(checked=bool(probe2["adapter_checked"]), present=bool(probe2["adapter_present"])),
        )
        win2 = MainWindow(
            settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
            wireguard_manager=mgr2,
            config_manager=cfg2,
        )
        try:
            d2 = win2.dashboard
            probe2.update({"service_exists": False, "service_state": "ABSENT", "adapter_checked": True, "adapter_present": False})
            d2.refresh_live_state()
            d2.connect_button.click()
            assert _pump_until(qapp, lambda: not d2.has_running_operations(), timeout_s=3.0)
            assert d2.status_badge.text() == "Tunnel Active"
            d2.connect_button.click()  # BridgeTimeoutError -> CONNECTION_FAILED with active_tunnel_name="alpha"
            assert _pump_until(qapp, lambda: not d2.has_running_operations(), timeout_s=3.0)
            assert d2.status_badge.text() == "Connection Failed"
            assert d2.row_active_tunnel.value_label.text() == "alpha"
            assert d2.overview_profile_combo.isEnabled() is False

            # Inconclusive Re-Scan MUST stay locked in Connection Failed
            probe2.update({"service_exists": False, "service_state": "ABSENT", "adapter_checked": False, "adapter_present": False})
            d2._on_run_diagnostics_clicked()
            assert d2.status_badge.text() == "Connection Failed"
            assert d2.overview_profile_combo.isEnabled() is False

            # Authoritative absence Re-Scan unlocks cleanly
            probe2.update({"service_exists": False, "service_state": "ABSENT", "adapter_checked": True, "adapter_present": False})
            d2._on_run_diagnostics_clicked()
            assert d2.status_badge.text() == "Disconnected"
            assert d2.connect_button.text() == "Connect"
            assert d2.overview_profile_combo.isEnabled() is True
        finally:
            win2.close()
    finally:
        window.close()


def test_review_thread_wait_retry_explicit_absence_and_worker_setup_failure(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review Findings 3, 4 & 5: conditional wait(50) cleanup, strict absence evidence, safe setup failure."""
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    probe_state = {"service_exists": False, "service_state": "ABSENT", "adapter_checked": True, "adapter_present": False}

    def _ok_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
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
            detail="Connected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _ok_handler,
        service_fn=lambda n: eh.ServiceInspection(
            bool(probe_state["service_exists"]),
            n,
            0,
            str(probe_state["service_state"]),
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(
            checked=bool(probe_state["adapter_checked"]),
            present=bool(probe_state["adapter_present"]),
        ),
    )

    # Finding 4: Require ALL 6 explicit absence conditions across _probe_and_update_status & apply_status_snapshot
    win4 = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash4 = win4.dashboard
        assert dash4.status_badge.text() == "Disconnected"

        inconsistent_cases = [
            # (state, service_exists, service_state, adapter_checked, adapter_present)
            (ConnectionState.DISCONNECTED, False, "STOPPED", True, False),
            (ConnectionState.DISCONNECTED, False, "RUNNING", True, False),
            (ConnectionState.DISCONNECTED, True, "ABSENT", True, False),
            (ConnectionState.DISCONNECTED, False, "ABSENT", False, False),
            (ConnectionState.DISCONNECTED, False, "ABSENT", True, True),
        ]
        for st, s_ex, s_st, a_chk, a_pres in inconsistent_cases:
            snap_bad = TunnelStatusSnapshot(
                state=st,
                tunnel_name="alpha",
                service_exists=s_ex,
                service_state=s_st,
                adapter_present=a_pres,
                adapter_checked=a_chk,
                detail="Inconsistent check.",
            )
            dash4.apply_status_snapshot(snap_bad)
            assert dash4.status_badge.text() == "Connection Failed"

        # Same check directly via _probe_and_update_status with inconsistent query_tunnel_status snapshot
        with monkeypatch.context() as mp:
            mp.setattr(
                mgr,
                "query_tunnel_status",
                lambda tun, use_bridge=False: TunnelStatusSnapshot(
                    state=ConnectionState.DISCONNECTED,
                    tunnel_name=tun,
                    service_exists=False,
                    service_state="STOPPED",
                    adapter_present=False,
                    adapter_checked=True,
                    detail="Inconsistent STOPPED state.",
                ),
            )
            dash4.refresh_live_state()
            assert dash4.status_badge.text() == "Connection Failed"

        # Verified absence restores Disconnected cleanly
        probe_state.update({"service_exists": False, "service_state": "ABSENT", "adapter_checked": True, "adapter_present": False})
        dash4.refresh_live_state()
        assert dash4.status_badge.text() == "Disconnected"
    finally:
        win4.close()

    # Finding 5: Synchronous setup failure before thread.start() leaves no stuck job, restores state & allows close
    win5 = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        worker_factory=lambda _m: (_ for _ in ()).throw(RuntimeError("worker factory exploded")),
    )
    try:
        dash5 = win5.dashboard
        assert dash5.status_badge.text() == "Disconnected"
        assert dash5._start_worker_operation("connect", "alpha") is False  # noqa: SLF001
        assert dash5.has_running_operations() is False
        assert dash5._jobs == {}  # noqa: SLF001
        assert dash5._active_operation is None  # noqa: SLF001
        assert dash5.status_badge.text() == "Disconnected"
        assert "Setup Error" in dash5.log_viewer.toPlainText()
        assert "Unable to start background connect worker" in dash5.status_detail_label.text()
        assert dash5.connect_button.isEnabled() is True
    finally:
        assert win5.close() is True

    # Setup failure inside detect_installation / snapshot creation (after worker/thread created) also cleans up cleanly
    win5b = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash5b = win5b.dashboard
        with monkeypatch.context() as mp:
            calls = {"n": 0}
            orig_detect = mgr.detect_installation

            def _flaky_detect() -> WireGuardInstallation:
                calls["n"] += 1
                if calls["n"] >= 2:
                    raise RuntimeError("transient detection error during setup")
                return orig_detect()

            mp.setattr(mgr, "detect_installation", _flaky_detect)
            dash5b.connect_button.click()  # call 1 passes guard, call 2 inside _start_worker_operation raises
            assert dash5b.has_running_operations() is False
            assert dash5b._active_operation is None  # noqa: SLF001
            assert dash5b.status_badge.text() == "Disconnected"
            assert "Unable to start background connect worker" in dash5b.status_detail_label.text()
    finally:
        assert win5b.close() is True

    # Finding 3: Unconfirmed first wait(50) keeps job & deferred shutdown alive; confirmed second wait completes cleanup
    win3 = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        win3.show()
        dash3 = win3.dashboard
        wait_calls = {"count": 0}
        delete_later_at_wait: list[int] = []
        all_done_events: list[bool] = []
        dash3.all_operations_finished.connect(lambda: all_done_events.append(True))

        # Patch QThread.wait & deleteLater via a worker thread started by clicking Connect
        dash3.connect_button.click()
        assert len(dash3._jobs) == 1  # noqa: SLF001
        job_entry = next(iter(dash3._jobs.values()))  # noqa: SLF001
        thread_obj = job_entry["thread"]
        assert isinstance(thread_obj, QThread)

        orig_wait = thread_obj.wait
        orig_delete_later = thread_obj.deleteLater

        def _delayed_confirm_wait(ms: int) -> bool:
            wait_calls["count"] += 1
            if wait_calls["count"] == 1:
                return False  # Simulate first 50ms wait unable to confirm stop yet!
            return orig_wait(ms)

        def _tracked_delete_later() -> None:
            delete_later_at_wait.append(wait_calls["count"])
            orig_delete_later()

        monkeypatch.setattr(thread_obj, "wait", _delayed_confirm_wait)
        monkeypatch.setattr(thread_obj, "deleteLater", _tracked_delete_later)

        # Request deferred window close while operation finishes
        win3.close()
        qapp.processEvents()
        # Pump only until wait_calls == 1 has occurred (first finished check returned False)
        assert _pump_until(qapp, lambda: wait_calls["count"] >= 1, timeout_s=2.0)
        if wait_calls["count"] == 1:
            assert dash3.has_running_operations() is True
            assert delete_later_at_wait == []
            assert all_done_events == []
            assert win3._pending_close is True  # noqa: SLF001

        # Let retry timer confirm wait() -> deleteLater runs, job cleared, deferred close finishes
        assert _pump_until(qapp, lambda: not dash3.has_running_operations(), timeout_s=2.0)
        assert wait_calls["count"] >= 2
        assert len(delete_later_at_wait) == 1
        assert delete_later_at_wait[0] >= 2
        assert all_done_events == [True]
        assert win3._pending_close is False  # noqa: SLF001
    finally:
        _pump_until(qapp, lambda: not win3.dashboard.has_running_operations(), timeout_s=2.0)


def test_final_no_profile_startup_state(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No-profile startup must rely on authoritative global inspection, never fabricated absence."""
    empty_cfg = ConfigManager(
        vault_dir=tmp_path / "empty_vault",
        protect_fn=lambda b: b"DPAPI:" + b,
        unprotect_fn=lambda b: b[6:],
    )
    mgr = _make_manager(
        tmp_path,
        empty_cfg,
        lambda _op, tun, _cfg: eb.BridgeResponse(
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
            detail="Connected.",
        ),
    )

    # 1a. Inconclusive inspection -> Connection Failed, never Disconnected or Absent (Verified)
    monkeypatch.setattr(
        ui_dashboard,
        "inspect_all_wireguard_tunnels",
        lambda: ui_dashboard.GlobalTunnelInspection(checked=False, detail="SCM access unavailable."),
    )
    win = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=empty_cfg,
    )
    try:
        dash = win.dashboard
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_service_state.value_label.text() == "Unknown"
        assert dash.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"
        assert dash.row_active_tunnel.value_label.text() == "None"

        # Raised exception in inspector also fails closed
        def _boom() -> ui_dashboard.GlobalTunnelInspection:
            raise OSError("enumeration boom")

        monkeypatch.setattr(ui_dashboard, "inspect_all_wireguard_tunnels", _boom)
        dash.refresh_live_state(log_detection=False)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_service_state.value_label.text() == "Unknown"
        assert dash.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"

        # 1b. Independently running external tunnel -> NOT Disconnected, active_tunnel_name stays None
        monkeypatch.setattr(
            ui_dashboard,
            "inspect_all_wireguard_tunnels",
            lambda: ui_dashboard.GlobalTunnelInspection(
                checked=True,
                services=(("wg-external", "RUNNING"),),
                adapters=("wg-external",),
            ),
        )
        snap_ext = dash.refresh_live_state(log_detection=False)
        assert dash.status_badge.text() == "Connection Failed"
        assert snap_ext.external_tunnels == ("wg-external",)
        assert dash.row_active_tunnel.value_label.text() == "None"
        assert dash.connect_button.text() == "Connect"
        assert dash.row_service_state.value_label.text() == "RUNNING"
        assert dash.row_adapter_status.value_label.text() == "Present (Verified)"
        adapter_diag = next(d for d in snap_ext.diagnostics if d.name == "Adapter Inspection")
        assert adapter_diag.status == "WARN"
        assert "wg-external" in adapter_diag.detail

        # External service without adapter -> still NOT Disconnected, adapter Absent (Verified)
        monkeypatch.setattr(
            ui_dashboard,
            "inspect_all_wireguard_tunnels",
            lambda: ui_dashboard.GlobalTunnelInspection(
                checked=True,
                services=(("wg-orphan", "STOPPED"),),
                adapters=(),
            ),
        )
        snap_svc = dash.refresh_live_state(log_detection=False)
        assert dash.status_badge.text() == "Connection Failed"
        assert snap_svc.external_tunnels == ("wg-orphan",)
        assert dash.row_service_state.value_label.text() == "STOPPED"
        assert dash.row_adapter_status.value_label.text() == "Absent (Verified)"

        # 1c. Authoritative absence -> Disconnected, ABSENT, Absent (Verified)
        monkeypatch.setattr(
            ui_dashboard,
            "inspect_all_wireguard_tunnels",
            lambda: ui_dashboard.GlobalTunnelInspection(checked=True, services=(), adapters=()),
        )
        snap_abs = dash.refresh_live_state(log_detection=False)
        assert dash.status_badge.text() == "Disconnected"
        assert dash.row_service_state.value_label.text() == "ABSENT"
        assert dash.row_adapter_status.value_label.text() == "Absent (Verified)"
        assert snap_abs.external_tunnels == ()
    finally:
        win.close()


def test_final_qthread_startup_boundary(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once thread.start() is attempted, references stay retained even if isRunning() is initially False."""
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    mgr = _make_manager(
        tmp_path,
        cfg,
        lambda _op, tun, _cfg: eb.BridgeResponse(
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
            detail="Connected.",
        ),
        service_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_fn=lambda _t: eh.AdapterInspection(checked=True, present=False),
    )

    # Case A: Delayed start — start() called, immediate isRunning()==False, then real start completes later.
    created_threads: list[_DelayedStartThread] = []

    class _DelayedStartThread(QThread):
        def __init__(self) -> None:
            super().__init__()
            self.start_calls = 0
            self.delete_later_calls = 0
            self.block_signals_calls = 0
            created_threads.append(self)

        def start(self, priority: QThread.Priority = QThread.Priority.InheritPriority) -> None:  # type: ignore[override]
            self.start_calls += 1
            # Deliberately defer super().start() to simulate immediate isRunning()==False after start().

        def real_start(self) -> None:
            super().start()

        def deleteLater(self) -> None:  # type: ignore[override]
            self.delete_later_calls += 1
            super().deleteLater()

        def blockSignals(self, block: bool) -> bool:  # type: ignore[override]
            self.block_signals_calls += 1
            return super().blockSignals(block)

    monkeypatch.setattr(ui_dashboard, "QThread", _DelayedStartThread)
    win_a = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        win_a.show()
        dash_a = win_a.dashboard
        assert dash_a._start_worker_operation("connect", "alpha") is False  # noqa: SLF001
        assert len(created_threads) == 1
        th_a = created_threads[0]
        assert th_a.start_calls == 1
        assert dash_a.has_running_operations() is True
        assert len(dash_a._jobs) == 1  # noqa: SLF001
        job_a = next(iter(dash_a._jobs.values()))  # noqa: SLF001
        assert job_a["startup_unresolved"] is True
        assert th_a.delete_later_calls == 0
        assert th_a.block_signals_calls == 0

        # Deferred close waits safely while startup is unresolved
        win_a.close()
        assert win_a._pending_close is True  # noqa: SLF001

        # Now actually start the thread and verify normal completion & teardown
        th_a.real_start()
        assert _pump_until(qapp, lambda: not dash_a.has_running_operations(), timeout_s=3.0)
        assert th_a.delete_later_calls == 1
        assert th_a.block_signals_calls == 0
        assert win_a._pending_close is False  # noqa: SLF001
    finally:
        _pump_until(qapp, lambda: not win_a.dashboard.has_running_operations(), timeout_s=2.0)

    # Case B: Permanently dead start — retained until grace checks + wait(0)==True, then resolved cleanly.
    dead_threads: list[_DeadStartThread] = []

    class _DeadStartThread(QThread):
        def __init__(self, allow_wait_zero: bool = True) -> None:
            super().__init__()
            self.allow_wait_zero = allow_wait_zero
            self.delete_later_calls = 0
            self.block_signals_calls = 0
            self.wait_zero_calls = 0
            dead_threads.append(self)

        def start(self, priority: QThread.Priority = QThread.Priority.InheritPriority) -> None:  # type: ignore[override]
            raise RuntimeError("simulated post-entry start failure")

        def wait(self, time_ms: int = 0) -> bool:  # type: ignore[override]
            if time_ms == 0:
                self.wait_zero_calls += 1
                return self.allow_wait_zero
            return super().wait(time_ms)

        def deleteLater(self) -> None:  # type: ignore[override]
            self.delete_later_calls += 1
            super().deleteLater()

        def blockSignals(self, block: bool) -> bool:  # type: ignore[override]
            self.block_signals_calls += 1
            return super().blockSignals(block)

    monkeypatch.setattr(ui_dashboard, "QThread", lambda: _DeadStartThread(allow_wait_zero=True))
    monkeypatch.setattr(ui_dashboard.DashboardPages, "MAX_STARTUP_UNRESOLVED_CHECKS", 2)
    win_b = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        win_b.show()
        dash_b = win_b.dashboard
        all_done_b: list[bool] = []
        dash_b.all_operations_finished.connect(lambda: all_done_b.append(True))

        assert dash_b._start_worker_operation("connect", "alpha") is False  # noqa: SLF001
        th_b = dead_threads[-1]
        assert dash_b.has_running_operations() is True
        assert th_b.delete_later_calls == 0
        assert th_b.block_signals_calls == 0
        win_b.close()
        assert win_b._pending_close is True  # noqa: SLF001

        assert _pump_until(qapp, lambda: not dash_b.has_running_operations(), timeout_s=2.0)
        assert th_b.wait_zero_calls >= 1
        # Because worker & relay were already moved to the unstarted thread, deleteLater()
        # MUST NOT be called on th_b/worker/relay; they are retained safely without cross-thread delete.
        assert th_b.delete_later_calls == 0
        assert len(dash_b._retained_qobjects) == 1  # noqa: SLF001
        retained_th, retained_w, retained_r = dash_b._retained_qobjects[0]  # noqa: SLF001
        assert retained_th is th_b
        assert retained_w is not None and shiboken6.isValid(retained_w)
        assert retained_r is not None and shiboken6.isValid(retained_r)
        assert th_b.block_signals_calls == 0
        assert all_done_b == [True]
        assert win_b._pending_close is False  # noqa: SLF001
    finally:
        _pump_until(qapp, lambda: not win_b.dashboard.has_running_operations(), timeout_s=2.0)

    # Case C: wait(0)==False keeps job retained indefinitely without calling deleteLater().
    monkeypatch.setattr(ui_dashboard, "QThread", lambda: _DeadStartThread(allow_wait_zero=False))
    win_c = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash_c = win_c.dashboard
        assert dash_c._start_worker_operation("connect", "alpha") is False  # noqa: SLF001
        th_c = dead_threads[-1]
        assert _pump_until(qapp, lambda: th_c.wait_zero_calls >= 2, timeout_s=2.0)
        assert dash_c.has_running_operations() is True
        assert th_c.delete_later_calls == 0
        assert th_c.block_signals_calls == 0
        # Allow clean teardown after assertions
        th_c.allow_wait_zero = True
        assert _pump_until(qapp, lambda: not dash_c.has_running_operations(), timeout_s=2.0)
    finally:
        win_c.close()


def test_final_not_owned_adapter_evidence(qapp: QApplication, tmp_path: Path) -> None:
    """NOT_OWNED must never claim Verified adapter state without explicit adapter_checked=True."""
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    mgr = _make_manager(
        tmp_path,
        cfg,
        lambda _op, tun, _cfg: eb.BridgeResponse(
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
            detail="Connected.",
        ),
        service_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_fn=lambda _t: eh.AdapterInspection(checked=True, present=False),
    )

    class _CheckedNotOwnedResult(HelperOperationResult):
        def __init__(self, adapter_checked: bool, adapter_present: bool) -> None:
            super().__init__(
                outcome=HelperOutcome.NOT_OWNED,
                success=False,
                tunnel_name="alpha",
                service_state="RUNNING",
                adapter_present=adapter_present,
                runtime_file_retained=False,
                detail="External WireGuard tunnel not owned by MyTunnel.",
            )
            object.__setattr__(self, "adapter_checked", adapter_checked)

    win = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash = win.dashboard
        prev_ev = dash._capture_evidence()  # noqa: SLF001

        # 3a. Standard HelperOperationResult (no adapter_checked attr) -> "Not checked", controls unlocked
        res_unknown = HelperOperationResult(
            outcome=HelperOutcome.NOT_OWNED,
            success=False,
            tunnel_name="alpha",
            service_state="RUNNING",
            adapter_present=True,
            runtime_file_retained=False,
            detail="External WireGuard tunnel not owned by MyTunnel.",
        )
        dash._apply_disconnect_result("alpha", res_unknown, ConnectionState.CONNECTION_FAILED, prev_ev)  # noqa: SLF001
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.row_active_tunnel.value_label.text() == "None"
        assert dash.row_adapter_status.value_label.text() == "Not checked"
        assert dash.overview_profile_combo.isEnabled() is True

        # 3b. Explicit adapter_checked=False -> "Inconclusive / Check Failed"
        dash._apply_disconnect_result("alpha", _CheckedNotOwnedResult(False, True), ConnectionState.CONNECTION_FAILED, prev_ev)  # noqa: SLF001
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        assert dash.row_adapter_status.value_label.text() == "Inconclusive / Check Failed"

        # 3c. Explicit adapter_checked=True -> Verified Present / Verified Absent
        dash._apply_disconnect_result("alpha", _CheckedNotOwnedResult(True, True), ConnectionState.CONNECTION_FAILED, prev_ev)  # noqa: SLF001
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        assert dash.row_adapter_status.value_label.text() == "Present (Verified)"

        dash._apply_disconnect_result("alpha", _CheckedNotOwnedResult(True, False), ConnectionState.CONNECTION_FAILED, prev_ev)  # noqa: SLF001
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=False)
        assert dash.row_adapter_status.value_label.text() == "Absent (Verified)"

        # 3d. Direct apply_snapshot with adapter_present=True and _adapter_checked=None must NOT say Verified
        dash._adapter_checked = None  # noqa: SLF001
        dash.apply_snapshot(
            DashboardSnapshot(
                state=ConnectionState.CONNECTION_FAILED,
                status_detail="Unverified snapshot.",
                wireguard_installed=True,
                adapter_present=True,
            )
        )
        assert dash.row_adapter_status.value_label.text() == "Not checked"
    finally:
        win.close()


def test_final_native_enumeration_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """API-shim tests for fail-closed SCM and adapter enumeration bounds and handle closure."""

    class _FakeAdvapi32:
        def __init__(self, enum_handler: object) -> None:
            self._enum_handler = enum_handler
            self.open_calls = 0
            self.close_calls = 0
            self.last_error = 0
            self.scm_handle = 0x1234

        def OpenSCManagerW(self, _m: object, _db: object, _access: int) -> int:
            self.open_calls += 1
            return self.scm_handle

        def EnumServicesStatusExW(
            self,
            _scm: int,
            _info_level: int,
            _svc_type: int,
            _svc_state: int,
            buf: object,
            buf_size: int,
            needed_ptr: object,
            returned_ptr: object,
            resume_ptr: object,
            _group: object,
        ) -> int:
            rc, err = self._enum_handler(  # type: ignore[operator]
                buf, buf_size, needed_ptr._obj, returned_ptr._obj, resume_ptr._obj
            )
            self.last_error = err
            return rc

        def CloseServiceHandle(self, handle: int) -> int:
            assert handle == self.scm_handle
            self.close_calls += 1
            return 1

    def _pack_utf16le(buf_base: int, offset: int, text: str, *, terminate: bool = True) -> int:
        encoded = text.encode("utf-16-le") + (b"\x00\x00" if terminate else b"")
        ctypes.memmove(buf_base + offset, encoded, len(encoded))
        return buf_base + offset

    class _FakeIphlpapi:
        def __init__(
            self,
            nodes: list[tuple[str, str, int | None, int | None]] | None = None,
            *,
            raw_override: bytes | None = None,
            size_override: int | None = None,
            desc_mode: str = "valid",
            fname_mode: str = "valid",
        ) -> None:
            self._nodes = nodes
            self._raw_override = raw_override
            self._size_override = size_override
            self._desc_mode = desc_mode
            self._fname_mode = fname_mode

        def GetAdaptersAddresses(
            self,
            _family: int,
            _flags: int,
            _reserved: object,
            buf: object | None,
            size_ptr: object,
        ) -> int:
            if self._nodes is None and self._raw_override is None:
                size_ptr._obj.value = 0 if self._size_override is None else self._size_override
                return 0
            hdr_size = ctypes.sizeof(ui_dashboard._IP_ADAPTER_ADDRESSES_RAW_HDR)  # noqa: SLF001
            if self._raw_override is not None:
                total_size = len(self._raw_override)
            else:
                assert self._nodes is not None
                str_bytes = sum(
                    len(desc.encode("utf-16-le")) + 2 + len(fname.encode("utf-16-le")) + 2
                    for fname, desc, _nx, _lo in self._nodes
                )
                total_size = hdr_size * len(self._nodes) + str_bytes
            if buf is None:
                size_ptr._obj.value = total_size if self._size_override is None else self._size_override
                return ui_dashboard.ERROR_BUFFER_OVERFLOW
            dest_base = ctypes.addressof(buf)
            if self._raw_override is not None:
                ctypes.memmove(dest_base, self._raw_override, min(len(self._raw_override), len(buf)))
                size_ptr._obj.value = len(self._raw_override)
                return 0
            assert self._nodes is not None
            str_offset = hdr_size * len(self._nodes)
            for idx, (fname, desc, next_idx, len_override) in enumerate(self._nodes):
                node_addr = dest_base + idx * hdr_size
                hdr = ui_dashboard._IP_ADAPTER_ADDRESSES_RAW_HDR.from_address(node_addr)  # noqa: SLF001
                hdr.Length = hdr_size if len_override is None else len_override
                if self._desc_mode == "before":
                    hdr.Description = dest_base - 8
                elif self._desc_mode == "after":
                    hdr.Description = dest_base + total_size
                elif self._desc_mode == "misaligned":
                    raw_d = desc.encode("utf-16-le") + b"\x00\x00"
                    ctypes.memmove(dest_base + str_offset + 1, raw_d[: max(0, total_size - (str_offset + 1))], min(len(raw_d), total_size - (str_offset + 1)))
                    hdr.Description = dest_base + str_offset + 1
                elif self._desc_mode == "unterminated":
                    # Place non-null UTF-16LE bytes right up to buf_end with no terminator.
                    raw_d = desc.encode("utf-16-le")
                    end_off = total_size - len(raw_d)
                    ctypes.memmove(dest_base + end_off, raw_d, len(raw_d))
                    hdr.Description = dest_base + end_off
                else:
                    hdr.Description = _pack_utf16le(dest_base, str_offset, desc, terminate=True)
                    str_offset += len(desc.encode("utf-16-le")) + 2

                if self._fname_mode == "before":
                    hdr.FriendlyName = dest_base - 8
                elif self._fname_mode == "after":
                    hdr.FriendlyName = dest_base + total_size
                elif self._fname_mode == "misaligned":
                    raw_f = fname.encode("utf-16-le") + b"\x00\x00"
                    ctypes.memmove(dest_base + str_offset + 1, raw_f[: max(0, total_size - (str_offset + 1))], min(len(raw_f), total_size - (str_offset + 1)))
                    hdr.FriendlyName = dest_base + str_offset + 1
                elif self._fname_mode == "unterminated":
                    raw_f = fname.encode("utf-16-le")
                    end_off = total_size - len(raw_f)
                    ctypes.memmove(dest_base + end_off, raw_f, len(raw_f))
                    hdr.FriendlyName = dest_base + end_off
                else:
                    hdr.FriendlyName = _pack_utf16le(dest_base, str_offset, fname, terminate=True)
                    str_offset += len(fname.encode("utf-16-le")) + 2

                if next_idx is None:
                    hdr.Next = None
                elif next_idx == -1:
                    hdr.Next = dest_base - 16  # Invalid pointer before buffer start
                elif next_idx == -2:
                    hdr.Next = dest_base + total_size + 16  # Invalid pointer past buffer end
                else:
                    hdr.Next = dest_base + next_idx * hdr_size
            size_ptr._obj.value = total_size
            return 0

    def _empty_scm_ok(
        _buf: object, _buf_size: int, needed: ctypes.c_uint32, returned: ctypes.c_uint32, _resume: ctypes.c_uint32
    ) -> tuple[int, int]:
        needed.value = 0
        returned.value = 0
        return 1, 0

    # 1. SCM entry count exceeding buffer capacity -> checked=False & SCM handle closed
    adv_overflow = _FakeAdvapi32(
        lambda _b, bsz, n, r, _res: (
            setattr(n, "value", 0)
            or setattr(r, "value", (bsz // ctypes.sizeof(ui_dashboard._ENUM_SERVICE_STATUS_PROCESSW)) + 1)  # noqa: SLF001
            or (1, 0)
        )
    )
    res_scm_ov = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_overflow,
        iphlpapi=_FakeIphlpapi(None),
        get_last_error_fn=lambda: adv_overflow.last_error,
    )
    assert res_scm_ov.checked is False
    assert "capacity" in res_scm_ov.detail.lower()
    assert adv_overflow.close_calls == 1

    # 2. Adapter list exceeding safety cap -> checked=False & SCM handle closed
    #    Exact count == cap returns checked=True.
    monkeypatch.setattr(ui_dashboard, "_MAX_GLOBAL_ADAPTERS", 2)
    adv_ok1 = _FakeAdvapi32(_empty_scm_ok)
    res_ad_cap = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_ok1,
        iphlpapi=_FakeIphlpapi(
            [
                ("eth0", "Ethernet", 1, None),
                ("wg0", "WireGuard Tunnel", 2, None),
                ("wg1", "WireGuard Tunnel", None, None),
            ]
        ),
        get_last_error_fn=lambda: adv_ok1.last_error,
    )
    assert res_ad_cap.checked is False
    assert "limit" in res_ad_cap.detail.lower() or "truncated" in res_ad_cap.detail.lower()
    assert adv_ok1.close_calls == 1

    # Exact cap (2 entries, Next == NULL) succeeds cleanly
    adv_exact = _FakeAdvapi32(_empty_scm_ok)
    res_ad_exact = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_exact,
        iphlpapi=_FakeIphlpapi(
            [
                ("eth0", "Ethernet", 1, None),
                ("wg0", "WireGuard Tunnel", None, None),
            ]
        ),
        get_last_error_fn=lambda: adv_exact.last_error,
    )
    assert res_ad_exact.checked is True
    assert res_ad_exact.adapters == ("wg0",)
    assert adv_exact.close_calls == 1
    monkeypatch.setattr(ui_dashboard, "_MAX_GLOBAL_ADAPTERS", 2048)

    # 3. Invalid adapter Next pointers (before buf_start and past buf_end)
    for bad_next in (-1, -2):
        adv_ptr = _FakeAdvapi32(_empty_scm_ok)
        res_bad_ptr = ui_dashboard.inspect_all_wireguard_tunnels(
            advapi32=adv_ptr,
            iphlpapi=_FakeIphlpapi([("wg0", "WireGuard Tunnel", bad_next, None)]),
            get_last_error_fn=lambda: adv_ptr.last_error,
        )
        assert res_bad_ptr.checked is False
        assert "pointer" in res_bad_ptr.detail.lower()
        assert adv_ptr.close_calls == 1

    # 4. Undersized buffer & invalid/undersized/oversized adapter Length
    hdr_sz = ctypes.sizeof(ui_dashboard._IP_ADAPTER_ADDRESSES_RAW_HDR)  # noqa: SLF001
    adv_small = _FakeAdvapi32(_empty_scm_ok)
    res_small = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_small,
        iphlpapi=_FakeIphlpapi(raw_override=b"\x00" * (hdr_sz - 8)),
        get_last_error_fn=lambda: adv_small.last_error,
    )
    assert res_small.checked is False
    assert adv_small.close_calls == 1

    for bad_len in (hdr_sz - 4, hdr_sz + 64):
        adv_len = _FakeAdvapi32(_empty_scm_ok)
        res_bad_len = ui_dashboard.inspect_all_wireguard_tunnels(
            advapi32=adv_len,
            iphlpapi=_FakeIphlpapi([("wg0", "WireGuard Tunnel", None, bad_len)]),
            get_last_error_fn=lambda: adv_len.last_error,
        )
        assert res_bad_len.checked is False
        assert "length" in res_bad_len.detail.lower()
        assert adv_len.close_calls == 1

    # 5. Cyclic adapter list -> checked=False
    adv_cyc = _FakeAdvapi32(_empty_scm_ok)
    res_cyc = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_cyc,
        iphlpapi=_FakeIphlpapi(
            [
                ("eth0", "Ethernet", 1, None),
                ("wg0", "WireGuard Tunnel", 0, None),
            ]
        ),
        get_last_error_fn=lambda: adv_cyc.last_error,
    )
    assert res_cyc.checked is False
    assert "cycle" in res_cyc.detail.lower()
    assert adv_cyc.close_calls == 1

    # 6. Successful complete multi-pass SCM (ERROR_MORE_DATA + resume handle + in-buffer strings)
    #    and adapter enumeration with in-buffer UTF-16LE strings
    call_idx = {"n": 0}

    def _multipass_scm(
        buf: object, bsz: int, needed: ctypes.c_uint32, returned: ctypes.c_uint32, resume: ctypes.c_uint32
    ) -> tuple[int, int]:
        call_idx["n"] += 1
        base = ctypes.addressof(buf)
        entries = ctypes.cast(buf, ctypes.POINTER(ui_dashboard._ENUM_SERVICE_STATUS_PROCESSW))  # noqa: SLF001
        str_off = bsz - 256
        if call_idx["n"] == 1:
            entries[0].lpServiceName = _pack_utf16le(base, str_off, "WireGuardTunnel$alpha")
            entries[0].ServiceStatusProcess.dwCurrentState = 4  # RUNNING
            str_off += len("WireGuardTunnel$alpha".encode("utf-16-le")) + 2
            entries[1].lpServiceName = _pack_utf16le(base, str_off, "Spooler")
            entries[1].ServiceStatusProcess.dwCurrentState = 4
            returned.value = 2
            needed.value = 128
            resume.value = 2
            return 0, ui_dashboard.ERROR_MORE_DATA
        assert resume.value == 2
        entries[0].lpServiceName = _pack_utf16le(base, str_off, "WireGuardTunnel$beta")
        entries[0].ServiceStatusProcess.dwCurrentState = 1  # STOPPED
        returned.value = 1
        needed.value = 0
        resume.value = 0
        return 1, 0

    adv_full = _FakeAdvapi32(_multipass_scm)
    res_full = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_full,
        iphlpapi=_FakeIphlpapi(
            [
                ("Ethernet", "Realtek PCIe", 1, None),
                ("alpha", "WireGuard Tunnel", None, None),
            ]
        ),
        get_last_error_fn=lambda: adv_full.last_error,
    )
    assert res_full.checked is True
    assert res_full.services == (("alpha", "RUNNING"), ("beta", "STOPPED"))
    assert res_full.adapters == ("alpha",)
    assert adv_full.close_calls == 1

    # 6b. Native string pointer, alignment & null-termination bounds checks for SCM lpServiceName
    for bad_scm_mode in ("null", "before", "after", "one_byte", "misaligned", "unterminated", "odd_zeros"):
        def _bad_scm_str(
            buf: object,
            bsz: int,
            needed: ctypes.c_uint32,
            returned: ctypes.c_uint32,
            _resume: ctypes.c_uint32,
            _mode: str = bad_scm_mode,
        ) -> tuple[int, int]:
            base = ctypes.addressof(buf)
            entries = ctypes.cast(buf, ctypes.POINTER(ui_dashboard._ENUM_SERVICE_STATUS_PROCESSW))  # noqa: SLF001
            if _mode == "null":
                entries[0].lpServiceName = None
            elif _mode == "before":
                entries[0].lpServiceName = base - 4
            elif _mode == "after":
                entries[0].lpServiceName = base + bsz
            elif _mode == "one_byte":
                ctypes.memmove(base + bsz - 1, b"\x00", 1)
                entries[0].lpServiceName = base + bsz - 1
            elif _mode == "misaligned":
                entries[0].lpServiceName = _pack_utf16le(base, bsz - 65, "WireGuardTunnel$x")
            elif _mode == "unterminated":
                raw = "WireGuardTunnel$x".encode("utf-16-le")
                ctypes.memmove(base + bsz - len(raw), raw, len(raw))
                entries[0].lpServiceName = base + bsz - len(raw)
            else:
                # Odd-offset 0x0000 sequence (not a 2-byte aligned UTF-16LE terminator)
                raw = b"\x41\x00\x00\x01"
                ctypes.memmove(base + bsz - len(raw), raw, len(raw))
                entries[0].lpServiceName = base + bsz - len(raw)
            returned.value = 1
            needed.value = 0
            return 1, 0

        adv_bad_str = _FakeAdvapi32(_bad_scm_str)
        res_bad_str = ui_dashboard.inspect_all_wireguard_tunnels(
            advapi32=adv_bad_str,
            iphlpapi=_FakeIphlpapi(None),
            get_last_error_fn=lambda: adv_bad_str.last_error,
        )
        assert res_bad_str.checked is False, f"expected fail closed for SCM mode={bad_scm_mode}"
        if bad_scm_mode == "misaligned":
            assert "aligned" in res_bad_str.detail.lower()
        assert adv_bad_str.close_calls == 1

    # 6c. Native string pointer, alignment & null-termination bounds checks for Adapter Description & FriendlyName
    for bad_desc_mode in ("before", "after", "misaligned", "unterminated"):
        adv_bd = _FakeAdvapi32(_empty_scm_ok)
        res_bd = ui_dashboard.inspect_all_wireguard_tunnels(
            advapi32=adv_bd,
            iphlpapi=_FakeIphlpapi([("wg0", "WireGuard Tunnel", None, None)], desc_mode=bad_desc_mode),
            get_last_error_fn=lambda: adv_bd.last_error,
        )
        assert res_bd.checked is False, f"expected fail closed for desc_mode={bad_desc_mode}"
        if bad_desc_mode == "misaligned":
            assert "aligned" in res_bd.detail.lower()
        assert adv_bd.close_calls == 1

    # Also test FriendlyName invalid on a non-WireGuard adapter (must still validate and fail closed!)
    for bad_fname_mode in ("before", "after", "misaligned", "unterminated"):
        adv_bf = _FakeAdvapi32(_empty_scm_ok)
        res_bf = ui_dashboard.inspect_all_wireguard_tunnels(
            advapi32=adv_bf,
            iphlpapi=_FakeIphlpapi([("eth0", "Ethernet", None, None)], fname_mode=bad_fname_mode),
            get_last_error_fn=lambda: adv_bf.last_error,
        )
        assert res_bf.checked is False, f"expected fail closed for fname_mode={bad_fname_mode}"
        if bad_fname_mode == "misaligned":
            assert "aligned" in res_bf.detail.lower()
        assert adv_bf.close_calls == 1

    # 7. SCM handle closed on EnumServicesStatusExW failure and raised exception
    adv_err = _FakeAdvapi32(lambda _b, _bsz, _n, _r, _res: (0, 5))  # ERROR_ACCESS_DENIED
    res_err = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_err,
        iphlpapi=_FakeIphlpapi(None),
        get_last_error_fn=lambda: adv_err.last_error,
    )
    assert res_err.checked is False
    assert adv_err.close_calls == 1

    def _raise_scm(*_args: object) -> tuple[int, int]:
        raise RuntimeError("boom inside EnumServicesStatusExW")

    adv_exc = _FakeAdvapi32(_raise_scm)
    res_exc = ui_dashboard.inspect_all_wireguard_tunnels(
        advapi32=adv_exc,
        iphlpapi=_FakeIphlpapi(None),
        get_last_error_fn=lambda: adv_exc.last_error,
    )
    assert res_exc.checked is False
    assert adv_exc.close_calls == 1


def test_final_qobject_destruction_and_thread_ownership(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Qt-safe worker/relay destruction inside owning thread, never-started handling, and shutdown."""
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    block_op = threading.Event()
    entered_op = threading.Event()

    def _handler(_op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        entered_op.set()
        assert block_op.wait(timeout=3.0)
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
            detail="Connected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _handler,
        service_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_fn=lambda _t: eh.AdapterInspection(checked=True, present=False),
    )

    # 1. Normal completion: worker and relay MUST emit destroyed on the background QThread
    #    (not GUI thread), stay retained until completion, and allow deferred shutdown.
    lifecycle_events: list[tuple[str, bool]] = []
    captured_objs: dict[str, QObject] = {}
    orig_relay_cls = ui_dashboard._WorkerTaskRelay  # noqa: SLF001

    class _ObservedRelay(orig_relay_cls):  # type: ignore[misc, valid-type]
        def __init__(self, task_fn: object) -> None:
            super().__init__(task_fn)  # type: ignore[arg-type]
            captured_objs["relay"] = self
            self.destroyed.connect(
                lambda: lifecycle_events.append(("relay_destroyed", QThread.currentThread() is qapp.thread())),
                Qt.ConnectionType.DirectConnection,
            )

    def _observed_worker_factory(m: WireGuardManager) -> WireGuardWorker:
        w = WireGuardWorker(m)
        captured_objs["worker"] = w
        w.destroyed.connect(
            lambda: lifecycle_events.append(("worker_destroyed", QThread.currentThread() is qapp.thread())),
            Qt.ConnectionType.DirectConnection,
        )
        return w

    monkeypatch.setattr(ui_dashboard, "_WorkerTaskRelay", _ObservedRelay)
    win = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        worker_factory=_observed_worker_factory,
    )
    try:
        win.show()
        dash = win.dashboard
        dash.connect_button.click()
        assert entered_op.wait(timeout=2.0)

        # While running, both worker and relay remain valid and retained in _jobs
        assert len(dash._jobs) == 1  # noqa: SLF001
        assert shiboken6.isValid(captured_objs["worker"]) is True
        assert shiboken6.isValid(captured_objs["relay"]) is True
        assert lifecycle_events == []

        # Deferred close waits until worker thread finishes and cleans up
        win.close()
        assert win._pending_close is True  # noqa: SLF001

        block_op.set()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert ("worker_destroyed", False) in lifecycle_events
        assert ("relay_destroyed", False) in lifecycle_events
        assert shiboken6.isValid(captured_objs["worker"]) is False
        assert shiboken6.isValid(captured_objs["relay"]) is False
        assert dash._retained_qobjects == []  # noqa: SLF001
        assert win._pending_close is False  # noqa: SLF001
    finally:
        block_op.set()
        _pump_until(qapp, lambda: not win.dashboard.has_running_operations(), timeout_s=2.0)

    # 2. Pre-move setup failure (before moveToThread): worker/relay stay on GUI thread and
    #    are destroyed safely on the GUI thread via deleteLater() without entering _retained_qobjects.
    gui_delete_later: list[tuple[str, bool]] = []
    gui_objs: dict[str, QObject] = {}

    class _ObservedGuiRelay(orig_relay_cls):  # type: ignore[misc, valid-type]
        def __init__(self, task_fn: object) -> None:
            super().__init__(task_fn)  # type: ignore[arg-type]
            gui_objs["relay"] = self

        def deleteLater(self) -> None:  # type: ignore[override]
            gui_delete_later.append(("relay_delete_later", QThread.currentThread() is qapp.thread()))
            super().deleteLater()

    class _ObservedGuiWorker(WireGuardWorker):
        def deleteLater(self) -> None:  # type: ignore[override]
            gui_delete_later.append(("worker_delete_later", QThread.currentThread() is qapp.thread()))
            super().deleteLater()

    def _gui_worker_factory(m: WireGuardManager) -> WireGuardWorker:
        w = _ObservedGuiWorker(m)
        gui_objs["worker"] = w
        return w

    monkeypatch.setattr(ui_dashboard, "_WorkerTaskRelay", _ObservedGuiRelay)
    win_pre = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        worker_factory=_gui_worker_factory,
    )
    try:
        dash_pre = win_pre.dashboard
        calls = {"n": 0}
        orig_detect = mgr.detect_installation

        def _fail_in_setup() -> WireGuardInstallation:
            calls["n"] += 1
            if calls["n"] >= 1:
                raise RuntimeError("pre-move setup failure")
            return orig_detect()

        with monkeypatch.context() as mp:
            mp.setattr(mgr, "detect_installation", _fail_in_setup)
            assert dash_pre._start_worker_operation("connect", "alpha") is False  # noqa: SLF001

        assert dash_pre._retained_qobjects == []  # noqa: SLF001
        assert ("worker_delete_later", True) in gui_delete_later
        assert ("relay_delete_later", True) in gui_delete_later
        for _ in range(5):
            qapp.processEvents()
            qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        assert shiboken6.isValid(gui_objs["worker"]) is False
        assert shiboken6.isValid(gui_objs["relay"]) is False
    finally:
        win_pre.close()

    # 3. Never-started thread after moveToThread: NO deleteLater(), NO cross-thread destruction,
    #    references safely retained in _retained_qobjects, and deferred close still completes.
    unstarted_events: list[str] = []
    unstarted_objs: dict[str, QObject] = {}

    class _ObservedUnstartedRelay(orig_relay_cls):  # type: ignore[misc, valid-type]
        def __init__(self, task_fn: object) -> None:
            super().__init__(task_fn)  # type: ignore[arg-type]
            unstarted_objs["relay"] = self
            self.destroyed.connect(lambda: unstarted_events.append("relay_destroyed"))

        def deleteLater(self) -> None:  # type: ignore[override]
            unstarted_events.append("relay_delete_later")
            super().deleteLater()

    def _unstarted_worker_factory(m: WireGuardManager) -> WireGuardWorker:
        w = WireGuardWorker(m)
        unstarted_objs["worker"] = w
        w.destroyed.connect(lambda: unstarted_events.append("worker_destroyed"))
        return w

    class _NeverStartThread(QThread):
        def __init__(self) -> None:
            super().__init__()
            self.delete_later_calls = 0

        def start(self, priority: QThread.Priority = QThread.Priority.InheritPriority) -> None:  # type: ignore[override]
            raise RuntimeError("never started")

        def wait(self, time_ms: int = 0) -> bool:  # type: ignore[override]
            return True if time_ms == 0 else super().wait(time_ms)

        def deleteLater(self) -> None:  # type: ignore[override]
            self.delete_later_calls += 1
            super().deleteLater()

    monkeypatch.setattr(ui_dashboard, "_WorkerTaskRelay", _ObservedUnstartedRelay)
    monkeypatch.setattr(ui_dashboard, "QThread", _NeverStartThread)
    monkeypatch.setattr(ui_dashboard.DashboardPages, "MAX_STARTUP_UNRESOLVED_CHECKS", 2)
    win_ns = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        worker_factory=_unstarted_worker_factory,
    )
    try:
        win_ns.show()
        dash_ns = win_ns.dashboard
        assert dash_ns._start_worker_operation("connect", "alpha") is False  # noqa: SLF001
        win_ns.close()
        assert win_ns._pending_close is True  # noqa: SLF001
        assert _pump_until(qapp, lambda: not dash_ns.has_running_operations(), timeout_s=2.0)

        assert unstarted_events == []
        assert shiboken6.isValid(unstarted_objs["worker"]) is True
        assert shiboken6.isValid(unstarted_objs["relay"]) is True
        assert len(dash_ns._retained_qobjects) == 1  # noqa: SLF001
        r_th, r_w, r_r = dash_ns._retained_qobjects[0]  # noqa: SLF001
        assert isinstance(r_th, _NeverStartThread)
        assert r_th.delete_later_calls == 0
        assert r_w is unstarted_objs["worker"]
        assert r_r is unstarted_objs["relay"]
        assert win_ns._pending_close is False  # noqa: SLF001
    finally:
        _pump_until(qapp, lambda: not win_ns.dashboard.has_running_operations(), timeout_s=2.0)

    # 4. Stopped thread whose moved QObjects are not confirmed destroyed -> retain references
    #    safely without calling thread.deleteLater() or dropping worker/relay, while closing cleanly.
    monkeypatch.setattr(ui_dashboard, "_WorkerTaskRelay", orig_relay_cls)
    monkeypatch.setattr(ui_dashboard, "QThread", QThread)
    win_abn = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        win_abn.show()
        dash_abn = win_abn.dashboard
        abn_th = QThread()
        abn_w = WireGuardWorker(mgr)
        abn_r = orig_relay_cls(lambda: None)
        abn_w.moveToThread(abn_th)
        abn_r.moveToThread(abn_th)
        abn_delete_calls = {"n": 0}
        monkeypatch.setattr(abn_th, "deleteLater", lambda: abn_delete_calls.__setitem__("n", abn_delete_calls["n"] + 1))
        monkeypatch.setattr(abn_th, "wait", lambda _ms=0: True)

        dash_abn._jobs[999] = {  # noqa: SLF001
            "id": 999,
            "kind": "connect",
            "target": "alpha",
            "thread": abn_th,
            "worker": abn_w,
            "relay": abn_r,
            "worker_moved": True,
            "relay_moved": True,
            "destroyed_tags": set(),
            "settled": True,
            "finished_signaled": True,
        }
        win_abn.close()
        assert win_abn._pending_close is True  # noqa: SLF001
        assert dash_abn._finalize_job_if_stopped(999) is True  # noqa: SLF001
        assert abn_delete_calls["n"] == 0
        assert len(dash_abn._retained_qobjects) == 1  # noqa: SLF001
        assert dash_abn._retained_qobjects[0] == (abn_th, abn_w, abn_r)  # noqa: SLF001
        assert shiboken6.isValid(abn_w) is True
        assert shiboken6.isValid(abn_r) is True
        assert win_abn._pending_close is False  # noqa: SLF001
    finally:
        win_abn.close()


def test_final_qt_signal_dispatcher_thread_affinity(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify state_updated, operation_finished, and operation_failed all deliver on GUI thread."""
    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    gui_thread = qapp.thread()
    mgr = _make_manager(
        tmp_path,
        cfg,
        lambda _op, tun, _cfg: eb.BridgeResponse(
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
            detail="Connected.",
        ),
        service_fn=lambda n: eh.ServiceInspection(False, n, 0, "ABSENT"),
        adapter_fn=lambda _t: eh.AdapterInspection(checked=True, present=False),
    )

    emit_threads: list[tuple[str, bool]] = []
    recv_threads: list[tuple[str, int, bool]] = []
    apply_threads: list[bool] = []
    worker_destroyed_before_drain = threading.Event()

    class _EmittingWorker(WireGuardWorker):
        def __init__(self, manager: WireGuardManager, mode: str) -> None:
            super().__init__(manager)
            self._mode = mode

        def run_connect(self, profile_name: str) -> None:  # type: ignore[override]
            on_gui = QThread.currentThread() is gui_thread
            emit_threads.append(("state_updated", on_gui))
            self.state_updated.emit(ConnectionState.TUNNEL_ACTIVE)
            if self._mode == "finish":
                emit_threads.append(("operation_finished", on_gui))
                self.operation_finished.emit(
                    HelperOperationResult(
                        outcome=HelperOutcome.CONNECT_OK,
                        success=True,
                        tunnel_name=profile_name,
                        service_state="RUNNING",
                        adapter_present=True,
                        runtime_file_retained=True,
                        detail="Connected.",
                    )
                )
            else:
                emit_threads.append(("operation_failed", on_gui))
                self.operation_failed.emit("Simulated worker failure.")

    # Path 1: state_updated + operation_finished using unmodified production _WorkerSignalDispatcher,
    #         proving worker is destroyed on worker thread BEFORE GUI event loop drains queued slots.
    mode_box = {"mode": "finish"}
    created_workers: list[_EmittingWorker] = []

    def _factory(m: WireGuardManager) -> WireGuardWorker:
        w = _EmittingWorker(m, mode_box["mode"])
        created_workers.append(w)
        if mode_box["mode"] == "finish":
            w.destroyed.connect(
                lambda: worker_destroyed_before_drain.set(),
                Qt.ConnectionType.DirectConnection,
            )
        return w

    win = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        worker_factory=_factory,
    )
    try:
        dash = win.dashboard
        orig_apply = dash.apply_snapshot
        orig_state = dash._handle_worker_state_updated  # noqa: SLF001
        orig_finished = dash._handle_worker_operation_finished  # noqa: SLF001
        orig_failed = dash._handle_worker_operation_failed  # noqa: SLF001

        def _tracked_apply(snap: DashboardSnapshot) -> None:
            apply_threads.append(QThread.currentThread() is gui_thread)
            orig_apply(snap)

        def _tracked_state(job_id: int, state: object) -> None:
            recv_threads.append(("state_updated", job_id, QThread.currentThread() is gui_thread))
            orig_state(job_id, state)

        def _tracked_finished(job_id: int, result: object) -> None:
            recv_threads.append(("operation_finished", job_id, QThread.currentThread() is gui_thread))
            orig_finished(job_id, result)

        def _tracked_failed(job_id: int, error_text: str) -> None:
            recv_threads.append(("operation_failed", job_id, QThread.currentThread() is gui_thread))
            orig_failed(job_id, error_text)

        monkeypatch.setattr(dash, "apply_snapshot", _tracked_apply)
        monkeypatch.setattr(dash, "_handle_worker_state_updated", _tracked_state)
        monkeypatch.setattr(dash, "_handle_worker_operation_finished", _tracked_finished)
        monkeypatch.setattr(dash, "_handle_worker_operation_failed", _tracked_failed)

        # Start Job 1 (finish path)
        assert dash._start_worker_operation("connect", "alpha") is True  # noqa: SLF001
        job1_id = next(iter(dash._jobs.keys()))  # noqa: SLF001
        disp1 = dash._jobs[job1_id]["dispatcher"]  # noqa: SLF001
        assert isinstance(disp1, ui_dashboard._WorkerSignalDispatcher)  # noqa: SLF001
        assert disp1.thread() is gui_thread

        # Block on worker thread destruction WITHOUT pumping GUI events!
        assert worker_destroyed_before_drain.wait(timeout=2.0)
        assert shiboken6.isValid(created_workers[-1]) is False
        assert recv_threads == []  # Still queued, not yet drained on GUI thread

        # Now drain GUI event loop and verify Job 1 signals were delivered on GUI thread
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert ("state_updated", False) in emit_threads
        assert ("operation_finished", False) in emit_threads
        assert ("state_updated", job1_id, True) in recv_threads
        assert ("operation_finished", job1_id, True) in recv_threads
        assert dash.status_badge.text() == "Tunnel Active"
        assert all(on_gui for on_gui in apply_threads)

        # Drain DeferredDelete on GUI thread -> dispatcher destroyed safely on GUI thread
        for _ in range(5):
            qapp.processEvents()
            qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        assert shiboken6.isValid(disp1) is False

        # Path 2: state_updated + operation_failed (new Job 2 with distinct job_id)
        emit_threads.clear()
        recv_threads.clear()
        apply_threads.clear()
        mode_box["mode"] = "fail"
        dash._tunnel_state = ConnectionState.DISCONNECTED  # noqa: SLF001
        dash._active_tunnel_name = None  # noqa: SLF001
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=False)

        assert dash._start_worker_operation("connect", "alpha") is True  # noqa: SLF001
        job2_id = next(iter(dash._jobs.keys()))  # noqa: SLF001
        assert job2_id != job1_id
        disp2 = dash._jobs[job2_id]["dispatcher"]  # noqa: SLF001
        assert isinstance(disp2, ui_dashboard._WorkerSignalDispatcher)  # noqa: SLF001
        assert disp2.thread() is gui_thread

        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert ("state_updated", False) in emit_threads
        assert ("operation_failed", False) in emit_threads
        assert ("state_updated", job2_id, True) in recv_threads
        assert ("operation_failed", job2_id, True) in recv_threads
        assert dash.status_badge.text() == "Connection Failed"
        assert "Simulated worker failure." in dash.status_detail_label.text()
        assert all(on_gui for on_gui in apply_threads)

        for _ in range(5):
            qapp.processEvents()
            qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        assert shiboken6.isValid(disp2) is False
    finally:
        win.close()


# --- Milestone 4, Step 3: Live Telemetry Dashboard Integration Tests --------


def test_m4_step3_explicit_monitoring_metrics_handshake_and_no_auto_start(
    qapp: QApplication, tmp_path: Path
) -> None:
    """Covers requirements 1–12 & 16: no auto-start, single session reuse, duplicate prevention,
    non-overlapping polls, aggregate metrics without peer keys, handshake semantics, malformed
    baseline preservation, failure isolation, Stop Monitoring, and GUI-thread delivery."""
    from ui.telemetry_worker import MonitoringState, TelemetrySessionWorker

    cfg, priv = _setup_cfg(tmp_path, ("alpha",))
    pub1 = base64.b64encode(b"\x31" * 32).decode("ascii")
    pub2 = base64.b64encode(b"\x42" * 32).decode("ascii")
    gui_thread = qapp.thread()
    wall_now = 1_700_000_500.0
    mono_vals = iter([100.0, 102.0, 104.0, 106.0])
    tunnel_up = {"up": False}

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        if op == "CONNECT":
            tunnel_up["up"] = True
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
                detail="Connected.",
            )
        tunnel_up["up"] = False
        return eb.BridgeResponse(
            version="1.0",
            request_id="c" * 32,
            session_token="d" * 64,
            outcome="disconnect_ok",
            success=True,
            tunnel_name=tun,
            service_state="ABSENT",
            adapter_present=False,
            adapter_checked=True,
            runtime_file_retained=False,
            detail="Disconnected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _bridge_handler,
        service_fn=lambda n: eh.ServiceInspection(
            tunnel_up["up"], n, eh.SERVICE_RUNNING if tunnel_up["up"] else 0, "RUNNING" if tunnel_up["up"] else "ABSENT"
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_up["up"]),
    )

    poll_responses = [
        # 1. Stale/zero handshake -> stays Tunnel Active ("No recent handshake")
        eb.TelemetryResponse(
            version="1.0", request_id="a" * 32, session_token="b" * 64, seq=2,
            outcome="telemetry_ok", success=True, tunnel_name="alpha", service_state="RUNNING",
            latest_handshakes=f"{pub1}\t0\n{pub2}\t{int(wall_now) - 500}\n",
            transfer=f"{pub1}\t1024\t512\n{pub2}\t1024\t512\n",
            exit_code=0, detail="",
        ),
        # 2. Malformed output -> warning emitted, baseline kept intact!
        eb.TelemetryResponse(
            version="1.0", request_id="a" * 32, session_token="b" * 64, seq=3,
            outcome="telemetry_ok", success=True, tunnel_name="alpha", service_state="RUNNING",
            latest_handshakes="BAD_TELEMETRY_LINE\n",
            transfer="BAD_TRANSFER\n",
            exit_code=0, detail="",
        ),
        # 3. Recent handshake -> promoted to HANDSHAKE_ESTABLISHED, rate computed against sample #1!
        eb.TelemetryResponse(
            version="1.0", request_id="a" * 32, session_token="b" * 64, seq=4,
            outcome="telemetry_ok", success=True, tunnel_name="alpha", service_state="RUNNING",
            latest_handshakes=f"{pub1}\t{int(wall_now) - 15}\n{pub2}\t{int(wall_now) - 400}\n",
            transfer=f"{pub1}\t3072\t1536\n{pub2}\t3072\t1536\n",
            exit_code=0, detail="",
        ),
    ]

    class _FakeTelSession:
        def __init__(self) -> None:
            self.open_calls = 0
            self.poll_calls = 0
            self.close_calls = 0
            self.in_poll = 0
            self.max_concurrent = 0
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tun: str) -> eb.TelemetryResponse:
            assert QThread.currentThread() is not gui_thread
            self.open_calls += 1
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=1,
                outcome="session_opened", success=True, tunnel_name=tun, service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Opened.",
            )

        def poll(self) -> eb.TelemetryResponse:
            assert QThread.currentThread() is not gui_thread
            self.in_poll += 1
            self.max_concurrent = max(self.max_concurrent, self.in_poll)
            try:
                idx = self.poll_calls
                self.poll_calls += 1
                time.sleep(0.015)
                return poll_responses[min(idx, len(poll_responses) - 1)]
            finally:
                self.in_poll -= 1

        def close(self) -> eb.TelemetryResponse:
            assert QThread.currentThread() is not gui_thread
            self.close_calls += 1
            self.last_cleanup_status = eb.TelemetryCleanupStatus(True, "exited", "")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=99,
                outcome="session_closed", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Closed.",
            )

    created_sessions: list[_FakeTelSession] = []

    def _tel_worker_factory() -> TelemetrySessionWorker:
        s = _FakeTelSession()
        created_sessions.append(s)
        w = TelemetrySessionWorker(
            session_factory=lambda: s,  # type: ignore[arg-type,return-value]
            monitor_factory=lambda: ui_dashboard.ConnectionMonitor(clock_fn=lambda: next(mono_vals, 110.0))  # type: ignore[attr-defined]
            if hasattr(ui_dashboard, "ConnectionMonitor")
            else __import__("core.connection_monitor", fromlist=["ConnectionMonitor"]).ConnectionMonitor(
                clock_fn=lambda: next(mono_vals, 110.0)
            ),
            poll_interval_ms=1000,
            wall_clock_fn=lambda: wall_now,
        )
        w._poll_interval_ms = 30  # noqa: SLF001
        return w

    gui_updates: list[bool] = []
    win = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        telemetry_worker_factory=_tel_worker_factory,
    )
    try:
        dash = win.dashboard
        orig_apply = dash.apply_snapshot
        dash.apply_snapshot = lambda snap: (gui_updates.append(QThread.currentThread() is gui_thread), orig_apply(snap))[1]  # type: ignore[method-assign]

        # 0. Disconnected -> Start & Stop Monitoring disabled
        assert dash.start_monitoring_btn.isEnabled() is False
        assert dash.stop_monitoring_btn.isEnabled() is False
        assert dash.start_monitoring() is False

        # 1. Connect VPN -> monitoring MUST NOT start automatically!
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Tunnel Active"
        assert dash.monitoring_badge.text() == MonitoringState.MONITORING_STOPPED.value
        assert dash.start_monitoring_btn.isEnabled() is True
        assert created_sessions == []

        # 2. Explicit Start Live Monitoring opens ONE session; duplicate Start ignored
        dash.start_monitoring_btn.click()
        assert dash.start_monitoring() is False
        assert len(dash._telemetry_jobs) == 1  # noqa: SLF001

        # Wait until sample #3 promotes to Handshake Established
        assert _pump_until(
            qapp,
            lambda: dash.status_badge.text() == "Handshake Established"
            and dash._monitoring_state == MonitoringState.MONITORING_ACTIVE,  # noqa: SLF001
            timeout_s=4.0,
        )

        # Verify single session reused, non-overlapping polls, aggregate metrics & rate baseline preserved
        assert len(created_sessions) == 1
        sess = created_sessions[0]
        assert sess.open_calls == 1
        assert sess.poll_calls >= 3
        assert sess.max_concurrent == 1

        # Total RX = 6144 (6.00 KB), TX = 3072 (3.00 KB); delta over 2.0s => RX 2.0 KB/s, TX 1.0 KB/s
        assert dash.download_card.value_label.text() == "6.00 KB"
        assert dash.download_card.caption_label.text() == "2.0 KB/s"
        assert dash.upload_card.value_label.text() == "3.00 KB"
        assert dash.upload_card.caption_label.text() == "1.0 KB/s"
        assert "15s ago" in dash.row_handshake.value_label.text()
        assert dash.monitoring_refresh_label.text() != "Last refresh: --"

        # Verify NO telemetry peer public keys or raw lines leaked to UI or logs
        ui_blob = " ".join(
            [
                dash.status_detail_label.text(),
                dash.monitoring_detail_label.text(),
                dash.monitoring_warning_label.text(),
                dash.row_handshake.value_label.text(),
                dash.log_viewer.toPlainText(),
            ]
        )
        assert pub1 not in ui_blob
        assert pub2 not in ui_blob
        assert priv not in ui_blob
        assert "BAD_TELEMETRY_LINE" not in ui_blob

        # Verify all GUI updates happened on GUI thread
        assert all(gui_updates)

        # 3. Stop Monitoring closes session cleanly while tunnel stays active (demoted to Tunnel Active)
        dash.stop_monitoring_btn.click()
        assert _pump_until(qapp, lambda: not dash._telemetry_jobs, timeout_s=3.0)  # noqa: SLF001
        assert sess.close_calls == 1
        assert dash.monitoring_badge.text() == MonitoringState.MONITORING_STOPPED.value
        assert dash.status_badge.text() == "Tunnel Active"
        assert dash.start_monitoring_btn.isEnabled() is True
    finally:
        win.close()
        _pump_until(qapp, lambda: not win.dashboard.has_running_operations(), timeout_s=2.0)


def test_m4_step3_stale_handshake_failure_isolation_disconnect_coordination_and_shutdown(
    qapp: QApplication, tmp_path: Path
) -> None:
    """Covers requirements 8, 11, 13, 14, 15: no recent handshake stays Tunnel Active,
    telemetry failure never disconnects VPN, Disconnect shuts down monitoring BEFORE
    running WireGuard Disconnect, unconfirmed helper exit warning is surfaced, and
    application close defers safely until active telemetry QThread exits."""
    from ui.telemetry_worker import MonitoringState, TelemetrySessionWorker

    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    pub = base64.b64encode(b"\x55" * 32).decode("ascii")
    timeline: list[str] = []
    tunnel_up = {"up": True}
    block_close = threading.Event()
    entered_close = threading.Event()

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        timeline.append(f"bridge:{op}")
        if op == "DISCONNECT":
            tunnel_up["up"] = False
            return eb.BridgeResponse(
                version="1.0", request_id="c" * 32, session_token="d" * 64,
                outcome="disconnect_ok", success=True, tunnel_name=tun,
                service_state="ABSENT", adapter_present=False, adapter_checked=True,
                runtime_file_retained=False, detail="Disconnected cleanly.",
            )
        return eb.BridgeResponse(
            version="1.0", request_id="a" * 32, session_token="b" * 64,
            outcome="connect_ok", success=True, tunnel_name=tun,
            service_state="RUNNING", adapter_present=True, adapter_checked=True,
            runtime_file_retained=True, detail="Connected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _bridge_handler,
        service_fn=lambda n: eh.ServiceInspection(
            tunnel_up["up"], n, eh.SERVICE_RUNNING if tunnel_up["up"] else 0, "RUNNING" if tunnel_up["up"] else "ABSENT"
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_up["up"]),
    )

    mode = {"case": "stale_then_fail"}

    class _ScenarioSession:
        def __init__(self) -> None:
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tun: str) -> eb.TelemetryResponse:
            timeline.append(f"tel:open:{mode['case']}")
            if mode["case"] == "uac_cancel":
                raise eb.ElevationCancelledError()
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=1,
                outcome="session_opened", success=True, tunnel_name=tun, service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Opened.",
            )

        def poll(self) -> eb.TelemetryResponse:
            timeline.append(f"tel:poll:{mode['case']}")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=2,
                outcome="telemetry_ok", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes=f"{pub}\t0\n",
                transfer=f"{pub}\t2048\t1024\n",
                exit_code=0, detail="",
            )

        def close(self) -> eb.TelemetryResponse:
            timeline.append(f"tel:close_start:{mode['case']}")
            if mode["case"] == "slow_shutdown":
                entered_close.set()
                assert block_close.wait(timeout=3.0)
                self.last_cleanup_status = eb.TelemetryCleanupStatus(True, "exited", "")
            elif mode["case"] == "timeout_on_disconnect":
                self.last_cleanup_status = eb.TelemetryCleanupStatus(
                    helper_exit_confirmed=False,
                    wait_state="timeout",
                    warning="Timed out after 2000ms waiting for telemetry helper exit (WireGuard tunnel left untouched).",
                )
                self.last_cleanup_warning = self.last_cleanup_status.warning
            else:
                self.last_cleanup_status = eb.TelemetryCleanupStatus(True, "exited", "")
            timeline.append(f"tel:close_done:{mode['case']}")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=3,
                outcome="session_closed", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Closed.",
            )

    def _tel_factory() -> TelemetrySessionWorker:
        s = _ScenarioSession()
        return TelemetrySessionWorker(
            session_factory=lambda: s,  # type: ignore[arg-type,return-value]
            poll_interval_ms=2000,
        )

    win = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        telemetry_worker_factory=_tel_factory,
    )
    try:
        dash = win.dashboard
        assert dash.status_badge.text() == "Tunnel Active"

        # 1. Telemetry failure (UAC cancel) stays isolated — VPN stays Tunnel Active!
        mode["case"] = "uac_cancel"
        dash.start_monitoring_btn.click()
        assert _pump_until(qapp, lambda: not dash._telemetry_jobs, timeout_s=3.0)  # noqa: SLF001
        assert dash.monitoring_badge.text() == MonitoringState.MONITORING_FAILED.value
        assert dash.status_badge.text() == "Tunnel Active"
        assert "bridge:DISCONNECT" not in timeline

        # 2. Active session with zero handshake stays Tunnel Active ("No recent handshake")
        #    and Disconnect coordinates telemetry CLOSE_SESSION -> cleanup status -> WireGuard DISCONNECT
        mode["case"] = "timeout_on_disconnect"
        dash.start_monitoring_btn.click()
        assert _pump_until(
            qapp,
            lambda: dash._monitoring_state == MonitoringState.MONITORING_ACTIVE  # noqa: SLF001
            and dash.row_handshake.value_label.text() == "No recent handshake",
            timeout_s=3.0,
        )
        assert dash.status_badge.text() == "Tunnel Active"

        # Click Disconnect while monitoring is active -> MUST close telemetry first, THEN disconnect!
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=4.0)

        idx_close_done = timeline.index("tel:close_done:timeout_on_disconnect")
        idx_wg_disc = timeline.index("bridge:DISCONNECT")
        assert idx_close_done < idx_wg_disc  # Strict sequential ordering (never concurrent!)
        assert dash.status_badge.text() == "Disconnected"
        # Unconfirmed helper exit warning MUST remain surfaced (never silently discarded!)
        assert dash.monitoring_warning_label.isHidden() is False
        assert "Timed out" in dash.monitoring_warning_label.text()
        assert "Monitoring Cleanup Warning" in dash.monitoring_warning_label.text()

        # 3. Application shutdown while telemetry QThread is active defers close cleanly
        tunnel_up["up"] = True
        dash.refresh_live_state()
        assert dash.status_badge.text() == "Tunnel Active"
        mode["case"] = "slow_shutdown"
        win.show()
        dash.start_monitoring_btn.click()
        assert _pump_until(
            qapp,
            lambda: dash._monitoring_state == MonitoringState.MONITORING_ACTIVE,  # noqa: SLF001
            timeout_s=3.0,
        )
        tel_thread = next(iter(dash._telemetry_jobs.values()))["thread"]  # noqa: SLF001
        assert isinstance(tel_thread, QThread)

        win.close()
        qapp.processEvents()
        assert entered_close.wait(timeout=2.0)
        assert win._pending_close is True  # noqa: SLF001
        assert win.isVisible() is False
        assert tel_thread.isRunning() is True

        block_close.set()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert tel_thread.isRunning() is False
        assert win._pending_close is False  # noqa: SLF001
    finally:
        block_close.set()
        _pump_until(qapp, lambda: not win.dashboard.has_running_operations(), timeout_s=2.0)


def test_m4_step3_connect_blocked_while_telemetry_worker_still_shutting_down(
    qapp: QApplication, tmp_path: Path
) -> None:
    """Regression: even if authoritative refresh shows Disconnected while a telemetry worker
    is still shutting down, Connect must not launch until _telemetry_jobs is empty.
    Deferred Disconnect ordering must also remain intact."""
    from ui.telemetry_worker import MonitoringState, TelemetrySessionWorker

    cfg, _priv = _setup_cfg(tmp_path, ("alpha",))
    tunnel_up = {"up": True}
    timeline: list[str] = []
    bridge_calls: list[tuple[str, str]] = []
    close_entered = threading.Event()
    close_release = threading.Event()
    block_first_close = {"block": True}

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        bridge_calls.append((op, tun))
        timeline.append(f"bridge:{op}")
        if op == "CONNECT":
            tunnel_up["up"] = True
            return eb.BridgeResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64,
                outcome="connect_ok", success=True, tunnel_name=tun,
                service_state="RUNNING", adapter_present=True, adapter_checked=True,
                runtime_file_retained=True, detail="Connected.",
            )
        tunnel_up["up"] = False
        return eb.BridgeResponse(
            version="1.0", request_id="c" * 32, session_token="d" * 64,
            outcome="disconnect_ok", success=True, tunnel_name=tun,
            service_state="ABSENT", adapter_present=False, adapter_checked=True,
            runtime_file_retained=False, detail="Disconnected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _bridge_handler,
        service_fn=lambda n: eh.ServiceInspection(
            tunnel_up["up"], n, eh.SERVICE_RUNNING if tunnel_up["up"] else 0,
            "RUNNING" if tunnel_up["up"] else "ABSENT",
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_up["up"]),
    )

    class _SlowCloseSession:
        def __init__(self) -> None:
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tun: str) -> eb.TelemetryResponse:
            timeline.append("tel:open")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=1,
                outcome="session_opened", success=True, tunnel_name=tun, service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Opened.",
            )

        def poll(self) -> eb.TelemetryResponse:
            timeline.append("tel:poll")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=2,
                outcome="telemetry_ok", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="",
            )

        def close(self) -> eb.TelemetryResponse:
            timeline.append("tel:close_start")
            if block_first_close["block"]:
                close_entered.set()
                assert close_release.wait(timeout=3.0)
            self.last_cleanup_status = eb.TelemetryCleanupStatus(True, "exited", "")
            timeline.append("tel:close_done")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=3,
                outcome="session_closed", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Closed.",
            )

    def _tel_factory() -> TelemetrySessionWorker:
        s = _SlowCloseSession()
        return TelemetrySessionWorker(
            session_factory=lambda: s,  # type: ignore[arg-type,return-value]
            poll_interval_ms=2000,
        )

    win = MainWindow(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        telemetry_worker_factory=_tel_factory,
    )
    try:
        dash = win.dashboard
        assert dash.status_badge.text() == "Tunnel Active"

        # 1. Start live telemetry and begin stopping it (close() blocks in background)
        dash.start_monitoring_btn.click()
        assert _pump_until(
            qapp,
            lambda: dash._monitoring_state == MonitoringState.MONITORING_ACTIVE,  # noqa: SLF001
            timeout_s=3.0,
        )
        dash.stop_monitoring(reason="user_stopped")
        assert close_entered.wait(timeout=2.0)
        assert len(dash._telemetry_jobs) == 1  # noqa: SLF001

        # 2. Tunnel disappears externally while telemetry worker is still shutting down
        tunnel_up["up"] = False
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        assert dash.status_badge.text() == "Disconnected"
        assert dash.connect_button.text() == "Connect"
        assert len(dash._telemetry_jobs) == 1  # noqa: SLF001

        # 3. Attempt Connect via button click AND direct call -> BOTH must be refused!
        dash.connect_button.click()
        assert dash._start_worker_operation("connect", "alpha") is False  # noqa: SLF001
        assert bridge_calls == []
        assert dash._jobs == {}  # noqa: SLF001
        assert dash.status_badge.text() == "Disconnected"
        assert "shutting down" in dash.status_detail_label.text().lower()
        assert "[Control Guard]" in dash.log_viewer.toPlainText()

        # 4. Allow telemetry shutdown to complete -> Connect can now proceed
        close_release.set()
        assert _pump_until(qapp, lambda: not dash._telemetry_jobs, timeout_s=3.0)  # noqa: SLF001

        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert bridge_calls == [("CONNECT", "alpha")]
        assert dash.status_badge.text() == "Tunnel Active"

        # 5. Deferred Disconnect ordering remains intact (telemetry close finishes BEFORE WireGuard DISCONNECT)
        timeline.clear()
        block_first_close["block"] = False
        dash.start_monitoring_btn.click()
        assert _pump_until(
            qapp,
            lambda: dash._monitoring_state == MonitoringState.MONITORING_ACTIVE,  # noqa: SLF001
            timeout_s=3.0,
        )
        assert dash.connect_button.text() == "Disconnect"
        assert dash.connect_button.isEnabled() is True
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=4.0)
        assert timeline.index("tel:close_done") < timeline.index("bridge:DISCONNECT")
        assert dash.status_badge.text() == "Disconnected"
    finally:
        close_release.set()
        win.close()
        _pump_until(qapp, lambda: not win.dashboard.has_running_operations(), timeout_s=2.0)


# --- Public IP Check & Connection Duration Regression Tests ----------------


def _diag_row(dash: ui_dashboard.DashboardPages, name: str) -> tuple[str, str]:
    for row in range(dash.diag_table.rowCount()):
        item = dash.diag_table.item(row, 0)
        if item is not None and item.text() == name:
            status_item = dash.diag_table.item(row, 1)
            detail_item = dash.diag_table.item(row, 2)
            return (
                status_item.text() if status_item else "",
                detail_item.text() if detail_item else "",
            )
    raise AssertionError(f"Diagnostic row {name!r} not found.")


class _BlockingNetworkService:
    """Mock NetworkInfoService for deterministic offline Public IP Check tests."""

    def __init__(
        self,
        *,
        result_ip: str = "1.1.1.1",
        error: Exception | None = None,
        service_name: str = "mock.ipify.invalid",
    ) -> None:
        self.service_name = service_name
        self.result_ip = result_ip
        self.error = error
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def fetch_public_ip(self, timeout_seconds: float = 5.0) -> PublicIPInfo:
        assert timeout_seconds > 0
        self.calls += 1
        self.entered.set()
        assert self.release.wait(timeout=3.0)
        if self.error is not None:
            raise self.error
        return PublicIPInfo(
            ip_address=self.result_ip,
            isp_or_org=f"Via {self.service_name} (IPv4)",
            location="Single lookup at 12:00:00 UTC",
            checked_at="12:00:00 UTC",
            is_sample=False,
        )


def test_public_ip_unchanged_repeated_probes_preserve_inflight_and_completed_result(
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_k: QMessageBox.StandardButton.Yes)

    # Case A: Profile selected, repeated unchanged DISCONNECTED status probes.
    with_profile_dir = tmp_path / "with_profile"
    with_profile_dir.mkdir()
    cfg, _ = _setup_cfg(with_profile_dir, names=("alpha",))
    mgr = _make_manager(with_profile_dir, cfg, lambda *_a: (_ for _ in ()).throw(AssertionError("no UAC")))
    svc = _BlockingNetworkService(result_ip="1.1.1.1")
    dash = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        network_info_service=svc,  # type: ignore[arg-type]
    )
    try:
        dash.ip_refresh_btn.click()
        assert svc.entered.wait(timeout=2.0)
        assert dash.ip_refresh_btn.isEnabled() is False
        assert dash.connect_button.isEnabled() is True

        # Unchanged repeated probes while lookup is in flight.
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)

        svc.release.set()
        assert _pump_until(qapp, lambda: not dash._ip_check_jobs, timeout_s=3.0)  # noqa: SLF001
        assert dash.public_ip_card.value_label.text() == "1.1.1.1"
        assert _diag_row(dash, "Public IP Check")[0] == "PASS"
        assert "1.1.1.1" not in dash.log_viewer.toPlainText()

        # Unchanged repeated probes after completion keep PASS intact.
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        assert dash.public_ip_card.value_label.text() == "1.1.1.1"
        assert _diag_row(dash, "Public IP Check")[0] == "PASS"
    finally:
        svc.release.set()
        dash.begin_shutdown()
        _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)

    # Case B: No profile imported, repeated unchanged verified-absent global inspections.
    empty_cfg = ConfigManager(
        vault_dir=tmp_path / "no_profile" / "vault",
        protect_fn=lambda b: b"DPAPI:" + b,
        unprotect_fn=lambda b: b[6:],
    )
    empty_mgr = _make_manager(tmp_path / "no_profile", empty_cfg, lambda *_a: (_ for _ in ()).throw(AssertionError("no UAC")))
    svc_empty = _BlockingNetworkService(result_ip="8.8.8.8")
    dash_empty = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=empty_mgr,
        config_manager=empty_cfg,
        global_tunnel_inspector_fn=lambda: ui_dashboard.GlobalTunnelInspection(
            checked=True, services=(), adapters=(), detail="No WireGuard tunnels."
        ),
        network_info_service=svc_empty,  # type: ignore[arg-type]
    )
    try:
        dash_empty.ip_refresh_btn.click()
        assert svc_empty.entered.wait(timeout=2.0)
        dash_empty.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        dash_empty.refresh_live_state(log_detection=False, probe_tunnel_status=True)

        svc_empty.release.set()
        assert _pump_until(qapp, lambda: not dash_empty._ip_check_jobs, timeout_s=3.0)  # noqa: SLF001
        assert dash_empty.public_ip_card.value_label.text() == "8.8.8.8"
        assert _diag_row(dash_empty, "Public IP Check")[0] == "PASS"

        dash_empty.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        assert dash_empty.public_ip_card.value_label.text() == "8.8.8.8"
        assert _diag_row(dash_empty, "Public IP Check")[0] == "PASS"
    finally:
        svc_empty.release.set()
        dash_empty.begin_shutdown()
        _pump_until(qapp, lambda: not dash_empty.has_running_operations(), timeout_s=2.0)


@pytest.mark.parametrize("outcome_kind", ["result", "error"])
@pytest.mark.parametrize(
    "transition_kind",
    [
        "connect_start",
        "disconnect_start",
        "external_detected",
        "external_changed",
        "external_removed",
        "global_inconclusive",
        "probe_inconclusive",
        "probe_exception",
        "apply_snapshot",
    ],
)
def test_public_ip_discards_stale_lookup_on_tunnel_state_or_identity_change(
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    outcome_kind: str,
    transition_kind: str,
) -> None:
    monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_k: QMessageBox.StandardButton.Yes)

    no_profile = transition_kind in {
        "external_detected",
        "external_changed",
        "external_removed",
        "global_inconclusive",
    }
    if no_profile:
        cfg = ConfigManager(
            vault_dir=tmp_path / "vault",
            protect_fn=lambda b: b"DPAPI:" + b,
            unprotect_fn=lambda b: b[6:],
        )
    else:
        cfg, _ = _setup_cfg(tmp_path, names=("alpha",))

    tunnel_state = {"up": transition_kind in {"disconnect_start", "apply_snapshot"}}
    probe_mode = {"mode": "normal"}
    global_insp = {
        "val": ui_dashboard.GlobalTunnelInspection(
            checked=True,
            services=(("ext0", "RUNNING"),) if transition_kind in {"external_changed", "external_removed"} else (),
            adapters=(),
            detail="Initial global inspection.",
        )
    }
    block_bridge = threading.Event()
    entered_bridge = threading.Event()

    def _service_fn(n: str) -> eh.ServiceInspection:
        if probe_mode["mode"] == "raise":
            raise RuntimeError("SCM unavailable")
        if probe_mode["mode"] == "inconclusive":
            return eh.ServiceInspection(False, n, 0, "Unknown")
        up = tunnel_state["up"]
        return eh.ServiceInspection(up, n, eh.SERVICE_RUNNING if up else 0, "RUNNING" if up else "ABSENT")

    def _adapter_fn(_t: str) -> eh.AdapterInspection:
        if probe_mode["mode"] == "inconclusive":
            return eh.AdapterInspection(False, False)
        return eh.AdapterInspection(True, tunnel_state["up"])

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        entered_bridge.set()
        assert block_bridge.wait(timeout=3.0)
        if op == "CONNECT":
            tunnel_state["up"] = True
            return eb.BridgeResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64,
                outcome="connect_ok", success=True, tunnel_name=tun,
                service_state="RUNNING", adapter_present=True, adapter_checked=True,
                runtime_file_retained=True, detail="Connected.",
            )
        tunnel_state["up"] = False
        return eb.BridgeResponse(
            version="1.0", request_id="c" * 32, session_token="d" * 64,
            outcome="disconnect_ok", success=True, tunnel_name=tun,
            service_state="ABSENT", adapter_present=False, adapter_checked=True,
            runtime_file_retained=False, detail="Disconnected.",
        )

    mgr = _make_manager(tmp_path, cfg, _bridge_handler, service_fn=_service_fn, adapter_fn=_adapter_fn)
    svc = _BlockingNetworkService(
        result_ip="1.1.1.1",
        error=NetworkLookupError("simulated transient failure") if outcome_kind == "error" else None,
    )
    dash = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        global_tunnel_inspector_fn=lambda: global_insp["val"],
        network_info_service=svc,  # type: ignore[arg-type]
    )
    try:
        # Start on-demand Public IP Check and wait until worker thread is blocked inside fetch_public_ip().
        dash.ip_refresh_btn.click()
        assert svc.entered.wait(timeout=2.0)

        if transition_kind == "connect_start":
            assert dash.connect_button.text() == "Connect"
            assert dash.connect_button.isEnabled() is True
            dash.connect_button.click()
            assert entered_bridge.wait(timeout=2.0)
        elif transition_kind == "disconnect_start":
            assert dash.connect_button.text() == "Disconnect"
            assert dash.connect_button.isEnabled() is True
            dash.connect_button.click()
            assert entered_bridge.wait(timeout=2.0)
        elif transition_kind == "external_detected":
            global_insp["val"] = ui_dashboard.GlobalTunnelInspection(
                checked=True, services=(("ext0", "RUNNING"),), adapters=(), detail="External detected."
            )
            dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        elif transition_kind == "external_changed":
            global_insp["val"] = ui_dashboard.GlobalTunnelInspection(
                checked=True, services=(("ext1", "RUNNING"),), adapters=(), detail="External changed."
            )
            dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        elif transition_kind == "external_removed":
            global_insp["val"] = ui_dashboard.GlobalTunnelInspection(
                checked=True, services=(), adapters=(), detail="External removed."
            )
            dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        elif transition_kind == "global_inconclusive":
            global_insp["val"] = ui_dashboard.GlobalTunnelInspection(
                checked=False, services=(), adapters=(), detail="Enumeration inconclusive."
            )
            dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        elif transition_kind == "probe_inconclusive":
            probe_mode["mode"] = "inconclusive"
            dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        elif transition_kind == "probe_exception":
            probe_mode["mode"] = "raise"
            dash.refresh_live_state(log_detection=False, probe_tunnel_status=True)
        elif transition_kind == "apply_snapshot":
            dash.apply_status_snapshot(
                TunnelStatusSnapshot(
                    state=ConnectionState.CONNECTION_FAILED,
                    tunnel_name="alpha",
                    service_exists=False,
                    service_state="Unknown",
                    adapter_present=False,
                    adapter_checked=False,
                    handshake_verified=False,
                    detail="Inconclusive snapshot.",
                )
            )

        # Invalidation must take effect immediately even before the lookup finishes.
        assert dash.public_ip_card.value_label.text() == "Not checked"
        assert _diag_row(dash, "Public IP Check")[0] == "PENDING"

        # Now let the stale lookup finish (or raise) and verify it is discarded.
        svc.release.set()
        assert _pump_until(qapp, lambda: not dash._ip_check_jobs, timeout_s=3.0)  # noqa: SLF001
        assert dash.public_ip_card.value_label.text() == "Not checked"
        diag_status, _diag_detail = _diag_row(dash, "Public IP Check")
        assert diag_status == "PENDING"
        assert "1.1.1.1" not in dash.log_viewer.toPlainText()
        assert "simulated transient failure" not in dash.log_viewer.toPlainText()
        if outcome_kind == "result":
            assert "Discarded stale lookup result" in dash.log_viewer.toPlainText()
        else:
            assert "Discarded stale lookup error" in dash.log_viewer.toPlainText()

        block_bridge.set()
        assert _pump_until(qapp, lambda: not dash._jobs, timeout_s=3.0)  # noqa: SLF001
    finally:
        svc.release.set()
        block_bridge.set()
        dash.begin_shutdown()
        _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)


def test_public_ip_dashboard_rejects_non_global_ip_from_injected_service(
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_k: QMessageBox.StandardButton.Yes)
    cfg, _ = _setup_cfg(tmp_path, names=("alpha",))
    mgr = _make_manager(tmp_path, cfg, lambda *_a: (_ for _ in ()).throw(AssertionError("no UAC")))
    for bad_ip in ("10.0.0.1", "fe80::1%eth0", "::ffff:192.0.2.1"):
        svc = _BlockingNetworkService(result_ip=bad_ip)
        svc.release.set()
        dash = ui_dashboard.DashboardPages(
            settings=AppSettings(development_preview_mode=False),
            wireguard_manager=mgr,
            config_manager=cfg,
            network_info_service=svc,  # type: ignore[arg-type]
        )
        try:
            dash.ip_refresh_btn.click()
            assert _pump_until(qapp, lambda: not dash._ip_check_jobs, timeout_s=3.0)  # noqa: SLF001
            assert dash.public_ip_card.value_label.text() == "Check failed"
            diag_status, diag_detail = _diag_row(dash, "Public IP Check")
            assert diag_status == "FAIL"
            assert bad_ip not in diag_detail
            assert bad_ip not in dash.log_viewer.toPlainText()
        finally:
            dash.begin_shutdown()
            _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)


def test_duration_caption_shows_disconnect_in_progress_and_retains_timer(
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_now = {"t": 100.0}
    monkeypatch.setattr(ui_dashboard.time, "monotonic", lambda: fake_now["t"])

    cfg, _ = _setup_cfg(tmp_path, names=("alpha",))
    tunnel_up = {"up": False}
    disconnect_mode = {"fail": True}
    entered_disconnect = threading.Event()
    release_disconnect = threading.Event()

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        if op == "CONNECT":
            tunnel_up["up"] = True
            return eb.BridgeResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64,
                outcome="connect_ok", success=True, tunnel_name=tun,
                service_state="RUNNING", adapter_present=True, adapter_checked=True,
                runtime_file_retained=True, detail="Connected.",
            )
        entered_disconnect.set()
        assert release_disconnect.wait(timeout=3.0)
        if disconnect_mode["fail"]:
            return eb.BridgeResponse(
                version="1.0", request_id="c" * 32, session_token="d" * 64,
                outcome="cleanup_failed", success=False, tunnel_name=tun,
                service_state="RUNNING", adapter_present=True, adapter_checked=True,
                runtime_file_retained=True, detail="Service could not be removed.",
            )
        tunnel_up["up"] = False
        return eb.BridgeResponse(
            version="1.0", request_id="e" * 32, session_token="f" * 64,
            outcome="disconnect_ok", success=True, tunnel_name=tun,
            service_state="ABSENT", adapter_present=False, adapter_checked=True,
            runtime_file_retained=False, detail="Disconnected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _bridge_handler,
        service_fn=lambda n: eh.ServiceInspection(
            tunnel_up["up"], n, eh.SERVICE_RUNNING if tunnel_up["up"] else 0,
            "RUNNING" if tunnel_up["up"] else "ABSENT",
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_up["up"]),
    )
    dash = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        # 1. Connect and advance monotonic clock.
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Tunnel Active"
        assert dash._connected_started_mono == 100.0  # noqa: SLF001
        assert dash._duration_timer.isActive() is True  # noqa: SLF001
        assert dash.duration_card.caption_label.text() == "Active (monitoring stopped)"

        fake_now["t"] = 165.0
        dash._tick_connection_duration()  # noqa: SLF001
        assert dash.duration_card.value_label.text() == "00:01:05"

        # 2. Start Disconnect -> DISCONNECTING retains timer and shows "Disconnecting…".
        dash.connect_button.click()
        assert entered_disconnect.wait(timeout=2.0)
        assert dash.status_badge.text() == "Disconnecting"
        assert dash.duration_card.caption_label.text() == "Disconnecting…"
        assert dash._connected_started_mono == 100.0  # noqa: SLF001
        assert dash._duration_timer.isActive() is True  # noqa: SLF001

        fake_now["t"] = 170.0
        dash._tick_connection_duration()  # noqa: SLF001
        assert dash.duration_card.value_label.text() == "00:01:10"
        assert dash.duration_card.caption_label.text() == "Disconnecting…"

        # 3. Unverified/failed Disconnect switches caption to "Preserved (disconnect unverified)".
        release_disconnect.set()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Connection Failed"
        assert dash.duration_card.caption_label.text() == "Preserved (disconnect unverified)"
        assert dash._connected_started_mono == 100.0  # noqa: SLF001
        assert dash._duration_timer.isActive() is True  # noqa: SLF001

        # 4. Verified clean Disconnect stops and resets the timer.
        disconnect_mode["fail"] = False
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.status_badge.text() == "Disconnected"
        assert dash._connected_started_mono is None  # noqa: SLF001
        assert dash._duration_timer.isActive() is False  # noqa: SLF001
        assert dash.duration_card.value_label.text() == "00:00:00"
        assert dash.duration_card.caption_label.text() == "Session inactive"
    finally:
        release_disconnect.set()
        dash.begin_shutdown()
        _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)


def test_duration_caption_shows_disconnecting_during_deferred_telemetry_stop(
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ui.telemetry_worker import MonitoringState, TelemetrySessionWorker

    fake_now = {"t": 50.0}
    monkeypatch.setattr(ui_dashboard.time, "monotonic", lambda: fake_now["t"])

    cfg, _ = _setup_cfg(tmp_path, names=("alpha",))
    tunnel_up = {"up": True}
    close_entered = threading.Event()
    close_release = threading.Event()

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        assert op == "DISCONNECT"
        tunnel_up["up"] = False
        return eb.BridgeResponse(
            version="1.0", request_id="a" * 32, session_token="b" * 64,
            outcome="disconnect_ok", success=True, tunnel_name=tun,
            service_state="ABSENT", adapter_present=False, adapter_checked=True,
            runtime_file_retained=False, detail="Disconnected.",
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _bridge_handler,
        service_fn=lambda n: eh.ServiceInspection(
            tunnel_up["up"], n, eh.SERVICE_RUNNING if tunnel_up["up"] else 0,
            "RUNNING" if tunnel_up["up"] else "ABSENT",
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_up["up"]),
    )

    class _SlowCloseSession:
        def __init__(self) -> None:
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tun: str) -> eb.TelemetryResponse:
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=1,
                outcome="session_opened", success=True, tunnel_name=tun, service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Opened.",
            )

        def poll(self) -> eb.TelemetryResponse:
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=2,
                outcome="telemetry_ok", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="",
            )

        def close(self) -> eb.TelemetryResponse:
            close_entered.set()
            assert close_release.wait(timeout=3.0)
            self.last_cleanup_status = eb.TelemetryCleanupStatus(True, "exited", "")
            return eb.TelemetryResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64, seq=3,
                outcome="session_closed", success=True, tunnel_name="alpha", service_state="RUNNING",
                latest_handshakes="", transfer="", exit_code=0, detail="Closed.",
            )

    dash = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        telemetry_worker_factory=lambda: TelemetrySessionWorker(
            session_factory=lambda: _SlowCloseSession(),  # type: ignore[arg-type,return-value]
            poll_interval_ms=2000,
        ),
    )
    try:
        assert dash.status_badge.text() == "Tunnel Active"
        assert dash.duration_card.caption_label.text() == "Since detection (start unknown)"
        dash.start_monitoring_btn.click()
        assert _pump_until(
            qapp,
            lambda: dash._monitoring_state == MonitoringState.MONITORING_ACTIVE,  # noqa: SLF001
            timeout_s=3.0,
        )
        fake_now["t"] = 62.0
        dash.connect_button.click()
        assert close_entered.wait(timeout=2.0)
        assert dash.duration_card.caption_label.text() == "Disconnecting…"
        assert dash.duration_card.value_label.text() == "00:00:12"
        assert dash._duration_timer.isActive() is True  # noqa: SLF001

        close_release.set()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=4.0)
        assert dash.status_badge.text() == "Disconnected"
        assert dash.duration_card.value_label.text() == "00:00:00"
        assert dash.duration_card.caption_label.text() == "Session inactive"
    finally:
        close_release.set()
        dash.begin_shutdown()
        _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)


@pytest.mark.parametrize(
    ("op_kind", "outcome", "expected_caption"),
    [
        ("connect", "helper_error", "Connection failed — check IP when ready"),
        ("connect", "uac_cancelled", "Connection cancelled — check IP when ready"),
        ("disconnect", "cleanup_failed", "Disconnect failed — check IP when ready"),
        ("disconnect", "uac_cancelled", "Disconnect cancelled — check IP when ready"),
        ("disconnect", "not_owned", "Disconnect skipped (not owned) — check IP when ready"),
    ],
)
def test_public_ip_caption_updates_when_connect_or_disconnect_fails_or_cancels(
    qapp: QApplication,
    tmp_path: Path,
    op_kind: str,
    outcome: str,
    expected_caption: str,
) -> None:
    cfg, _ = _setup_cfg(tmp_path, names=("alpha",))
    tunnel_up = op_kind == "disconnect"

    def _bridge_handler(op: str, tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        if outcome == "uac_cancelled":
            return eb.BridgeResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64,
                outcome="uac_cancelled", success=False, tunnel_name=tun,
                service_state="RUNNING" if tunnel_up else "ABSENT",
                adapter_present=tunnel_up, adapter_checked=True,
                runtime_file_retained=False, detail="UAC cancelled by user.",
            )
        if outcome == "not_owned":
            return eb.BridgeResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64,
                outcome="not_owned", success=False, tunnel_name=tun,
                service_state="RUNNING", adapter_present=True, adapter_checked=True,
                runtime_file_retained=False, detail="External service not owned.",
            )
        if outcome == "cleanup_failed":
            return eb.BridgeResponse(
                version="1.0", request_id="a" * 32, session_token="b" * 64,
                outcome="cleanup_failed", success=False, tunnel_name=tun,
                service_state="RUNNING", adapter_present=True, adapter_checked=True,
                runtime_file_retained=True, detail="Cleanup failed.",
            )
        raise eb.HelperIntegrityError(
            "Elevation bridge requires an independently trusted expected_launcher_sha256 SHA-256 pin."
        )

    mgr = _make_manager(
        tmp_path,
        cfg,
        _bridge_handler,
        service_fn=lambda n: eh.ServiceInspection(
            tunnel_up, n, eh.SERVICE_RUNNING if tunnel_up else 0,
            "RUNNING" if tunnel_up else "ABSENT",
        ),
        adapter_fn=lambda _t: eh.AdapterInspection(True, tunnel_up),
    )
    dash = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
    )
    try:
        dash.connect_button.click()
        assert _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=3.0)
        assert dash.public_ip_card.value_label.text() == "Not checked"
        assert dash.public_ip_card.caption_label.text() == expected_caption
        assert "Connecting —" not in dash.public_ip_card.caption_label.text()
        assert "Disconnecting —" not in dash.public_ip_card.caption_label.text()
        diag_status, diag_detail = _diag_row(dash, "Public IP Check")
        assert diag_status == "PENDING"
        assert expected_caption in diag_detail
    finally:
        dash.begin_shutdown()
        _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)


def test_public_ip_caption_does_not_overwrite_active_lookup_when_connect_fails(
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_k: QMessageBox.StandardButton.Yes)
    cfg, _ = _setup_cfg(tmp_path, names=("alpha",))
    entered_connect = threading.Event()
    release_connect = threading.Event()

    def _bridge_handler(_op: str, _tun: str, _cfg: bytes | None) -> eb.BridgeResponse:
        entered_connect.set()
        assert release_connect.wait(timeout=3.0)
        raise eb.HelperIntegrityError(
            "Elevation bridge requires an independently trusted expected_launcher_sha256 SHA-256 pin."
        )

    mgr = _make_manager(tmp_path, cfg, _bridge_handler)
    svc = _BlockingNetworkService(result_ip="1.1.1.1")
    dash = ui_dashboard.DashboardPages(
        settings=AppSettings(development_preview_mode=False, confirm_before_disconnect=False),
        wireguard_manager=mgr,
        config_manager=cfg,
        network_info_service=svc,  # type: ignore[arg-type]
    )
    try:
        dash.connect_button.click()
        assert entered_connect.wait(timeout=2.0)
        # Start a brand-new IP check while Connect is in progress.
        # Note: refresh_live_state() returns early while _active_operation is set, so
        # verify the internal pending state before Connect completes, and the card text after.
        dash.ip_refresh_btn.click()
        assert svc.entered.wait(timeout=2.0)
        assert dash._public_ip_info.ip_address == "Checking…"  # noqa: SLF001
        assert len(dash._ip_check_jobs) == 1  # noqa: SLF001

        release_connect.set()
        assert _pump_until(qapp, lambda: not dash._jobs, timeout_s=3.0)  # noqa: SLF001
        # Active lookup must stay intact (not overwritten with "Connection failed") and complete as PASS.
        assert dash.public_ip_card.value_label.text() == "Checking…"

        svc.release.set()
        assert _pump_until(qapp, lambda: not dash._ip_check_jobs, timeout_s=3.0)  # noqa: SLF001
        assert dash.public_ip_card.value_label.text() == "1.1.1.1"
        assert _diag_row(dash, "Public IP Check")[0] == "PASS"
    finally:
        release_connect.set()
        svc.release.set()
        dash.begin_shutdown()
        _pump_until(qapp, lambda: not dash.has_running_operations(), timeout_s=2.0)
