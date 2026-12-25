"""Focused tests for ui/telemetry_worker.py (Milestone 4, Step 3)."""

from __future__ import annotations

import base64
import os
import threading
import time

import pytest
from PySide6.QtCore import QObject, QThread, Slot
from PySide6.QtWidgets import QApplication

from core import elevation_bridge as eb
from core.connection_monitor import ConnectionMonitor
from ui.telemetry_worker import (
    HANDSHAKE_FRESHNESS_SECONDS,
    MonitoringState,
    TelemetryDisplayMetrics,
    TelemetrySessionWorker,
    TelemetryStopSummary,
    clamp_poll_interval_ms,
    evaluate_handshake_freshness,
)


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _pump_until(app: QApplication, predicate: object, timeout_s: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():  # type: ignore[operator]
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())  # type: ignore[operator]


class _StartRelay(QObject):
    def __init__(self, worker: TelemetrySessionWorker, tunnel_name: str) -> None:
        super().__init__()
        self._worker = worker
        self._tunnel_name = tunnel_name

    @Slot()
    def execute(self) -> None:
        self._worker.start_session(self._tunnel_name)


def _make_tel_resp(
    outcome: str,
    *,
    success: bool = True,
    tunnel_name: str = "alpha",
    latest_handshakes: str = "",
    transfer: str = "",
    detail: str = "",
) -> eb.TelemetryResponse:
    return eb.TelemetryResponse(
        version="1.0",
        request_id="a" * 32,
        session_token="b" * 64,
        seq=1,
        outcome=outcome,
        success=success,
        tunnel_name=tunnel_name,
        service_state="RUNNING",
        latest_handshakes=latest_handshakes,
        transfer=transfer,
        exit_code=0 if success else 1,
        detail=detail,
    )


def test_handshake_freshness_heuristic_and_interval_clamp() -> None:
    assert HANDSHAKE_FRESHNESS_SECONDS == 180
    assert clamp_poll_interval_ms(100) == 1000
    assert clamp_poll_interval_ms(2500) == 2500
    assert clamp_poll_interval_ms(99999) == 30000

    recent, txt_recent = evaluate_handshake_freshness(1000, now_epoch=1120.0)
    assert recent is True
    assert "120s ago" in txt_recent

    boundary, _ = evaluate_handshake_freshness(1000, now_epoch=1180.0)
    assert boundary is True

    stale, txt_stale = evaluate_handshake_freshness(1000, now_epoch=1181.0)
    assert stale is False
    assert "No recent handshake" in txt_stale

    zero, txt_zero = evaluate_handshake_freshness(0, now_epoch=1181.0)
    assert zero is False
    assert txt_zero == "No recent handshake"

    future, txt_future = evaluate_handshake_freshness(2000, now_epoch=1000.0)
    assert future is False
    assert "clock skew" in txt_future


def test_telemetry_worker_single_session_non_overlapping_and_malformed_baseline(
    qapp: QApplication,
) -> None:
    pub1 = base64.b64encode(b"\x11" * 32).decode("ascii")
    pub2 = base64.b64encode(b"\x22" * 32).decode("ascii")
    mono_times = iter([10.0, 12.0, 14.0])
    wall_now = 1_700_000_100.0

    poll_script = [
        _make_tel_resp(
            "telemetry_ok",
            latest_handshakes=f"{pub1}\t{int(wall_now) - 20}\n{pub2}\t0\n",
            transfer=f"{pub1}\t1000\t500\n{pub2}\t500\t200\n",
        ),
        _make_tel_resp(
            "telemetry_ok",
            latest_handshakes="CORRUPT_ROW\n",
            transfer="ALSO_CORRUPT\n",
        ),
        _make_tel_resp(
            "telemetry_ok",
            latest_handshakes=f"{pub1}\t{int(wall_now) - 10}\n{pub2}\t0\n",
            transfer=f"{pub1}\t3000\t1300\n{pub2}\t1500\t600\n",
        ),
    ]

    class _FakeSession:
        def __init__(self) -> None:
            self.open_calls = 0
            self.poll_calls = 0
            self.close_calls = 0
            self.in_poll = 0
            self.max_concurrent_polls = 0
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tunnel_name: str) -> eb.TelemetryResponse:
            self.open_calls += 1
            return _make_tel_resp("session_opened", tunnel_name=tunnel_name)

        def poll(self) -> eb.TelemetryResponse:
            self.in_poll += 1
            self.max_concurrent_polls = max(self.max_concurrent_polls, self.in_poll)
            try:
                idx = self.poll_calls
                self.poll_calls += 1
                time.sleep(0.02)
                return poll_script[min(idx, len(poll_script) - 1)]
            finally:
                self.in_poll -= 1

        def close(self) -> eb.TelemetryResponse:
            self.close_calls += 1
            self.last_cleanup_status = eb.TelemetryCleanupStatus(
                helper_exit_confirmed=True,
                wait_state="exited",
                warning="",
            )
            return _make_tel_resp("session_closed")

    fake = _FakeSession()
    worker = TelemetrySessionWorker(
        session_factory=lambda: fake,  # type: ignore[arg-type,return-value]
        monitor_factory=lambda: ConnectionMonitor(clock_fn=lambda: next(mono_times, 16.0)),
        poll_interval_ms=1000,
        wall_clock_fn=lambda: wall_now,
    )
    # Use fast polling solely inside this unit test by adjusting the clamped interval field directly.
    worker._poll_interval_ms = 30  # noqa: SLF001

    states: list[tuple[str, str]] = []
    metrics_seen: list[TelemetryDisplayMetrics] = []
    warnings_seen: list[str] = []
    stopped_seen: list[TelemetryStopSummary] = []

    worker.monitoring_state_changed.connect(lambda s, d: states.append((s, d)))
    worker.metrics_updated.connect(lambda m: metrics_seen.append(m))
    worker.poll_warning.connect(lambda w: warnings_seen.append(w))
    worker.session_stopped.connect(lambda sm: stopped_seen.append(sm))

    thread = QThread()
    relay = _StartRelay(worker, "alpha")
    worker.moveToThread(thread)
    relay.moveToThread(thread)
    worker.worker_finished.connect(thread.quit)
    thread.started.connect(relay.execute)
    thread.start()

    try:
        assert _pump_until(qapp, lambda: len(metrics_seen) >= 2 and len(warnings_seen) >= 1, timeout_s=4.0)
        worker.request_stop("user_stopped")
        assert _pump_until(qapp, lambda: len(stopped_seen) == 1 and not thread.isRunning(), timeout_s=3.0)
        assert thread.wait(50)

        assert fake.open_calls == 1
        assert fake.close_calls == 1
        assert fake.max_concurrent_polls == 1

        assert states[0][0] == MonitoringState.MONITORING_STARTING.value
        assert states[1][0] == MonitoringState.MONITORING_ACTIVE.value
        assert states[-1][0] == MonitoringState.MONITORING_STOPPED.value

        # Initial sample: aggregate RX=1500, TX=700, rates=0
        m0 = metrics_seen[0]
        assert m0.stats.rx_bytes == 1500
        assert m0.stats.tx_bytes == 700
        assert m0.stats.rx_rate_bps == 0.0
        assert m0.handshake_recent is True

        # Second valid sample after malformed row: baseline preserved!
        # RX delta = 4500 - 1500 = 3000 over 2.0s => 1500 B/s; TX delta = 1900 - 700 = 1200 over 2.0s => 600 B/s
        m1 = metrics_seen[1]
        assert m1.stats.rx_bytes == 4500
        assert m1.stats.tx_bytes == 1900
        assert m1.stats.rx_rate_bps == pytest.approx(1500.0)
        assert m1.stats.tx_rate_bps == pytest.approx(600.0)

        # Ensure zero peer public keys leaked anywhere
        combined_text = repr((states, metrics_seen, warnings_seen, stopped_seen))
        assert pub1 not in combined_text
        assert pub2 not in combined_text
        assert "CORRUPT_ROW" not in combined_text
        assert stopped_seen[0].helper_exit_confirmed is True
    finally:
        if thread.isRunning():
            worker.request_stop("shutdown")
            thread.quit()
            thread.wait(2000)


def test_telemetry_worker_handles_errors_auto_close_and_unconfirmed_cleanup(
    qapp: QApplication,
) -> None:
    # 1. ElevationCancelledError during open -> MONITORING_FAILED, no raw exception leakage
    class _CancelSession:
        last_cleanup_status = eb.TelemetryCleanupStatus(True, "no_child", "")
        last_cleanup_warning = ""

        def open(self, _tunnel: str) -> eb.TelemetryResponse:
            raise eb.ElevationCancelledError()

    w1 = TelemetrySessionWorker(session_factory=lambda: _CancelSession())  # type: ignore[arg-type,return-value]
    s1: list[TelemetryStopSummary] = []
    w1.session_stopped.connect(lambda sm: s1.append(sm))
    w1.start_session("alpha")
    assert len(s1) == 1
    assert s1[0].failed is True
    assert "cancelled" in s1[0].detail.lower()

    # 2. Unexpected open exception hides raw message
    class _BoomSession:
        last_cleanup_status = None
        last_cleanup_warning = ""

        def open(self, _tunnel: str) -> eb.TelemetryResponse:
            raise RuntimeError("RAW_SECRET_EXCEPTION_TEXT")

    w2 = TelemetrySessionWorker(session_factory=lambda: _BoomSession())  # type: ignore[arg-type,return-value]
    s2: list[TelemetryStopSummary] = []
    w2.session_stopped.connect(lambda sm: s2.append(sm))
    w2.start_session("alpha")
    assert s2[0].failed is True
    assert "RuntimeError" in s2[0].detail
    assert "RAW_SECRET_EXCEPTION_TEXT" not in s2[0].detail

    # 3. Auto-closed poll outcome (service_absent) + unconfirmed helper exit warning
    class _AutoClosedTimeoutSession:
        def __init__(self) -> None:
            self.close_calls = 0
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tunnel_name: str) -> eb.TelemetryResponse:
            return _make_tel_resp("session_opened", tunnel_name=tunnel_name)

        def poll(self) -> eb.TelemetryResponse:
            self.last_cleanup_status = eb.TelemetryCleanupStatus(
                helper_exit_confirmed=False,
                wait_state="timeout",
                warning="Timed out waiting for telemetry helper exit (WireGuard tunnel left untouched).",
            )
            self.last_cleanup_warning = self.last_cleanup_status.warning
            return _make_tel_resp("service_absent", success=False, detail="Tunnel service disappeared.")

        def close(self) -> None:
            self.close_calls += 1

    fake3 = _AutoClosedTimeoutSession()
    w3 = TelemetrySessionWorker(session_factory=lambda: fake3)  # type: ignore[arg-type,return-value]
    s3: list[TelemetryStopSummary] = []
    w3.session_stopped.connect(lambda sm: s3.append(sm))
    w3.start_session("alpha")
    assert fake3.close_calls == 0  # Already torn down by TelemetryBridgeSession.poll()
    assert len(s3) == 1
    assert s3[0].failed is True
    assert s3[0].reason == "session_ended"
    assert s3[0].helper_exit_confirmed is False
    assert "Timed out" in s3[0].warning

    # 4. Stop requested while open() is blocked prevents timer start and closes cleanly
    open_entered = threading.Event()
    open_release = threading.Event()

    class _SlowOpenSession:
        def __init__(self) -> None:
            self.poll_calls = 0
            self.close_calls = 0
            self.last_cleanup_status: eb.TelemetryCleanupStatus | None = None
            self.last_cleanup_warning = ""

        def open(self, tunnel_name: str) -> eb.TelemetryResponse:
            open_entered.set()
            assert open_release.wait(timeout=3.0)
            return _make_tel_resp("session_opened", tunnel_name=tunnel_name)

        def poll(self) -> eb.TelemetryResponse:
            self.poll_calls += 1
            return _make_tel_resp("telemetry_ok")

        def close(self) -> None:
            self.close_calls += 1
            self.last_cleanup_status = eb.TelemetryCleanupStatus(True, "exited", "")

    fake4 = _SlowOpenSession()
    w4 = TelemetrySessionWorker(session_factory=lambda: fake4)  # type: ignore[arg-type,return-value]
    s4: list[TelemetryStopSummary] = []
    w4.session_stopped.connect(lambda sm: s4.append(sm))
    th4 = QThread()
    relay4 = _StartRelay(w4, "alpha")
    w4.moveToThread(th4)
    relay4.moveToThread(th4)
    w4.worker_finished.connect(th4.quit)
    th4.started.connect(relay4.execute)
    th4.start()
    try:
        assert open_entered.wait(timeout=2.0)
        w4.request_stop("disconnect")
        open_release.set()
        assert _pump_until(qapp, lambda: len(s4) == 1 and not th4.isRunning(), timeout_s=3.0)
        assert th4.wait(50)
        assert fake4.poll_calls == 0
        assert fake4.close_calls == 1
        assert s4[0].reason == "disconnect"
        assert s4[0].failed is False
    finally:
        open_release.set()
        if th4.isRunning():
            th4.quit()
            th4.wait(2000)
