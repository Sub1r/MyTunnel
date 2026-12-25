"""Dedicated Qt worker and display-safe models for live WireGuard telemetry.

Milestone 4, Step 3 isolates the persistent elevated `TelemetryBridgeSession`
and `ConnectionMonitor` inside a dedicated background `QThread` separate from
`WireGuardWorker` control operations:

- The worker owns its `TelemetryBridgeSession`, `ConnectionMonitor`, and
  single-shot `QTimer` on its worker thread.
- Raw `wg.exe` stdout (`latest_handshakes`, `transfer`) and peer public keys
  never leave the worker; only aggregated `TelemetryDisplayMetrics` values
  and sanitized status strings cross Qt signals.
- All cross-thread signals use explicit `Qt.ConnectionType.QueuedConnection`
  through a GUI-thread receiver (`TelemetrySignalDispatcher`).
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from PySide6.QtCore import QObject, Qt, QTimer, Signal, Slot

from core.connection_monitor import (
    ConnectionMonitor,
    TelemetryParseError,
    format_handshake_epoch,
)
from core.elevated_helper import sanitize_detail
from core.elevation_bridge import (
    BridgeError,
    BridgeProtocolError,
    BridgeTimeoutError,
    BridgeUnresolvedIoError,
    ElevationCancelledError,
    HelperIntegrityError,
    TelemetryBridgeSession,
    TelemetryCleanupStatus,
)
from models.connection import TransferStats

# Application-level handshake freshness heuristic (seconds).
# WireGuard typically rekeys every ~120s; a recent handshake indicates recent peer
# cryptographic contact only — it is NOT proof of Internet reachability.
HANDSHAKE_FRESHNESS_SECONDS = 180
DEFAULT_TELEMETRY_POLL_INTERVAL_MS = 2000
MIN_TELEMETRY_POLL_INTERVAL_MS = 1000
MAX_TELEMETRY_POLL_INTERVAL_MS = 30000

_AUTO_CLOSED_POLL_OUTCOMES = frozenset(
    {"session_rejected", "not_owned", "service_absent", "wg_missing"}
)


class MonitoringState(str, Enum):
    """Telemetry monitoring lifecycle states (distinct from VPN ConnectionState)."""

    MONITORING_STARTING = "Monitoring Starting"
    MONITORING_ACTIVE = "Monitoring Active"
    MONITORING_STOPPED = "Monitoring Stopped"
    MONITORING_FAILED = "Monitoring Failed"


@dataclass(frozen=True)
class TelemetryDisplayMetrics:
    """Aggregated, display-safe telemetry metrics emitted to the GUI thread.

    Security invariant: never contains peer public keys, per-peer entries,
    raw `wg.exe` output, private keys, or unfiltered helper responses.
    """

    tunnel_name: str
    stats: TransferStats
    latest_handshake_epoch: int
    handshake_recent: bool
    handshake_display: str
    refreshed_at_utc: str
    counter_reset_detected: bool = False
    baseline_reset_reason: str = ""


@dataclass(frozen=True)
class TelemetryStopSummary:
    """Sanitized completion summary emitted once when a telemetry worker stops."""

    tunnel_name: str
    reason: str  # user_stopped | disconnect | shutdown | error | session_ended
    helper_exit_confirmed: bool
    wait_state: str  # exited | no_child | timeout | wait_failed | skipped | error
    warning: str
    failed: bool
    detail: str


def clamp_poll_interval_ms(interval_ms: int) -> int:
    """Clamp telemetry polling interval to safe UI bounds."""
    return max(MIN_TELEMETRY_POLL_INTERVAL_MS, min(MAX_TELEMETRY_POLL_INTERVAL_MS, int(interval_ms)))


def evaluate_handshake_freshness(
    latest_epoch: int,
    *,
    now_epoch: float | None = None,
    threshold_seconds: int = HANDSHAKE_FRESHNESS_SECONDS,
) -> tuple[bool, str]:
    """Evaluate whether a validated handshake epoch is recent (heuristic only).

    Returns `(is_recent, display_text)`. Never proves Internet reachability.
    """
    if latest_epoch <= 0:
        return False, "No recent handshake"

    now_val = time.time() if now_epoch is None else float(now_epoch)
    if not math.isfinite(now_val):
        return False, f"No recent handshake (last: {format_handshake_epoch(latest_epoch)})"

    age = now_val - float(latest_epoch)
    formatted = format_handshake_epoch(latest_epoch)
    if age < 0:
        return False, f"No recent handshake (clock skew: {formatted})"
    if age <= float(threshold_seconds):
        return True, f"{formatted} ({int(age)}s ago)"
    return False, f"No recent handshake (last: {formatted}, {int(age)}s ago)"


def _format_utc_timestamp(epoch: float) -> str:
    try:
        if not math.isfinite(epoch):
            return "Unknown"
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, OverflowError, ValueError):
        return "Unknown"


class TelemetrySessionWorker(QObject):
    """Background-thread owner for one persistent elevated telemetry session.

    Lifecycle:
    - Move to a dedicated `QThread` before invoking `start_session(tunnel_name)`.
    - Uses a single-shot child `QTimer` rescheduled only after each poll finishes,
      making overlapping polls structurally impossible.
    - Call `request_stop(reason)` from the GUI thread to set the cancel flag and
      deliver a queued stop slot; never invoke `open()`, `poll()`, or `close()`
      on the GUI thread and never call `QThread.terminate()`.
    """

    monitoring_state_changed = Signal(str, str)  # (MonitoringState.value, sanitized_detail)
    metrics_updated = Signal(object)  # TelemetryDisplayMetrics
    poll_warning = Signal(str)  # sanitized transient warning (baseline preserved)
    session_stopped = Signal(object)  # TelemetryStopSummary
    worker_finished = Signal()

    def __init__(
        self,
        *,
        session_factory: Callable[[], TelemetryBridgeSession] | None = None,
        monitor_factory: Callable[[], ConnectionMonitor] | None = None,
        poll_interval_ms: int = DEFAULT_TELEMETRY_POLL_INTERVAL_MS,
        wall_clock_fn: Callable[[], float] | None = None,
        freshness_seconds: int = HANDSHAKE_FRESHNESS_SECONDS,
    ) -> None:
        super().__init__()
        self._session_factory: Callable[[], TelemetryBridgeSession] = (
            session_factory if session_factory is not None else TelemetryBridgeSession
        )
        self._monitor_factory: Callable[[], ConnectionMonitor] = (
            monitor_factory if monitor_factory is not None else ConnectionMonitor
        )
        self._poll_interval_ms: int = clamp_poll_interval_ms(poll_interval_ms)
        self._wall_clock_fn: Callable[[], float] = (
            wall_clock_fn if wall_clock_fn is not None else time.time
        )
        self._freshness_seconds: int = max(1, int(freshness_seconds))

        # Thread-safe stop flag read by worker thread between blocking IPC calls.
        self._stop_lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._requested_stop_reason = "user_stopped"

        # Worker-thread-only state.
        self._session: TelemetryBridgeSession | None = None
        self._monitor: ConnectionMonitor | None = None
        self._timer: QTimer | None = None
        self._tunnel_name = ""
        self._active = False
        self._polling = False
        self._closing = False
        self._finished_emitted = False

    def request_stop(self, reason: str = "user_stopped") -> None:
        """Thread-safe cancellation hint called from the GUI thread."""
        clean_reason = reason if reason in ("user_stopped", "disconnect", "shutdown") else "user_stopped"
        with self._stop_lock:
            if not self._cancel_event.is_set():
                self._requested_stop_reason = clean_reason
                self._cancel_event.set()

    def _get_stop_reason(self, default: str = "user_stopped") -> str:
        with self._stop_lock:
            return self._requested_stop_reason or default

    @Slot(str)
    def on_stop_requested(self, reason: str) -> None:
        """Queued slot executed on the worker thread to stop polling and close cleanly."""
        self.request_stop(reason)
        if self._finished_emitted or self._closing:
            return
        if self._polling:
            # In-flight poll checks _cancel_event immediately upon returning.
            self._stop_timer()
            return
        if self._session is None and not self._active:
            self._close_and_finish(
                reason=self._get_stop_reason(reason),
                failed=False,
                detail="Monitoring stopped before session opened.",
            )
            return
        self._close_and_finish(
            reason=self._get_stop_reason(reason),
            failed=False,
            detail="Live monitoring stopped (WireGuard tunnel left active).",
        )

    @Slot(int)
    def on_poll_interval_changed(self, interval_ms: int) -> None:
        """Update single-shot polling interval safely on the worker thread."""
        self._poll_interval_ms = clamp_poll_interval_ms(interval_ms)
        if self._timer is not None and self._active and not self._polling and not self._cancel_event.is_set():
            self._timer.setInterval(self._poll_interval_ms)

    def start_session(self, tunnel_name: str) -> None:
        """Open one persistent telemetry session and start non-overlapping polling."""
        if self._finished_emitted or self._active or self._closing:
            return
        self._tunnel_name = sanitize_detail(str(tunnel_name or "")).strip()
        if not self._tunnel_name:
            self._close_and_finish(
                reason="error",
                failed=True,
                detail="Cannot start telemetry monitoring without a valid active tunnel name.",
            )
            return

        if self._cancel_event.is_set():
            self._close_and_finish(
                reason=self._get_stop_reason(),
                failed=False,
                detail="Monitoring cancelled before elevation started.",
            )
            return

        self.monitoring_state_changed.emit(
            MonitoringState.MONITORING_STARTING.value,
            sanitize_detail(
                f"Authorizing read-only telemetry helper for '{self._tunnel_name}'…"
            ),
        )

        try:
            self._monitor = self._monitor_factory()
            self._session = self._session_factory()
            resp = self._session.open(self._tunnel_name)
        except ElevationCancelledError:
            self._close_and_finish(
                reason="error",
                failed=True,
                detail="Telemetry elevation was cancelled by the user (WireGuard tunnel left active).",
                already_torn_down=True,
            )
            return
        except HelperIntegrityError as exc:
            self._close_and_finish(
                reason="error",
                failed=True,
                detail=sanitize_detail(f"Protected telemetry helper validation failed: {exc}"),
                already_torn_down=True,
            )
            return
        except (BridgeTimeoutError, BridgeProtocolError, BridgeUnresolvedIoError, BridgeError) as exc:
            self._close_and_finish(
                reason="error",
                failed=True,
                detail=sanitize_detail(f"Telemetry session failed to open: {exc}"),
                already_torn_down=True,
            )
            return
        except Exception as exc:
            self._close_and_finish(
                reason="error",
                failed=True,
                detail=sanitize_detail(
                    f"Unexpected error opening telemetry session ({type(exc).__name__})."
                ),
                already_torn_down=True,
            )
            return

        if self._cancel_event.is_set():
            self._close_and_finish(
                reason=self._get_stop_reason(),
                failed=False,
                detail="Monitoring stopped immediately after session open.",
            )
            return

        if resp.outcome != "session_opened" or not resp.success:
            msg = sanitize_detail(
                resp.detail or f"Telemetry session rejected ({resp.outcome})."
            )
            self._close_and_finish(
                reason="session_ended",
                failed=True,
                detail=msg,
                already_torn_down=True,
            )
            return

        self._active = True
        self._ensure_timer()
        self.monitoring_state_changed.emit(
            MonitoringState.MONITORING_ACTIVE.value,
            sanitize_detail(
                f"Live read-only telemetry active for '{self._tunnel_name}' "
                f"(polling every {self._poll_interval_ms / 1000.0:.1f}s)."
            ),
        )
        # Perform immediate initial sample; next sample is scheduled only after it returns.
        self._poll_once()

    def _ensure_timer(self) -> None:
        if self._timer is None:
            self._timer = QTimer(self)
            self._timer.setSingleShot(True)
            self._timer.timeout.connect(self._on_poll_timer)

    def _stop_timer(self) -> None:
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass

    def _schedule_next_poll(self) -> None:
        if (
            self._timer is not None
            and self._active
            and not self._closing
            and not self._finished_emitted
            and not self._cancel_event.is_set()
        ):
            self._timer.start(self._poll_interval_ms)

    @Slot()
    def _on_poll_timer(self) -> None:
        self._poll_once()

    def _poll_once(self) -> None:
        if (
            not self._active
            or self._polling
            or self._closing
            or self._finished_emitted
            or self._session is None
            or self._monitor is None
        ):
            return
        if self._cancel_event.is_set():
            self._close_and_finish(
                reason=self._get_stop_reason(),
                failed=False,
                detail="Live monitoring stopped (WireGuard tunnel left active).",
            )
            return

        self._polling = True
        should_reschedule = False
        try:
            try:
                resp = self._session.poll()
            except (BridgeTimeoutError, BridgeProtocolError, BridgeUnresolvedIoError, BridgeError) as exc:
                self._close_and_finish(
                    reason="error",
                    failed=True,
                    detail=sanitize_detail(f"Telemetry polling failed: {exc}"),
                    already_torn_down=True,
                )
                return
            except Exception as exc:
                self._close_and_finish(
                    reason="error",
                    failed=True,
                    detail=sanitize_detail(
                        f"Unexpected telemetry polling error ({type(exc).__name__})."
                    ),
                    already_torn_down=True,
                )
                return

            if self._cancel_event.is_set():
                self._close_and_finish(
                    reason=self._get_stop_reason(),
                    failed=False,
                    detail="Live monitoring stopped (WireGuard tunnel left active).",
                    already_torn_down=(resp.outcome in _AUTO_CLOSED_POLL_OUTCOMES),
                )
                return

            if resp.outcome in _AUTO_CLOSED_POLL_OUTCOMES:
                detail = sanitize_detail(
                    resp.detail or f"Telemetry session ended ({resp.outcome})."
                )
                self._close_and_finish(
                    reason="session_ended",
                    failed=True,
                    detail=detail,
                    already_torn_down=True,
                )
                return

            if resp.outcome != "telemetry_ok" or not resp.success:
                detail = sanitize_detail(
                    resp.detail or f"Telemetry command failed ({resp.outcome})."
                )
                self._close_and_finish(
                    reason="error",
                    failed=True,
                    detail=detail,
                )
                return

            # Parse raw outputs strictly inside worker; peer keys never cross signals.
            try:
                snap = self._monitor.record_telemetry(
                    self._tunnel_name,
                    resp.latest_handshakes,
                    resp.transfer,
                )
            except TelemetryParseError as exc:
                # TelemetryParseError leaves ConnectionMonitor's previous baseline intact.
                self.poll_warning.emit(
                    sanitize_detail(
                        f"Malformed telemetry ignored (previous baseline preserved): {exc}"
                    )
                )
                should_reschedule = True
                return
            except Exception as exc:
                self.poll_warning.emit(
                    sanitize_detail(
                        f"Telemetry parse failed ({type(exc).__name__}); previous baseline preserved."
                    )
                )
                should_reschedule = True
                return

            now_epoch = self._wall_clock_fn()
            is_recent, hs_display = evaluate_handshake_freshness(
                snap.latest_handshake_epoch,
                now_epoch=now_epoch,
                threshold_seconds=self._freshness_seconds,
            )
            display_stats = TransferStats(
                rx_bytes=snap.total_rx_bytes,
                tx_bytes=snap.total_tx_bytes,
                rx_rate_bps=snap.stats.rx_rate_bps,
                tx_rate_bps=snap.stats.tx_rate_bps,
                latest_handshake=hs_display,
            )
            metrics = TelemetryDisplayMetrics(
                tunnel_name=self._tunnel_name,
                stats=display_stats,
                latest_handshake_epoch=snap.latest_handshake_epoch,
                handshake_recent=is_recent,
                handshake_display=hs_display,
                refreshed_at_utc=_format_utc_timestamp(now_epoch),
                counter_reset_detected=snap.counter_reset_detected,
                baseline_reset_reason=snap.baseline_reset_reason,
            )
            self.metrics_updated.emit(metrics)
            should_reschedule = True
        finally:
            self._polling = False
            if should_reschedule:
                self._schedule_next_poll()

    def _close_and_finish(
        self,
        *,
        reason: str,
        failed: bool,
        detail: str,
        already_torn_down: bool = False,
    ) -> None:
        if self._finished_emitted or self._closing:
            return
        self._closing = True
        self._active = False
        self._stop_timer()

        helper_exit_confirmed = True
        wait_state = "no_child"
        warning = ""
        session = self._session

        if session is not None:
            if not already_torn_down:
                try:
                    session.close()
                except Exception as exc:
                    helper_exit_confirmed = False
                    wait_state = "error"
                    warning = sanitize_detail(
                        f"Error closing telemetry session ({type(exc).__name__}); "
                        "helper termination not confirmed (WireGuard tunnel left untouched)."
                    )
            status = getattr(session, "last_cleanup_status", None)
            extra_warn = str(getattr(session, "last_cleanup_warning", "") or "")
            if isinstance(status, TelemetryCleanupStatus):
                helper_exit_confirmed = bool(status.helper_exit_confirmed)
                wait_state = status.wait_state
                if status.warning:
                    warning = sanitize_detail(status.warning)
                elif not helper_exit_confirmed and not warning:
                    warning = (
                        "Telemetry helper exit was not confirmed "
                        "(WireGuard tunnel left untouched)."
                    )
            elif extra_warn:
                helper_exit_confirmed = False
                wait_state = "error"
                warning = sanitize_detail(extra_warn)

        self._session = None
        self._monitor = None

        clean_detail = sanitize_detail(detail)
        if not helper_exit_confirmed and warning:
            state_detail = sanitize_detail(f"{clean_detail} Warning: {warning}")
        else:
            state_detail = clean_detail

        target_state = (
            MonitoringState.MONITORING_FAILED
            if failed
            else MonitoringState.MONITORING_STOPPED
        )
        summary = TelemetryStopSummary(
            tunnel_name=self._tunnel_name,
            reason=reason,
            helper_exit_confirmed=helper_exit_confirmed,
            wait_state=wait_state,
            warning=warning,
            failed=failed,
            detail=state_detail,
        )

        self._finished_emitted = True
        self.monitoring_state_changed.emit(target_state.value, state_detail)
        self.session_stopped.emit(summary)
        self.worker_finished.emit()


class TelemetrySignalDispatcher(QObject):
    """GUI-thread receiver forwarding telemetry worker signals by explicit job ID.

    Always owned by the GUI thread so queued signals execute safely on the GUI
    event loop even if the worker QObject is deleted on its owning thread first.
    Do not subclass and override these `@Slot` methods.
    """

    stop_requested = Signal(str)
    poll_interval_changed = Signal(int)

    def __init__(self, dashboard: object, job_id: int) -> None:
        super().__init__(dashboard if isinstance(dashboard, QObject) else None)
        self._dashboard = dashboard
        self._job_id = job_id

    @Slot(str, str)
    def on_monitoring_state_changed(self, state_value: str, detail: str) -> None:
        self._dashboard._handle_telemetry_state_changed(self._job_id, state_value, detail)  # type: ignore[attr-defined]

    @Slot(object)
    def on_metrics_updated(self, metrics: object) -> None:
        self._dashboard._handle_telemetry_metrics_updated(self._job_id, metrics)  # type: ignore[attr-defined]

    @Slot(str)
    def on_poll_warning(self, warning: str) -> None:
        self._dashboard._handle_telemetry_poll_warning(self._job_id, warning)  # type: ignore[attr-defined]

    @Slot(object)
    def on_session_stopped(self, summary: object) -> None:
        self._dashboard._handle_telemetry_session_stopped(self._job_id, summary)  # type: ignore[attr-defined]
