"""Pure WireGuard telemetry parsing and transfer-rate calculation engine.

Milestone 4, Step 1 provides independently testable parsing for:
- `wg.exe show <tunnel-name> latest-handshakes` (`PUBLIC_KEY<TAB>UNIX_TIMESTAMP`)
- `wg.exe show <tunnel-name> transfer` (`PUBLIC_KEY<TAB>RX_BYTES<TAB>TX_BYTES`)

Security and architecture boundaries:
- Never executes `wg.exe` or any subprocess.
- Never parses `wg show ... dump`, `showconf`, private keys, or preshared keys.
- Never includes peer public keys in user-facing diagnostics or error messages.
- Never decides connection states (such as `Handshake Established`).
- Independent of PySide6 and dashboard widgets.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from models.connection import TransferStats

UINT64_MAX = (1 << 64) - 1
_CANONICAL_WG_KEY_LEN = 44
_ASCII_DECIMAL_RE = re.compile(r"^[0-9]+$")


class TelemetryParseError(ValueError):
    """Raised when WireGuard telemetry output is malformed, incomplete, or inconsistent.

    Security note: Error messages intentionally omit peer public keys and raw input lines.
    """


@dataclass(frozen=True)
class PeerTelemetry:
    """Validated per-peer telemetry combined from handshakes and transfer outputs."""

    public_key: str
    latest_handshake_epoch: int
    rx_bytes: int
    tx_bytes: int


@dataclass(frozen=True)
class TunnelTelemetrySnapshot:
    """Aggregated telemetry evidence and computed rates for a single tunnel poll."""

    tunnel_name: str
    peers: tuple[PeerTelemetry, ...]
    total_rx_bytes: int
    total_tx_bytes: int
    latest_handshake_epoch: int
    stats: TransferStats
    sampled_monotonic: float
    counter_reset_detected: bool = False
    baseline_reset_reason: str = ""


def validate_canonical_wg_public_key(raw_key: str) -> str:
    """Validate a WireGuard peer public key as canonical 44-char base64 for 32 bytes.

    Canonical checking re-encodes the decoded 32 bytes and requires exact equality,
    rejecting non-zero unused padding bits, whitespace, and non-ASCII characters.
    """
    if (
        not isinstance(raw_key, str)
        or len(raw_key) != _CANONICAL_WG_KEY_LEN
        or not raw_key.isascii()
        or not raw_key.endswith("=")
    ):
        raise TelemetryParseError("Invalid WireGuard peer public key format.")
    try:
        decoded = base64.b64decode(raw_key.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise TelemetryParseError("Invalid WireGuard peer public key base64 encoding.") from exc
    if len(decoded) != 32:
        raise TelemetryParseError("WireGuard peer public key must decode to exactly 32 bytes.")
    if base64.b64encode(decoded).decode("ascii") != raw_key:
        raise TelemetryParseError("WireGuard peer public key is not canonical base64.")
    return raw_key


def _parse_uint64(raw_value: str, *, field_name: str, line_num: int) -> int:
    """Parse an unsigned 64-bit ASCII decimal integer strictly."""
    if (
        not isinstance(raw_value, str)
        or not raw_value
        or len(raw_value) > 64
        or _ASCII_DECIMAL_RE.fullmatch(raw_value) is None
    ):
        raise TelemetryParseError(
            f"Invalid {field_name} on line {line_num}: expected non-negative decimal integer."
        )
    significant = raw_value.lstrip("0") or "0"
    if len(significant) > 20:
        raise TelemetryParseError(
            f"Invalid {field_name} on line {line_num}: exceeds unsigned 64-bit maximum."
        )
    value = int(significant)
    if value < 0 or value > UINT64_MAX:
        raise TelemetryParseError(
            f"Invalid {field_name} on line {line_num}: exceeds unsigned 64-bit maximum."
        )
    return value


def _split_trimmed_edge_lines(output: str, *, source_name: str) -> list[tuple[int, str]]:
    """Split output into 1-based lines, ignoring blank lines only at start or end."""
    if not isinstance(output, str):
        raise TelemetryParseError(f"{source_name} output must be text.")
    raw_lines = output.splitlines()
    start = 0
    end = len(raw_lines)
    while start < end and raw_lines[start].strip() == "":
        start += 1
    while end > start and raw_lines[end - 1].strip() == "":
        end -= 1
    if start == end:
        raise TelemetryParseError(f"{source_name} output is empty.")
    result: list[tuple[int, str]] = []
    for idx in range(start, end):
        line = raw_lines[idx]
        if line.strip() == "":
            raise TelemetryParseError(
                f"Unexpected blank line in {source_name} output on line {idx + 1}."
            )
        result.append((idx + 1, line))
    return result


def format_handshake_epoch(latest_epoch: int) -> str:
    """Format a validated handshake Unix epoch into safe user-facing display text."""
    if latest_epoch <= 0:
        return "No handshake recorded"
    try:
        dt = datetime.fromtimestamp(latest_epoch, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, OverflowError, ValueError):
        return f"Handshake recorded (epoch {latest_epoch})"


def parse_latest_handshakes(output: str) -> dict[str, int]:
    """Parse `wg show <tunnel> latest-handshakes` output strictly.

    Expected row format: `PUBLIC_KEY<TAB>UNIX_TIMESTAMP`.
    Timestamp `0` indicates no handshake has been recorded for that peer.
    """
    handshakes: dict[str, int] = {}
    for line_num, line in _split_trimmed_edge_lines(output, source_name="latest-handshakes"):
        parts = line.split("\t")
        if len(parts) != 2:
            raise TelemetryParseError(
                f"Malformed latest-handshakes row on line {line_num}: expected 2 tab-separated columns."
            )
        key = validate_canonical_wg_public_key(parts[0])
        if key in handshakes:
            raise TelemetryParseError(
                f"Duplicate peer entry in latest-handshakes output on line {line_num}."
            )
        handshakes[key] = _parse_uint64(parts[1], field_name="handshake timestamp", line_num=line_num)
    return handshakes


def parse_transfer(output: str) -> dict[str, tuple[int, int]]:
    """Parse `wg show <tunnel> transfer` output strictly.

    Expected row format: `PUBLIC_KEY<TAB>RX_BYTES<TAB>TX_BYTES`.
    """
    transfers: dict[str, tuple[int, int]] = {}
    for line_num, line in _split_trimmed_edge_lines(output, source_name="transfer"):
        parts = line.split("\t")
        if len(parts) != 3:
            raise TelemetryParseError(
                f"Malformed transfer row on line {line_num}: expected 3 tab-separated columns."
            )
        key = validate_canonical_wg_public_key(parts[0])
        if key in transfers:
            raise TelemetryParseError(
                f"Duplicate peer entry in transfer output on line {line_num}."
            )
        rx_bytes = _parse_uint64(parts[1], field_name="RX byte counter", line_num=line_num)
        tx_bytes = _parse_uint64(parts[2], field_name="TX byte counter", line_num=line_num)
        transfers[key] = (rx_bytes, tx_bytes)
    return transfers


def parse_wireguard_telemetry(
    latest_handshakes_output: str,
    transfer_output: str,
) -> tuple[tuple[PeerTelemetry, ...], int, int, int]:
    """Parse and cross-check both WireGuard telemetry outputs.

    Returns `(peers, total_rx_bytes, total_tx_bytes, latest_handshake_epoch)`.
    Requires both outputs to contain the exact same set of peer public keys.
    """
    handshakes = parse_latest_handshakes(latest_handshakes_output)
    transfers = parse_transfer(transfer_output)
    if set(handshakes.keys()) != set(transfers.keys()):
        raise TelemetryParseError(
            "Peer sets do not match between latest-handshakes and transfer outputs."
        )

    peers: list[PeerTelemetry] = []
    total_rx = 0
    total_tx = 0
    latest_epoch = 0

    for key in sorted(handshakes.keys()):
        ts = handshakes[key]
        rx, tx = transfers[key]
        peers.append(
            PeerTelemetry(
                public_key=key,
                latest_handshake_epoch=ts,
                rx_bytes=rx,
                tx_bytes=tx,
            )
        )
        total_rx += rx
        total_tx += tx
        if ts > latest_epoch:
            latest_epoch = ts

    return tuple(peers), total_rx, total_tx, latest_epoch


class ConnectionMonitor:
    """Computes validated WireGuard transfer stats and rates from raw telemetry text.

    In Milestone 4 Step 1, telemetry is supplied directly via `record_telemetry()`;
    live `wg.exe` execution is intentionally deferred to a later step.
    """

    def __init__(self, *, clock_fn: Callable[[], float] | None = None) -> None:
        self._clock_fn: Callable[[], float] = clock_fn if clock_fn is not None else time.monotonic
        self._baseline_tunnel: str | None = None
        self._baseline_monotonic: float | None = None
        self._baseline_rx_bytes: int | None = None
        self._baseline_tx_bytes: int | None = None

    def reset_baseline(self) -> None:
        """Clear stored counter baseline so the next sample reports zero rates."""
        self._baseline_tunnel = None
        self._baseline_monotonic = None
        self._baseline_rx_bytes = None
        self._baseline_tx_bytes = None

    def record_telemetry(
        self,
        tunnel_name: str,
        latest_handshakes_output: str,
        transfer_output: str,
    ) -> TunnelTelemetrySnapshot:
        """Parse telemetry outputs and calculate RX/TX rates using `time.monotonic()`.

        Malformed telemetry raises `TelemetryParseError` without mutating the prior baseline.
        """
        if not isinstance(tunnel_name, str) or not tunnel_name.strip():
            raise ValueError("tunnel_name must be a non-empty string.")
        tunnel = tunnel_name.strip()

        peers, total_rx, total_tx, latest_epoch = parse_wireguard_telemetry(
            latest_handshakes_output,
            transfer_output,
        )

        raw_now = self._clock_fn()
        now_valid = (
            isinstance(raw_now, (int, float))
            and not isinstance(raw_now, bool)
            and math.isfinite(float(raw_now))
        )
        now = float(raw_now) if now_valid else float("nan")

        rx_rate = 0.0
        tx_rate = 0.0
        counter_reset = False
        reason = ""

        if not now_valid:
            reason = "invalid_elapsed"
        elif self._baseline_tunnel is None or self._baseline_monotonic is None:
            reason = "initial"
        elif self._baseline_tunnel != tunnel:
            reason = "tunnel_changed"
        else:
            elapsed = now - self._baseline_monotonic
            if not math.isfinite(elapsed) or elapsed <= 0.0:
                reason = "invalid_elapsed"
            elif (
                self._baseline_rx_bytes is None
                or self._baseline_tx_bytes is None
                or total_rx < self._baseline_rx_bytes
                or total_tx < self._baseline_tx_bytes
            ):
                counter_reset = True
                reason = "counter_reset"
            else:
                rx_rate = (total_rx - self._baseline_rx_bytes) / elapsed
                tx_rate = (total_tx - self._baseline_tx_bytes) / elapsed

        if now_valid:
            self._baseline_tunnel = tunnel
            self._baseline_monotonic = now
            self._baseline_rx_bytes = total_rx
            self._baseline_tx_bytes = total_tx

        stats = TransferStats(
            rx_bytes=total_rx,
            tx_bytes=total_tx,
            rx_rate_bps=rx_rate,
            tx_rate_bps=tx_rate,
            latest_handshake=format_handshake_epoch(latest_epoch),
        )
        return TunnelTelemetrySnapshot(
            tunnel_name=tunnel,
            peers=peers,
            total_rx_bytes=total_rx,
            total_tx_bytes=total_tx,
            latest_handshake_epoch=latest_epoch,
            stats=stats,
            sampled_monotonic=now,
            counter_reset_detected=counter_reset,
            baseline_reset_reason=reason,
        )

    def read_transfer_stats(self, tunnel_name: str) -> TransferStats:
        """Query `wg.exe` counters (deferred beyond Milestone 4 Step 1)."""
        raise NotImplementedError(
            "Live wg.exe telemetry polling is not implemented in Milestone 4 Step 1."
        )
