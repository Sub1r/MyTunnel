"""Milestone 2 tests for domain models, formatting helpers, and PySide6 dashboard integration."""

from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from core.config_manager import ConfigManager
from core.connection_monitor import (
    UINT64_MAX,
    ConnectionMonitor,
    TelemetryParseError,
    format_handshake_epoch,
    parse_latest_handshakes,
    parse_transfer,
    parse_wireguard_telemetry,
    validate_canonical_wg_public_key,
)
from core.wireguard_manager import WireGuardInstallation, WireGuardManager
from models.connection import (
    AppSettings,
    ConnectionState,
    DashboardSnapshot,
    HelperOperationResult,
    HelperOutcome,
    format_bytes,
    format_duration,
    format_rate,
)
from ui.dashboard import build_dev_preview_snapshot, build_live_snapshot
from ui.main_window import MainWindow


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class _StubWireGuardManager(WireGuardManager):
    def __init__(self, installation: WireGuardInstallation) -> None:
        super().__init__()
        self._installation = installation

    def detect_installation(self) -> WireGuardInstallation:
        return self._installation


def _make_sample_conf() -> tuple[str, str]:
    priv = base64.b64encode(b"\x11" * 32).decode("ascii")
    pub = base64.b64encode(b"\x22" * 32).decode("ascii")
    conf = f"""[Interface]
PrivateKey = {priv}
Address = 10.9.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = {pub}
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"""
    return conf, priv


def test_formatting_helpers() -> None:
    assert format_bytes(0) == "0 B"
    assert format_bytes(512) == "512 B"
    assert format_bytes(1536) == "1.50 KB"
    assert format_bytes(10 * 1024 * 1024) == "10.00 MB"

    assert format_rate(0) == "0 B/s"
    assert format_rate(2048.0) == "2.0 KB/s"

    assert format_duration(0) == "00:00:00"
    assert format_duration(3661) == "01:01:01"


def test_live_snapshot_reflects_missing_wireguard_honestly(tmp_path: Path) -> None:
    missing = WireGuardInstallation(
        installed=False,
        version="Not installed",
        is_admin=False,
        permission_status="Standard user",
        detail="WireGuard not found.",
    )
    snap = build_live_snapshot(missing, profiles=[], selected_profile_name=None, vault_dir=tmp_path)
    assert snap.state == ConnectionState.WIREGUARD_MISSING
    assert snap.wireguard_installed is False
    assert snap.wireguard_version == "Not installed"
    assert snap.is_dev_preview is False


def test_dev_preview_snapshot_is_clearly_labelled() -> None:
    snap = build_dev_preview_snapshot()
    assert snap.is_dev_preview is True
    assert "DEVELOPMENT PREVIEW" in snap.status_detail
    assert snap.active_profile is not None
    assert "SAMPLE" in snap.active_profile.name


def test_dashboard_shows_real_detection_and_profile_import_without_faking_connection(
    qapp: QApplication, tmp_path: Path
) -> None:
    installed = WireGuardInstallation(
        installed=True,
        install_dir=Path(r"C:\Program Files\WireGuard"),
        wireguard_exe=Path(r"C:\Program Files\WireGuard\wireguard.exe"),
        wg_exe=Path(r"C:\Program Files\WireGuard\wg.exe"),
        version="0.5.3",
        is_admin=False,
        permission_status="Standard user (UAC needed in M3)",
        detection_source="Registry (Uninstall)",
        detail="Detected official WireGuard (0.5.3).",
    )
    wg_mgr = _StubWireGuardManager(installed)
    cfg_mgr = ConfigManager(
        vault_dir=tmp_path / "vault",
        protect_fn=lambda b: b"DPAPI:" + b,
        unprotect_fn=lambda b: b[6:],
    )

    conf_text, priv_key = _make_sample_conf()
    conf_file = tmp_path / "ubuntu-home.conf"
    conf_file.write_text(conf_text, encoding="utf-8")

    window = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=wg_mgr,
        config_manager=cfg_mgr,
    )
    try:
        dash = window.dashboard
        assert dash.dev_banner.isHidden() is True
        assert dash.status_badge.text() == "Disconnected"
        assert dash.row_wg_installed.value_label.text() == "Installed"
        assert dash.row_wg_version.value_label.text() == "0.5.3"
        assert "Program Files\\WireGuard" in dash.row_wg_path.value_label.text()

        # Import configuration file and ensure Overview & Profiles update cleanly
        imported = dash.import_config_file(conf_file, overwrite=False)
        assert imported is not None
        assert imported.name == "ubuntu-home"

        # Importing a profile must NEVER claim the VPN is connected
        assert dash.status_badge.text() == "Disconnected"
        assert dash.row_profile_name.value_label.text() == "ubuntu-home"
        assert dash.row_endpoint.value_label.text() == "198.51.100.10:51820"
        assert dash.row_tunnel_ip.value_label.text() == "10.9.0.2/32"
        assert dash.row_dns.value_label.text() == "1.1.1.1"
        assert dash.row_keepalive.value_label.text() == "25s"

        # Private key must never appear in UI labels or diagnostic logs
        assert priv_key not in dash.log_viewer.toPlainText()
        assert priv_key not in dash.row_pubkey.value_label.text()
        assert priv_key not in dash.detail_private_key.value_label.text()

        # Remove profile cleanly (skipping modal prompt in unit test)
        assert dash.remove_selected_profile(skip_confirmation=True) is True
        assert dash.row_profile_name.value_label.text() == "--"
        assert cfg_mgr.list_profiles() == []
    finally:
        window.close()


def test_dashboard_missing_wireguard_and_dev_preview_toggle(
    qapp: QApplication, tmp_path: Path
) -> None:
    missing = WireGuardInstallation(
        installed=False,
        version="Not installed",
        is_admin=False,
        permission_status="Standard user",
        detail="Official WireGuard not found.",
    )
    window = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_StubWireGuardManager(missing),
        config_manager=ConfigManager(vault_dir=tmp_path / "vault"),
    )
    try:
        dash = window.dashboard
        assert dash.status_badge.text() == "WireGuard Missing"
        assert dash.row_wg_installed.value_label.text() == "Not Installed"
        assert dash.row_wg_version.value_label.text() == "Not installed"

        # Toggle Dev Preview on and back off
        dash.dev_preview_cb.setChecked(True)
        assert dash.dev_banner.isHidden() is False
        assert "SAMPLE" in dash.status_badge.text()

        dash.dev_preview_cb.setChecked(False)
        assert dash.dev_banner.isHidden() is True
        assert dash.status_badge.text() == "WireGuard Missing"
    finally:
        window.close()


def test_dashboard_multi_profile_selection_and_removal(
    qapp: QApplication, tmp_path: Path
) -> None:
    installed = WireGuardInstallation(
        installed=True,
        install_dir=Path(r"C:\Program Files\WireGuard"),
        wireguard_exe=Path(r"C:\Program Files\WireGuard\wireguard.exe"),
        wg_exe=Path(r"C:\Program Files\WireGuard\wg.exe"),
        version="0.5.3",
        is_admin=False,
        permission_status="Standard user",
        detection_source="Registry",
        detail="Installed.",
    )
    cfg_mgr = ConfigManager(
        vault_dir=tmp_path / "vault",
        protect_fn=lambda b: b"DPAPI:" + b,
        unprotect_fn=lambda b: b[6:],
    )

    priv_a = base64.b64encode(b"\x33" * 32).decode("ascii")
    pub_a = base64.b64encode(b"\x44" * 32).decode("ascii")
    conf_a = tmp_path / "alpha.conf"
    conf_a.write_text(
        f"[Interface]\nPrivateKey = {priv_a}\nAddress = 10.10.0.2/32\nDNS = 1.1.1.1\n"
        f"[Peer]\nPublicKey = {pub_a}\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n",
        encoding="utf-8",
    )

    priv_b = base64.b64encode(b"\x55" * 32).decode("ascii")
    pub_b = base64.b64encode(b"\x66" * 32).decode("ascii")
    conf_b = tmp_path / "beta.conf"
    conf_b.write_text(
        f"[Interface]\nPrivateKey = {priv_b}\nAddress = 10.20.0.2/32\nDNS = 9.9.9.9\n"
        f"[Peer]\nPublicKey = {pub_b}\nEndpoint = 198.51.100.2:51820\nAllowedIPs = 10.20.0.0/24\n",
        encoding="utf-8",
    )

    window = MainWindow(
        settings=AppSettings(development_preview_mode=False),
        wireguard_manager=_StubWireGuardManager(installed),
        config_manager=cfg_mgr,
    )
    try:
        dash = window.dashboard
        dash.import_config_file(conf_a, overwrite=False)
        dash.import_config_file(conf_b, overwrite=False)

        assert dash.profile_list.count() == 2
        assert dash.overview_profile_combo.count() == 2

        # Select alpha via Overview combo box
        dash.overview_profile_combo.setCurrentIndex(0)
        assert dash.row_profile_name.value_label.text() == "alpha"
        assert dash.row_endpoint.value_label.text() == "198.51.100.1:51820"
        assert dash.detail_dns.value_label.text() == "1.1.1.1"

        # Switch to beta via Profiles QListWidget
        dash.profile_list.setCurrentRow(1)
        assert dash.row_profile_name.value_label.text() == "beta"
        assert dash.row_endpoint.value_label.text() == "198.51.100.2:51820"
        assert dash.detail_dns.value_label.text() == "9.9.9.9"
        assert dash.overview_profile_combo.currentText() == "beta"

        # Remove beta; alpha should remain selected and active
        assert dash.remove_selected_profile(skip_confirmation=True) is True
        assert dash.profile_list.count() == 1
        assert dash.row_profile_name.value_label.text() == "alpha"
        assert [p.name for p in cfg_mgr.list_profiles()] == ["alpha"]
    finally:
        window.close()


def test_step1_connection_states_and_helper_result_models() -> None:
    assert ConnectionState.DISCONNECTED.value == "Disconnected"
    assert ConnectionState.CONNECTING.value == "Connecting"
    assert ConnectionState.TUNNEL_ACTIVE.value == "Tunnel Active"
    assert ConnectionState.HANDSHAKE_ESTABLISHED.value == "Handshake Established"
    assert ConnectionState.CONNECTION_FAILED.value == "Connection Failed"
    assert ConnectionState.WIREGUARD_MISSING.value == "WireGuard Missing"

    res = HelperOperationResult(
        outcome=HelperOutcome.SERVICE_REMOVE_FAILED,
        success=False,
        tunnel_name="home-vpn",
        service_state="RUNNING",
        adapter_present=True,
        runtime_file_retained=True,
        retained_path=r"C:\ProgramData\MyTunnel\runtime\home-vpn.conf.dpapi",
        exit_code=20,
        detail="Service did not stop within timeout.",
    )
    assert res.outcome == HelperOutcome.SERVICE_REMOVE_FAILED
    assert res.runtime_file_retained is True
    assert res.exit_code == 20

    snap = DashboardSnapshot(
        state=ConnectionState.TUNNEL_ACTIVE,
        active_tunnel_name="home-vpn",
        adapter_present=True,
        external_tunnels=("work-wg",),
        cleanup_warning=None,
    )
    assert snap.active_tunnel_name == "home-vpn"
    assert snap.adapter_present is True
    assert snap.external_tunnels == ("work-wg",)
    assert snap.cleanup_warning is None


def _wg_key(byte_val: int) -> str:
    return base64.b64encode(bytes([byte_val]) * 32).decode("ascii")


def _non_canonical_wg_key() -> str:
    canonical = _wg_key(0xFF)
    # 32 bytes = 256 bits; 43 base64 chars carry 258 bits, so setting the low bit
    # changes the 43rd char while still decoding to the same 32 bytes.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    idx = alphabet.index(canonical[42])
    flipped = alphabet[idx ^ 1]
    candidate = canonical[:42] + flipped + "="
    assert base64.b64decode(candidate.encode("ascii"), validate=True) == base64.b64decode(canonical.encode("ascii"), validate=True)
    assert candidate != canonical
    return candidate


class _FakeClock:
    def __init__(self, values: list[float]) -> None:
        self._values = list(values)
        self._idx = 0

    def __call__(self) -> float:
        val = self._values[self._idx]
        self._idx += 1
        return val


def test_telemetry_single_peer_and_multi_peer_aggregation_and_handshake() -> None:
    k1 = _wg_key(0x01)
    k2 = _wg_key(0x02)

    # Single peer with leading/trailing blank lines and CRLF endings
    hs_single = f"\r\n\r\n{k1}\t1700000100\r\n\r\n"
    tr_single = f"\n{k1}\t1024\t2048\n"
    peers, rx, tx, latest = parse_wireguard_telemetry(hs_single, tr_single)
    assert len(peers) == 1
    assert rx == 1024
    assert tx == 2048
    assert latest == 1700000100
    assert "2023-11-14 22:15:00 UTC" == format_handshake_epoch(latest)

    # Multiple peers: sum RX/TX and pick latest non-zero handshake
    hs_multi = f"{k1}\t1700000100\n{k2}\t1700000500\n"
    tr_multi = f"{k2}\t5000\t1000\n{k1}\t300\t700\n"
    peers_m, rx_m, tx_m, latest_m = parse_wireguard_telemetry(hs_multi, tr_multi)
    assert len(peers_m) == 2
    assert rx_m == 5300
    assert tx_m == 1700
    assert latest_m == 1700000500

    # Zero handshake means no handshake recorded
    hs_zero = f"{k1}\t0\n{k2}\t0\n"
    peers_z, rx_z, tx_z, latest_z = parse_wireguard_telemetry(hs_zero, tr_multi)
    assert len(peers_z) == 2
    assert rx_z == 5300
    assert tx_z == 1700
    assert latest_z == 0
    assert format_handshake_epoch(0) == "No handshake recorded"

    # Mixed zero and non-zero handshakes -> picks non-zero timestamp
    hs_mix = f"{k1}\t0\n{k2}\t1700000200\n"
    assert parse_wireguard_telemetry(hs_mix, tr_multi)[3] == 1700000200

    # Exact uint64 maximum accepted for counters and timestamp
    hs_max = f"{k1}\t{UINT64_MAX}\n"
    tr_max = f"{k1}\t{UINT64_MAX}\t{UINT64_MAX}\n"
    _pm, rx_max, tx_max, ts_max = parse_wireguard_telemetry(hs_max, tr_max)
    assert rx_max == UINT64_MAX
    assert tx_max == UINT64_MAX
    assert ts_max == UINT64_MAX
    assert f"epoch {UINT64_MAX}" in format_handshake_epoch(UINT64_MAX)


def test_telemetry_rate_calculation_reset_tunnel_change_and_invalid_elapsed() -> None:
    k1 = _wg_key(0x0A)
    clock = _FakeClock([10.0, 12.0, 16.0, 18.0, 20.0, 20.0, 19.0, float("nan"), 25.0])
    monitor = ConnectionMonitor(clock_fn=clock)

    # First sample: zero rates (no baseline)
    s1 = monitor.record_telemetry("home", f"{k1}\t1700000000\n", f"{k1}\t1000\t2000\n")
    assert s1.stats.rx_bytes == 1000
    assert s1.stats.tx_bytes == 2000
    assert s1.stats.rx_rate_bps == 0.0
    assert s1.stats.tx_rate_bps == 0.0
    assert s1.counter_reset_detected is False
    assert s1.baseline_reset_reason == "initial"
    assert k1 not in s1.stats.latest_handshake

    # Second sample (+2.0s): RX +500 -> 250 B/s, TX +1000 -> 500 B/s (exact direction check)
    s2 = monitor.record_telemetry("home", f"{k1}\t1700000005\n", f"{k1}\t1500\t3000\n")
    assert s2.stats.rx_rate_bps == pytest.approx(250.0)
    assert s2.stats.tx_rate_bps == pytest.approx(500.0)
    assert s2.counter_reset_detected is False
    assert s2.baseline_reset_reason == ""

    # Counter reset (RX decreased, TX increased): zero rates + baseline replaced
    s3 = monitor.record_telemetry("home", f"{k1}\t1700000010\n", f"{k1}\t100\t4000\n")
    assert s3.stats.rx_bytes == 100
    assert s3.stats.tx_bytes == 4000
    assert s3.stats.rx_rate_bps == 0.0
    assert s3.stats.tx_rate_bps == 0.0
    assert s3.counter_reset_detected is True
    assert s3.baseline_reset_reason == "counter_reset"

    # Next sample after reset uses new baseline (100/4000) -> +400/2s=200, +200/2s=100
    s4 = monitor.record_telemetry("home", f"{k1}\t1700000012\n", f"{k1}\t500\t4200\n")
    assert s4.stats.rx_rate_bps == pytest.approx(200.0)
    assert s4.stats.tx_rate_bps == pytest.approx(100.0)

    # Tunnel identity change resets baseline -> zero rates
    s5 = monitor.record_telemetry("work", f"{k1}\t1700000020\n", f"{k1}\t9000\t9000\n")
    assert s5.stats.rx_rate_bps == 0.0
    assert s5.stats.tx_rate_bps == 0.0
    assert s5.counter_reset_detected is False
    assert s5.baseline_reset_reason == "tunnel_changed"

    # Zero elapsed time -> zero rates safely
    s6 = monitor.record_telemetry("work", f"{k1}\t1700000020\n", f"{k1}\t9500\t9500\n")
    assert s6.stats.rx_rate_bps == 0.0
    assert s6.stats.tx_rate_bps == 0.0
    assert s6.baseline_reset_reason == "invalid_elapsed"

    # Negative elapsed time -> zero rates safely
    s7 = monitor.record_telemetry("work", f"{k1}\t1700000020\n", f"{k1}\t9600\t9600\n")
    assert s7.stats.rx_rate_bps == 0.0
    assert s7.stats.tx_rate_bps == 0.0
    assert s7.baseline_reset_reason == "invalid_elapsed"

    # NaN clock sample -> zero rates safely AND preserves valid prior baseline (19.0, 9600, 9600)
    s8 = monitor.record_telemetry("work", f"{k1}\t1700000020\n", f"{k1}\t9700\t9700\n")
    assert s8.stats.rx_rate_bps == 0.0
    assert s8.stats.tx_rate_bps == 0.0
    assert s8.baseline_reset_reason == "invalid_elapsed"

    # Next valid sample (25.0 - 19.0 = 6.0s): (10200 - 9600)/6 = 100 B/s
    s9 = monitor.record_telemetry("work", f"{k1}\t1700000025\n", f"{k1}\t10200\t10800\n")
    assert s9.stats.rx_rate_bps == pytest.approx(100.0)
    assert s9.stats.tx_rate_bps == pytest.approx(200.0)

    # Malformed input must NOT corrupt existing baseline
    with pytest.raises(TelemetryParseError):
        monitor.record_telemetry("work", "bad-line", f"{k1}\t10200\t10800\n")
    assert monitor._baseline_rx_bytes == 10200  # noqa: SLF001
    assert monitor._baseline_tx_bytes == 10800  # noqa: SLF001

    # Explicit reset clears baseline
    monitor.reset_baseline()
    assert monitor._baseline_tunnel is None  # noqa: SLF001

    # read_transfer_stats remains unimplemented (no wg.exe execution in Step 1)
    with pytest.raises(NotImplementedError):
        monitor.read_transfer_stats("work")


def test_telemetry_rejects_malformed_keys_columns_duplicates_mismatches_and_bounds() -> None:
    k1 = _wg_key(0x11)
    k2 = _wg_key(0x22)
    non_canon = _non_canonical_wg_key()

    # Duplicate peer keys
    with pytest.raises(TelemetryParseError) as exc_dup_hs:
        parse_latest_handshakes(f"{k1}\t100\n{k1}\t200\n")
    assert k1 not in str(exc_dup_hs.value)

    with pytest.raises(TelemetryParseError) as exc_dup_tr:
        parse_transfer(f"{k1}\t1\t2\n{k1}\t3\t4\n")
    assert k1 not in str(exc_dup_tr.value)

    # Invalid public keys (too short, non-base64, wrong length, non-canonical padding bits, whitespace)
    for bad_key in ("short", "!" * 44, base64.b64encode(b"\x01" * 31).decode("ascii"), non_canon, f" {k1}", f"{k1} "):
        with pytest.raises(TelemetryParseError) as exc_k:
            validate_canonical_wg_public_key(bad_key)
        assert bad_key not in str(exc_k.value)

    # Mismatched / missing peer sets between outputs
    with pytest.raises(TelemetryParseError) as exc_mm:
        parse_wireguard_telemetry(f"{k1}\t100\n", f"{k2}\t10\t20\n")
    assert k1 not in str(exc_mm.value)
    assert k2 not in str(exc_mm.value)

    with pytest.raises(TelemetryParseError):
        parse_wireguard_telemetry(f"{k1}\t100\n{k2}\t200\n", f"{k1}\t10\t20\n")

    # Wrong column counts
    for bad_hs_row in (f"{k1}", f"{k1}\t100\textra", f"{k1} 100"):
        with pytest.raises(TelemetryParseError) as exc_col:
            parse_latest_handshakes(bad_hs_row)
        assert k1 not in str(exc_col.value)

    for bad_tr_row in (f"{k1}\t10", f"{k1}\t10\t20\t30", f"{k1} 10 20"):
        with pytest.raises(TelemetryParseError) as exc_col_t:
            parse_transfer(bad_tr_row)
        assert k1 not in str(exc_col_t.value)

    # Negative, non-numeric, underscore, plus-sign, Unicode digit, and overflowing counters
    overflow = str(UINT64_MAX + 1)
    for bad_num in ("-1", "abc", "12.3", "1_000", "+5", "١٢٣", "", " 10", "10 ", overflow, "9" * 100):
        with pytest.raises(TelemetryParseError):
            parse_latest_handshakes(f"{k1}\t{bad_num}\n")
        with pytest.raises(TelemetryParseError):
            parse_transfer(f"{k1}\t{bad_num}\t1\n")
        with pytest.raises(TelemetryParseError):
            parse_transfer(f"{k1}\t1\t{bad_num}\n")

    # Empty output, blank-only output, and internal blank line
    for empty_text in ("", "   ", "\n\r\n  \n"):
        with pytest.raises(TelemetryParseError):
            parse_latest_handshakes(empty_text)
        with pytest.raises(TelemetryParseError):
            parse_transfer(empty_text)

    with pytest.raises(TelemetryParseError):
        parse_latest_handshakes(f"{k1}\t10\n\n{k2}\t20\n")
    with pytest.raises(TelemetryParseError):
        parse_transfer(f"{k1}\t1\t2\n   \n{k2}\t3\t4\n")

    # Empty tunnel name rejected
    mon = ConnectionMonitor()
    with pytest.raises(ValueError):
        mon.record_telemetry("   ", f"{k1}\t10\n", f"{k1}\t1\t2\n")
