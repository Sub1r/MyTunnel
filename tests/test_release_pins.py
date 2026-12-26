"""Phase 2 tests for frozen-build release pins, CLI override lockout, and Authenticode gate."""

from __future__ import annotations

import hashlib
import importlib
import json
import sys
import types
from pathlib import Path

import pytest

import app as mytunnel_app
from core import elevated_helper as eh
from core import elevation_bridge as eb

HELPER_HEX = "a" * 64
LAUNCHER_HEX = "b" * 64


def _make_install_info(tmp_path: Path) -> eb.ProtectedInstallationInfo:
    root = tmp_path / "MyTunnel"
    runtime_py = root / "runtime_py"
    runtime_py.mkdir(parents=True, exist_ok=True)
    launcher = root / eb.LAUNCHER_FILENAME
    helper = root / "mytunnel_helper.py"
    python_exe = runtime_py / "python.exe"
    manifest = root / "install_manifest.json"
    launcher.write_bytes(b"MZ" + b"\x00" * 62)
    helper.write_bytes(b"# helper\n")
    python_exe.write_bytes(b"MZ" + b"\x00" * 62)
    manifest.write_text("{}", encoding="utf-8")
    return eb.ProtectedInstallationInfo(
        install_root=root,
        helper_path=helper,
        python_exe=python_exe,
        manifest_path=manifest,
        helper_sha256=HELPER_HEX,
        verified_file_count=1,
        launcher_exe=launcher,
        launcher_sha256=LAUNCHER_HEX,
    )


def test_source_mode_allows_omitted_or_valid_cli_pins_and_rejects_bad_hex() -> None:
    args_none = mytunnel_app.parse_args([])
    assert mytunnel_app.resolve_startup_pins(args_none, is_frozen=False) == (None, None, None)

    args_ok = mytunnel_app.parse_args(
        [
            "--expected-helper-sha256",
            HELPER_HEX.upper(),
            "--expected-launcher-sha256",
            LAUNCHER_HEX.upper(),
        ]
    )
    assert mytunnel_app.resolve_startup_pins(args_ok, is_frozen=False) == (
        HELPER_HEX,
        LAUNCHER_HEX,
        None,
    )

    args_bad = mytunnel_app.parse_args(["--expected-launcher-sha256", "not-hex"])
    with pytest.raises(ValueError, match="expected-launcher-sha256"):
        mytunnel_app.resolve_startup_pins(args_bad, is_frozen=False)


@pytest.mark.parametrize(
    "cli_args",
    [
        ["--expected-launcher-sha256", LAUNCHER_HEX],
        ["--expected-helper-sha256", HELPER_HEX],
        ["--expected-launcher-sha256", LAUNCHER_HEX, "--expected-helper-sha256", HELPER_HEX],
        ["--expected-launcher-sha256", ""],
        ["--expected-helper-sha256", ""],
    ],
)
def test_frozen_mode_rejects_user_supplied_cli_pin_overrides(
    cli_args: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    rc = mytunnel_app.main(cli_args)
    assert rc == 2
    assert "do not accept" in capsys.readouterr().err


def test_frozen_mode_fails_closed_when_release_pins_missing_or_malformed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = mytunnel_app.parse_args([])
    monkeypatch.setattr(mytunnel_app, "load_release_pins_module", lambda: None)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert mytunnel_app.main([]) == 2
    assert "core._release_pins" in capsys.readouterr().err

    bad_mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256="short",
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX,
    )
    with pytest.raises(ValueError, match="EXPECTED_HELPER_SHA256"):
        mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=bad_mod)

    missing_signer_mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256=HELPER_HEX,
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX,
        REQUIRE_LAUNCHER_AUTHENTICODE=True,
        EXPECTED_LAUNCHER_SIGNER="",
    )
    with pytest.raises(ValueError, match="EXPECTED_LAUNCHER_SIGNER"):
        mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=missing_signer_mod)

    missing_flag_mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256=HELPER_HEX,
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX,
    )
    with pytest.raises(ValueError, match="REQUIRE_LAUNCHER_AUTHENTICODE"):
        mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=missing_flag_mod)


@pytest.mark.parametrize("bad_flag", ["false", 1, None])
def test_frozen_mode_rejects_non_bool_require_launcher_authenticode(bad_flag: object) -> None:
    args = mytunnel_app.parse_args([])
    mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256=HELPER_HEX,
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX,
        REQUIRE_LAUNCHER_AUTHENTICODE=bad_flag,
        EXPECTED_LAUNCHER_SIGNER=None,
    )
    with pytest.raises(ValueError, match="REQUIRE_LAUNCHER_AUTHENTICODE"):
        mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=mod)


@pytest.mark.parametrize("bad_signer", [123, "   ", "SignPath\n"])
def test_frozen_mode_rejects_malformed_signer_even_when_authenticode_false(bad_signer: object) -> None:
    args = mytunnel_app.parse_args([])
    mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256=HELPER_HEX,
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX,
        REQUIRE_LAUNCHER_AUTHENTICODE=False,
        EXPECTED_LAUNCHER_SIGNER=bad_signer,
    )
    with pytest.raises(ValueError, match="EXPECTED_LAUNCHER_SIGNER"):
        mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=mod)


def test_frozen_mode_loads_valid_release_pins_and_signer() -> None:
    args = mytunnel_app.parse_args([])
    good_mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256=HELPER_HEX.upper(),
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX.upper(),
        REQUIRE_LAUNCHER_AUTHENTICODE=True,
        EXPECTED_LAUNCHER_SIGNER="SignPath Foundation",
    )
    assert mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=good_mod) == (
        HELPER_HEX,
        LAUNCHER_HEX,
        "SignPath Foundation",
    )

    no_auth_mod = types.SimpleNamespace(
        EXPECTED_HELPER_SHA256=HELPER_HEX,
        EXPECTED_LAUNCHER_SHA256=LAUNCHER_HEX,
        REQUIRE_LAUNCHER_AUTHENTICODE=False,
        EXPECTED_LAUNCHER_SIGNER=None,
    )
    assert mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=no_auth_mod) == (
        HELPER_HEX,
        LAUNCHER_HEX,
        None,
    )


def test_frozen_mode_rejects_allow_unpinned_dev_mode_in_bridge_and_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info = _make_install_info(tmp_path)
    monkeypatch.setattr(sys, "frozen", True, raising=False)

    with pytest.raises(eb.HelperIntegrityError, match="frozen release build"):
        eb.ElevationBridge(
            expected_launcher_sha256=LAUNCHER_HEX,
            allow_unpinned_dev_mode=True,
            verify_install_fn=lambda: info,
        )

    with pytest.raises(eb.HelperIntegrityError, match="frozen release build"):
        eb.TelemetryBridgeSession(
            expected_launcher_sha256=LAUNCHER_HEX,
            allow_unpinned_dev_mode=True,
            verify_install_fn=lambda: info,
        )


def test_verify_installed_helper_rejects_frozen_unpinned_dev_mode_post_construction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info = _make_install_info(tmp_path)
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    bridge = eb.ElevationBridge(
        expected_launcher_sha256=LAUNCHER_HEX,
        allow_unpinned_dev_mode=True,
        verify_install_fn=lambda: info,
    )
    session = eb.TelemetryBridgeSession(
        expected_launcher_sha256=LAUNCHER_HEX,
        allow_unpinned_dev_mode=True,
        verify_install_fn=lambda: info,
    )
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    with pytest.raises(eb.HelperIntegrityError, match="frozen release build"):
        bridge.check_helper_installation()
    with pytest.raises(eb.HelperIntegrityError, match="frozen release build"):
        session.open("alpha")


@pytest.mark.parametrize("bad_signer", ["", "bad\x00name"])
def test_bridge_and_telemetry_eagerly_reject_malformed_signer(bad_signer: str) -> None:
    with pytest.raises(eb.HelperIntegrityError, match="expected_launcher_signer"):
        eb.ElevationBridge(
            expected_helper_sha256=HELPER_HEX,
            expected_launcher_sha256=LAUNCHER_HEX,
            expected_launcher_signer=bad_signer,
        )
    with pytest.raises(eb.HelperIntegrityError, match="expected_launcher_signer"):
        eb.TelemetryBridgeSession(
            expected_helper_sha256=HELPER_HEX,
            expected_launcher_sha256=LAUNCHER_HEX,
            expected_launcher_signer=bad_signer,
        )


def test_bridge_enforces_optional_authenticode_signer_verifier(tmp_path: Path) -> None:
    info = _make_install_info(tmp_path)
    seen: list[tuple[Path, str]] = []

    def _ok_verifier(path: Path, signer: str) -> None:
        seen.append((path, signer))

    bridge_ok = eb.ElevationBridge(
        expected_helper_sha256=HELPER_HEX,
        expected_launcher_sha256=LAUNCHER_HEX,
        expected_launcher_signer="SignPath Foundation",
        authenticode_verify_fn=_ok_verifier,
        verify_install_fn=lambda: info,
    )
    assert bridge_ok.check_helper_installation() == info
    assert seen == [(info.launcher_exe, "SignPath Foundation")]

    def _reject_verifier(_path: Path, _signer: str) -> None:
        raise eb.HelperIntegrityError("Authenticode signer mismatch.")

    bridge_bad = eb.ElevationBridge(
        expected_helper_sha256=HELPER_HEX,
        expected_launcher_sha256=LAUNCHER_HEX,
        expected_launcher_signer="SignPath Foundation",
        authenticode_verify_fn=_reject_verifier,
        verify_install_fn=lambda: info,
    )
    with pytest.raises(eb.HelperIntegrityError, match="signer mismatch"):
        bridge_bad.check_helper_installation()


def test_telemetry_session_enforces_optional_authenticode_signer_verifier(tmp_path: Path) -> None:
    info = _make_install_info(tmp_path)
    seen: list[tuple[Path, str]] = []

    class _FakeTransport:
        def connect(self) -> None:
            return None

        def roundtrip(self, framed_request: bytes) -> bytes:
            req_bytes = eh.read_framed_pipe_message(lambda n, b=framed_request: b[:n] if n == 4 else b[4 : 4 + n])
            req = json.loads(req_bytes.decode("utf-8"))
            outcome = "session_opened" if req["operation"] == "OPEN_SESSION" else "session_closed"
            return json.dumps(
                {
                    "version": eb.PROTOCOL_VERSION,
                    "request_id": req["request_id"],
                    "session_token": req["session_token"],
                    "seq": req["seq"],
                    "outcome": outcome,
                    "success": True,
                    "tunnel_name": req["tunnel_name"],
                    "service_state": "RUNNING",
                    "latest_handshakes": "",
                    "transfer": "",
                    "exit_code": 0,
                    "detail": "ok",
                },
                separators=(",", ":"),
            ).encode("utf-8")

        def close(self) -> None:
            return None

    def _ok_verifier(path: Path, signer: str) -> None:
        seen.append((path, signer))

    session_ok = eb.TelemetryBridgeSession(
        expected_helper_sha256=HELPER_HEX,
        expected_launcher_sha256=LAUNCHER_HEX,
        expected_launcher_signer="SignPath Foundation",
        authenticode_verify_fn=_ok_verifier,
        verify_install_fn=lambda: info,
        transport_factory_fn=lambda _i, _p, _pid: _FakeTransport(),
    )
    resp = session_ok.open("alpha")
    assert resp.success is True
    assert resp.outcome == "session_opened"
    assert seen == [(info.launcher_exe, "SignPath Foundation")]
    session_ok.close()

    def _reject_verifier(_path: Path, _signer: str) -> None:
        raise eb.HelperIntegrityError("Authenticode signer mismatch.")

    session_bad = eb.TelemetryBridgeSession(
        expected_helper_sha256=HELPER_HEX,
        expected_launcher_sha256=LAUNCHER_HEX,
        expected_launcher_signer="SignPath Foundation",
        authenticode_verify_fn=_reject_verifier,
        verify_install_fn=lambda: info,
        transport_factory_fn=lambda _i, _p, _pid: _FakeTransport(),
    )
    with pytest.raises(eb.HelperIntegrityError, match="signer mismatch"):
        session_bad.open("alpha")


def test_verify_launcher_file_before_launch_runs_authenticode_verifier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    launcher = tmp_path / eb.LAUNCHER_FILENAME
    launcher_bytes = b"MZ" + b"\x00" * 62
    launcher.write_bytes(launcher_bytes)
    launcher_sha = hashlib.sha256(launcher_bytes).hexdigest()

    monkeypatch.setattr(eb, "_assert_no_reparse_chain", lambda *_a, **_k: None)
    monkeypatch.setattr(eb, "read_safe_regular_file_bytes", lambda _p, max_bytes=0: launcher_bytes)
    monkeypatch.setattr(eb, "_inspect_protected_file_acl_win32", lambda _p: None)
    monkeypatch.setattr(eb, "validate_pe64_executable_bytes", lambda *_a, **_k: None)

    called: list[tuple[Path, str]] = []
    eb._verify_launcher_file_before_launch(  # noqa: SLF001
        launcher,
        launcher_sha,
        expected_launcher_signer="SignPath Foundation",
        authenticode_verify_fn=lambda p, s: called.append((p, s)),
    )
    assert called == [(launcher, "SignPath Foundation")]


def test_authenticode_verifier_rejects_bad_signer_and_unsigned_file(tmp_path: Path) -> None:
    unsigned_exe = tmp_path / "unsigned.exe"
    unsigned_exe.write_bytes(b"MZ" + b"\x00" * 126)

    with pytest.raises(eb.HelperIntegrityError, match="non-empty"):
        eb.verify_authenticode_signature_win32(unsigned_exe, "   ")

    with pytest.raises(eb.HelperIntegrityError, match="Authenticode verification failed"):
        eb.verify_authenticode_signature_win32(unsigned_exe, "SignPath Foundation")


def test_load_release_pins_module_returns_none_when_absent_and_reraises_other_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert "core._release_pins" not in sys.modules
    assert mytunnel_app.load_release_pins_module() is None

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert mytunnel_app.main([]) == 2
    assert "core._release_pins" in capsys.readouterr().err

    def _raise_other(_name: str) -> object:
        raise ModuleNotFoundError("No module named 'other_dep'", name="other_dep")

    monkeypatch.setattr(importlib, "import_module", _raise_other)
    with pytest.raises(ModuleNotFoundError, match="other_dep") as exc_info:
        mytunnel_app.load_release_pins_module()
    assert exc_info.value.name == "other_dep"


def test_verify_protected_helper_installation_missing_dir_message_branches_on_frozen(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pf_root = tmp_path / "Program Files"
    pf_root.mkdir()
    missing_root = pf_root / "MyTunnel"

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    with pytest.raises(eb.HelperNotInstalledError, match="official Windows installer"):
        eb.verify_protected_helper_installation(
            program_files_root=pf_root,
            install_root=missing_root,
        )

    monkeypatch.setattr(sys, "frozen", False, raising=False)
    with pytest.raises(eb.HelperNotInstalledError, match=r"install_protected_helper\.ps1"):
        eb.verify_protected_helper_installation(
            program_files_root=pf_root,
            install_root=missing_root,
        )
