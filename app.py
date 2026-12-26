"""Application entrypoint for MyTunnel — Personal WireGuard VPN Desktop Client."""

from __future__ import annotations

import argparse
import importlib
import sys

from PySide6.QtWidgets import QApplication

from core.elevated_helper import SHA256_HEX_RE
from core.version import APP_VERSION
from models.connection import AppSettings
from ui.main_window import MainWindow


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MyTunnel Personal VPN Desktop Application")
    parser.add_argument(
        "--dev-preview",
        action="store_true",
        help="Launch UI in clearly labelled Development Preview Mode with sample placeholder data.",
    )
    parser.add_argument(
        "--expected-helper-sha256",
        default=None,
        help=(
            "Independently verified 64-hex SHA-256 hash of the installed protected helper. "
            "Required for elevated Connect/Disconnect and live telemetry (never loaded from project files)."
        ),
    )
    parser.add_argument(
        "--expected-launcher-sha256",
        default=None,
        help=(
            "Independently verified 64-hex SHA-256 hash of installed mytunnel_launcher.exe. "
            "Required for elevated Connect/Disconnect and live telemetry (never loaded from manifest or project files)."
        ),
    )
    return parser.parse_args(argv)


def load_release_pins_module() -> object | None:
    """Import CI-generated `core._release_pins` when present in a frozen release build."""
    try:
        return importlib.import_module("core._release_pins")
    except ModuleNotFoundError as exc:
        if exc.name == "core._release_pins":
            return None
        raise


def _validate_pin_hex(value: object, flag_label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{flag_label} must be a 64-character hexadecimal SHA-256 digest.")
    candidate = value.strip().lower()
    if not SHA256_HEX_RE.fullmatch(candidate):
        raise ValueError(f"{flag_label} must be a 64-character hexadecimal SHA-256 digest.")
    return candidate


def _validate_optional_signer(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("EXPECTED_LAUNCHER_SIGNER must be a string when provided.")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in value):
        raise ValueError("EXPECTED_LAUNCHER_SIGNER must be a non-empty printable ASCII name.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("EXPECTED_LAUNCHER_SIGNER must be a non-empty printable ASCII name.")
    return cleaned


def resolve_startup_pins(
    args: argparse.Namespace,
    *,
    is_frozen: bool,
    release_pins_module: object | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Resolve `(expected_helper_sha256, expected_launcher_sha256, expected_launcher_signer)`.

    - Source/developer runs (`is_frozen=False`): accept optional CLI flags (fail-closed at Connect if omitted).
    - Frozen release builds (`is_frozen=True`): reject CLI pin overrides and require valid compiled-in
      `core._release_pins` constants (never trusting `install_manifest.json`).
    """
    if is_frozen:
        if args.expected_helper_sha256 is not None or args.expected_launcher_sha256 is not None:
            raise ValueError(
                "Frozen release builds do not accept --expected-helper-sha256 or "
                "--expected-launcher-sha256 overrides."
            )
        pins_mod = release_pins_module if release_pins_module is not None else load_release_pins_module()
        if pins_mod is None:
            raise ValueError("Frozen release build is missing compiled-in core._release_pins.")
        expected_helper = _validate_pin_hex(
            getattr(pins_mod, "EXPECTED_HELPER_SHA256", None),
            "EXPECTED_HELPER_SHA256",
        )
        expected_launcher = _validate_pin_hex(
            getattr(pins_mod, "EXPECTED_LAUNCHER_SHA256", None),
            "EXPECTED_LAUNCHER_SHA256",
        )
        if not hasattr(pins_mod, "REQUIRE_LAUNCHER_AUTHENTICODE"):
            raise ValueError("Frozen release build is missing REQUIRE_LAUNCHER_AUTHENTICODE.")
        raw_require_auth = getattr(pins_mod, "REQUIRE_LAUNCHER_AUTHENTICODE")
        if type(raw_require_auth) is not bool:
            raise ValueError("REQUIRE_LAUNCHER_AUTHENTICODE must be a boolean.")
        raw_signer = getattr(pins_mod, "EXPECTED_LAUNCHER_SIGNER", None)
        signer = _validate_optional_signer(raw_signer)
        if raw_require_auth is True and signer is None:
            raise ValueError(
                "Frozen release build requires EXPECTED_LAUNCHER_SIGNER when REQUIRE_LAUNCHER_AUTHENTICODE is True."
            )
        return expected_helper, expected_launcher, signer

    expected_sha: str | None = None
    if args.expected_helper_sha256 is not None:
        expected_sha = _validate_pin_hex(args.expected_helper_sha256, "--expected-helper-sha256")
    expected_launcher_sha: str | None = None
    if args.expected_launcher_sha256 is not None:
        expected_launcher_sha = _validate_pin_hex(args.expected_launcher_sha256, "--expected-launcher-sha256")
    return expected_sha, expected_launcher_sha, None


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        expected_sha, expected_launcher_sha, expected_signer = resolve_startup_pins(
            args,
            is_frozen=bool(getattr(sys, "frozen", False)),
        )
    except ValueError as exc:
        if sys.stderr is not None:
            print(f"Error: {exc}", file=sys.stderr)
        return 2

    app = QApplication(sys.argv if argv is None else [sys.argv[0], *argv])
    app.setApplicationName("MyTunnel")
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName("MyTunnel")

    settings = AppSettings(development_preview_mode=args.dev_preview)
    window = MainWindow(
        settings=settings,
        expected_helper_sha256=expected_sha,
        expected_launcher_sha256=expected_launcher_sha,
        expected_launcher_signer=expected_signer,
    )
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
