"""Application entrypoint for MyTunnel — Personal WireGuard VPN Desktop Client."""

from __future__ import annotations

import argparse
import sys

from PySide6.QtWidgets import QApplication

from core.elevated_helper import SHA256_HEX_RE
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


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    expected_sha: str | None = None
    if args.expected_helper_sha256 is not None:
        candidate = args.expected_helper_sha256.strip().lower()
        if not SHA256_HEX_RE.fullmatch(candidate):
            print("Error: --expected-helper-sha256 must be a 64-character hexadecimal SHA-256 digest.", file=sys.stderr)
            return 2
        expected_sha = candidate

    expected_launcher_sha: str | None = None
    if args.expected_launcher_sha256 is not None:
        candidate_launcher = args.expected_launcher_sha256.strip().lower()
        if not SHA256_HEX_RE.fullmatch(candidate_launcher):
            print("Error: --expected-launcher-sha256 must be a 64-character hexadecimal SHA-256 digest.", file=sys.stderr)
            return 2
        expected_launcher_sha = candidate_launcher

    app = QApplication(sys.argv if argv is None else [sys.argv[0], *argv])
    app.setApplicationName("MyTunnel")
    app.setOrganizationName("MyTunnel")

    settings = AppSettings(development_preview_mode=args.dev_preview)
    window = MainWindow(
        settings=settings,
        expected_helper_sha256=expected_sha,
        expected_launcher_sha256=expected_launcher_sha,
    )
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
