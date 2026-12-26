# -*- mode: python ; coding: utf-8 -*-
"""Strict PyInstaller 6 --onedir spec for MyTunnel desktop GUI.

Keeps Qt / PySide6 / shiboken6 libraries loose and replaceable under `_internal/`
for LGPL-3.0-only compliance. Fails closed if `core/_release_pins.py` is absent or invalid.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(SPECPATH).resolve().parent  # noqa: F821
RELEASE_PINS_PATH = REPO_ROOT / "core" / "_release_pins.py"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_release_pins_file(path: Path) -> None:
    if not path.is_file():
        raise SystemExit(f"ERROR: Missing required release pins file: {path}")
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except Exception as exc:
        raise SystemExit(f"ERROR: Unable to parse {path}: {exc}") from exc

    values: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            try:
                values[node.target.id] = ast.literal_eval(node.value)
            except (ValueError, TypeError) as exc:
                raise SystemExit(f"ERROR: Non-literal value for {node.target.id} in {path}: {exc}") from exc
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                values[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError) as exc:
                raise SystemExit(f"ERROR: Non-literal value for {node.targets[0].id} in {path}: {exc}") from exc

    for key in ("EXPECTED_HELPER_SHA256", "EXPECTED_LAUNCHER_SHA256"):
        raw = values.get(key)
        if not isinstance(raw, str) or not SHA256_HEX_RE.fullmatch(raw):
            raise SystemExit(f"ERROR: {path} has missing or invalid {key} (must be 64 lower-hex chars).")

    if "REQUIRE_LAUNCHER_AUTHENTICODE" not in values:
        raise SystemExit(f"ERROR: {path} is missing REQUIRE_LAUNCHER_AUTHENTICODE.")
    require_auth = values["REQUIRE_LAUNCHER_AUTHENTICODE"]
    if type(require_auth) is not bool:
        raise SystemExit(f"ERROR: {path} REQUIRE_LAUNCHER_AUTHENTICODE must be a bool literal.")

    raw_signer = values.get("EXPECTED_LAUNCHER_SIGNER")
    if raw_signer is not None:
        if require_auth is False:
            raise SystemExit(
                f"ERROR: {path} EXPECTED_LAUNCHER_SIGNER must be None when REQUIRE_LAUNCHER_AUTHENTICODE is False."
            )
        if not isinstance(raw_signer, str):
            raise SystemExit(f"ERROR: {path} EXPECTED_LAUNCHER_SIGNER must be None or a non-empty ASCII string.")
        if any(ord(ch) < 32 or ord(ch) > 126 for ch in raw_signer):
            raise SystemExit(f"ERROR: {path} EXPECTED_LAUNCHER_SIGNER contains invalid characters.")
        if not raw_signer.strip():
            raise SystemExit(f"ERROR: {path} EXPECTED_LAUNCHER_SIGNER must be None or a non-empty ASCII string.")
    elif require_auth is True:
        raise SystemExit(f"ERROR: {path} requires EXPECTED_LAUNCHER_SIGNER when REQUIRE_LAUNCHER_AUTHENTICODE is True.")


_validate_release_pins_file(RELEASE_PINS_PATH)

ICONS_DIR = REPO_ROOT / "resources" / "icons"
ICON_ICO = ICONS_DIR / "mytunnel.ico"
DATAS = [(str(svg), "resources/icons") for svg in sorted(ICONS_DIR.glob("*.svg"))]
if len(DATAS) != 6:
    raise SystemExit(f"ERROR: Expected 6 SVG icons in {ICONS_DIR}, found {len(DATAS)}.")

HIDDEN_IMPORTS = [
    "core._release_pins",
    "PySide6.QtSvg",
]

EXCLUDES = [
    "pytest",
    "_pytest",
    "pluggy",
    "iniconfig",
    "Pygments",
    "colorama",
    "tkinter",
    "unittest",
    "test",
    "pydoc",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtQuick",
    "PySide6.QtQml",
    "PySide6.QtBluetooth",
    "PySide6.QtNfc",
    "PySide6.QtPositioning",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtSql",
    "PySide6.QtWebSockets",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtNetwork",
]

a = Analysis(
    [str(REPO_ROOT / "app.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=DATAS,
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="MyTunnel",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=False,
    uac_uiaccess=False,
    version=str(REPO_ROOT / "packaging" / "version_info_gui.txt"),
    icon=str(ICON_ICO) if ICON_ICO.is_file() else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="MyTunnel",
)
