"""Phase 4B unit tests for packaging resource resolution, headless stderr guard, and release-pin generator."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

import app as mytunnel_app
from core import version as app_version
from ui import components

REPO_ROOT = Path(__file__).resolve().parent.parent
GEN_SCRIPT = REPO_ROOT / "scripts" / "generate_release_pins.py"
VERSION_INFO_PATH = REPO_ROOT / "packaging" / "version_info_gui.txt"


def _make_pe64_bytes(extra: bytes = b"") -> bytes:
    header = bytearray(0x40 + 26)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", header, 0x44, 0x8664)
    struct.pack_into("<H", header, 0x58, 0x020B)
    return bytes(header) + extra


def _make_pe32_bytes() -> bytes:
    header = bytearray(0x40 + 26)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", header, 0x44, 0x014C)
    struct.pack_into("<H", header, 0x58, 0x010B)
    return bytes(header)


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication([])


def _load_generated_module(path: Path) -> object:
    spec = importlib.util.spec_from_file_location("generated_release_pins_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_generator(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(GEN_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_resolve_resources_dir_and_icon_loading_source_and_frozen(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_qapp()

    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)
    source_res = components.resolve_resources_dir()
    assert source_res == REPO_ROOT / "resources"
    assert not components.load_icon("shield.svg").isNull()
    assert not components.load_pixmap("shield.svg", 24).isNull()

    meipass_icons = tmp_path / "resources" / "icons"
    meipass_icons.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "resources" / "icons" / "shield.svg", meipass_icons / "shield.svg")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert components.resolve_resources_dir() == tmp_path / "resources"
    assert not components.load_icon("shield.svg").isNull()
    assert not components.load_pixmap("shield.svg", 24).isNull()
    assert components.load_icon("missing.svg").isNull()


def test_app_main_frozen_with_none_stderr_exits_2_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.setattr(mytunnel_app, "load_release_pins_module", lambda: None)
    assert mytunnel_app.main([]) == 2


def test_generate_release_pins_unsigned_and_signed_roundtrip_with_app(tmp_path: Path) -> None:
    launcher = tmp_path / "mytunnel_launcher.exe"
    helper = tmp_path / "elevated_helper.py"
    launcher_bytes = _make_pe64_bytes(b"launcher-payload")
    helper_bytes = b"# helper payload\n"
    launcher.write_bytes(launcher_bytes)
    helper.write_bytes(helper_bytes)
    expected_launcher_sha = hashlib.sha256(launcher_bytes).hexdigest()
    expected_helper_sha = hashlib.sha256(helper_bytes).hexdigest()

    out_unsigned = tmp_path / "_release_pins_unsigned.py"
    res_unsigned = _run_generator(
        "--launcher-exe",
        str(launcher),
        "--helper-py",
        str(helper),
        "--require-authenticode",
        "false",
        "--output",
        str(out_unsigned),
    )
    assert res_unsigned.returncode == 0, res_unsigned.stderr
    mod_unsigned = _load_generated_module(out_unsigned)
    args = mytunnel_app.parse_args([])
    assert mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=mod_unsigned) == (
        expected_helper_sha,
        expected_launcher_sha,
        None,
    )

    out_signed = tmp_path / "_release_pins_signed.py"
    res_signed = _run_generator(
        "--launcher-exe",
        str(launcher),
        "--helper-py",
        str(helper),
        "--require-authenticode",
        "TRUE",
        "--expected-signer",
        "SignPath Foundation",
        "--output",
        str(out_signed),
    )
    assert res_signed.returncode == 0, res_signed.stderr
    mod_signed = _load_generated_module(out_signed)
    assert mytunnel_app.resolve_startup_pins(args, is_frozen=True, release_pins_module=mod_signed) == (
        expected_helper_sha,
        expected_launcher_sha,
        "SignPath Foundation",
    )


def test_generate_release_pins_rejects_invalid_inputs_without_writing_output(tmp_path: Path) -> None:
    valid_launcher = tmp_path / "launcher.exe"
    valid_launcher.write_bytes(_make_pe64_bytes())
    mz_only_launcher = tmp_path / "mz_only.exe"
    mz_only_launcher.write_bytes(b"MZ" + b"\x00" * 16)
    pe32_launcher = tmp_path / "pe32.exe"
    pe32_launcher.write_bytes(_make_pe32_bytes())
    valid_helper = tmp_path / "helper.py"
    valid_helper.write_bytes(b"# helper\n")

    cases: list[tuple[list[str], str]] = [
        (
            [
                "--launcher-exe",
                str(tmp_path / "missing.exe"),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "false",
            ],
            "missing or unreadable",
        ),
        (
            [
                "--launcher-exe",
                str(mz_only_launcher),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "false",
            ],
            "MZ PE header",
        ),
        (
            [
                "--launcher-exe",
                str(pe32_launcher),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "false",
            ],
            "AMD64",
        ),
        (
            [
                "--launcher-exe",
                str(valid_launcher),
                "--helper-py",
                str(tmp_path / "missing_helper.py"),
                "--require-authenticode",
                "false",
            ],
            "missing or unreadable",
        ),
        (
            [
                "--launcher-exe",
                str(valid_launcher),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "true",
            ],
            "--expected-signer is required",
        ),
        (
            [
                "--launcher-exe",
                str(valid_launcher),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "false",
                "--expected-signer",
                "SignPath Foundation",
            ],
            "must not be provided",
        ),
        (
            [
                "--launcher-exe",
                str(valid_launcher),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "true",
                "--expected-signer",
                "SignPath\n",
            ],
            "printable ASCII",
        ),
        (
            [
                "--launcher-exe",
                str(valid_launcher),
                "--helper-py",
                str(valid_helper),
                "--require-authenticode",
                "true",
                "--expected-signer",
                "   ",
            ],
            "printable ASCII",
        ),
    ]

    for idx, (extra_args, expected_err) in enumerate(cases):
        out_path = tmp_path / f"bad_out_{idx}.py"
        res = _run_generator(*extra_args, "--output", str(out_path))
        assert res.returncode == 2
        assert expected_err in res.stderr
        assert not out_path.exists()


def test_version_info_gui_matches_core_version() -> None:
    text = VERSION_INFO_PATH.read_text(encoding="utf-8")
    filevers_match = re.search(r"filevers=\((\d+,\s*\d+,\s*\d+,\s*\d+)\)", text)
    prodvers_match = re.search(r"prodvers=\((\d+,\s*\d+,\s*\d+,\s*\d+)\)", text)
    assert filevers_match is not None and prodvers_match is not None
    assert tuple(int(x.strip()) for x in filevers_match.group(1).split(",")) == app_version.APP_VERSION_TUPLE
    assert tuple(int(x.strip()) for x in prodvers_match.group(1).split(",")) == app_version.APP_VERSION_TUPLE

    def _string_struct(key: str) -> str:
        match = re.search(rf"StringStruct\('{re.escape(key)}',\s*'([^']*)'\)", text)
        assert match is not None, f"Missing StringStruct for {key}"
        return match.group(1)

    assert _string_struct("FileVersion") == app_version.APP_VERSION
    assert _string_struct("ProductVersion") == app_version.APP_VERSION
    assert _string_struct("ProductName") == app_version.APP_NAME


def test_build_release_workflow_static_guardrails() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "build-release.yml"
    assert wf_path.is_file()
    text = wf_path.read_text(encoding="utf-8")

    assert "\t" not in text
    assert "\non:\n" in text
    assert "\njobs:\n" in text
    assert "    steps:\n" in text
    assert "build-native-launcher:" in text
    assert "build-gui-onedir:" in text
    assert "needs: build-native-launcher" in text
    assert "contents: read" in text
    assert "contents: write" not in text
    assert "3.13.17" in text
    assert "build_gui_onedir.ps1" in text
    assert "-PythonExe" in text
    assert r"/Fo:native\build\x64\test_mytunnel_acl.obj" in text
    assert "mytunnel_launcher.exe" in text
    assert "core/elevated_helper.py" in text
    assert "gh release" not in text.lower()
    assert "softprops/action-gh-release" not in text.lower()

    uses_lines = [
        line for line in text.splitlines()
        if re.match(r"^\s*(?:-\s+)?uses:\s+actions/", line)
    ]
    assert len(uses_lines) == 11, f"Expected 11 actions/* uses lines, found {len(uses_lines)}"
    pinned_re = re.compile(r"^\s*(?:-\s+)?uses:\s+actions/[A-Za-z0-9._-]+@[0-9a-f]{40}(?:\s+#.*)?$")
    for line in uses_lines:
        assert pinned_re.match(line), f"Unpinned GitHub Action reference: {line!r}"


def test_third_party_notice_bundle_complete_and_referenced() -> None:
    expected_files = (
        "OpenSSL-3.5.9-LICENSE.txt",
        "SQLite-3.50.4-NOTICE.txt",
        "zlib-1.3.1-LICENSE.txt",
        "Expat-2.8.5-COPYING.txt",
        "liblzma-COPYING.txt",
        "libmpdec-LICENSE.txt",
        "Unicode-15.1.0-LICENSE.txt",
        "Mesa3D-LICENSE.txt",
        "Mesa3D-MIT.txt",
    )
    notices_dir = REPO_ROOT / "licenses" / "third_party"
    notices_md = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")

    for filename in expected_files:
        path = notices_dir / filename
        assert path.is_file(), f"Missing third-party notice: {path}"
        content = path.read_text(encoding="utf-8")
        assert content.strip(), f"Empty third-party notice: {path}"
        head = content.lstrip().lower()
        assert not head.startswith("<!doctype") and not head.startswith("<html"), (
            f"Third-party notice looks like HTML: {path}"
        )
        assert f"licenses/third_party/{filename}" in notices_md, (
            f"{filename} is not referenced in THIRD_PARTY_NOTICES.md"
        )


def test_gui_core_modules_harden_all_ctypes_windll_calls() -> None:
    import ast

    for rel in ("core/wireguard_manager.py", "core/config_manager.py", "core/elevation_bridge.py"):
        source = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "ctypes.windll" not in source, f"Found unhardened ctypes.windll in {rel}"
        tree = ast.parse(source, filename=rel)
        found_windll = 0
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "WinDLL"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "ctypes"
            ):
                found_windll += 1
                kw_names = {kw.arg for kw in node.keywords}
                assert "winmode" in kw_names, f"{rel}:{node.lineno} ctypes.WinDLL missing winmode="
        assert found_windll > 0, f"Expected at least one ctypes.WinDLL call in {rel}"
