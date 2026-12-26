"""Phase 5B tests for Inno Setup 6 installer contract, dry-run build driver, and Stage 3 CI workflow."""

from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ISS_PATH = REPO_ROOT / "packaging" / "mytunnel_setup.iss"
BUILD_INNO_PS1 = REPO_ROOT / "scripts" / "build_installer_inno.ps1"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "build-release.yml"
CPYTHON_LICENSE_OUT = REPO_ROOT / "build" / "inno" / "CPython-LICENSE.txt"
THIRD_PARTY_NOTICE_FILES = (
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


def _make_pe64_bytes() -> bytes:
    header = bytearray(0x40 + 26)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", header, 0x44, 0x8664)
    struct.pack_into("<H", header, 0x58, 0x020B)
    return bytes(header)


def _make_pe32_bytes() -> bytes:
    header = bytearray(0x40 + 26)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", header, 0x44, 0x014C)
    struct.pack_into("<H", header, 0x58, 0x010B)
    return bytes(header)


def _run_inno_dry_run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(BUILD_INNO_PS1),
            "-DryRun",
            *args,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _create_synthetic_inno_inputs(tmp_path: Path, *, launcher_bytes: bytes | None = None) -> dict[str, str]:
    gui_dir = tmp_path / "gui_dist"
    (gui_dir / "licenses" / "third_party").mkdir(parents=True)
    (gui_dir / "docs").mkdir(parents=True)
    (gui_dir / "MyTunnel.exe").write_bytes(_make_pe64_bytes())
    (gui_dir / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (gui_dir / "THIRD_PARTY_NOTICES.md").write_text("# Notices\n", encoding="utf-8")
    (gui_dir / "licenses" / "LGPL-3.0.txt").write_text("LGPL\n", encoding="utf-8")
    (gui_dir / "licenses" / "GPL-3.0.txt").write_text("GPL\n", encoding="utf-8")
    (gui_dir / "docs" / "QT_RELINKING.md").write_text("# Relinking\n", encoding="utf-8")
    for notice_name in THIRD_PARTY_NOTICE_FILES:
        (gui_dir / "licenses" / "third_party" / notice_name).write_text(
            f"Synthetic notice for {notice_name}.\n",
            encoding="utf-8",
        )

    installer_ps1 = tmp_path / "install_protected_helper.ps1"
    installer_ps1.write_text("# installer\n", encoding="utf-8")
    helper_py = tmp_path / "elevated_helper.py"
    helper_py.write_text("# helper\n", encoding="utf-8")
    launcher_exe = tmp_path / "mytunnel_launcher.exe"
    launcher_exe.write_bytes(launcher_bytes if launcher_bytes is not None else _make_pe64_bytes())

    embed_zip = tmp_path / "python-3.13.17-embed-amd64.zip"
    with zipfile.ZipFile(embed_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("LICENSE.txt", "Synthetic CPython license text.\n")
    zip_sha = hashlib.sha256(embed_zip.read_bytes()).hexdigest()

    return {
        "gui_dir": str(gui_dir),
        "installer_ps1": str(installer_ps1),
        "helper_py": str(helper_py),
        "launcher_exe": str(launcher_exe),
        "embed_zip": str(embed_zip),
        "zip_sha": zip_sha,
        "output_dir": str(tmp_path / "out"),
    }


def test_inno_setup_iss_security_contract() -> None:
    assert ISS_PATH.is_file()
    text = ISS_PATH.read_text(encoding="utf-8")

    required_defines = [
        "MyAppVersion",
        "MyAppVersionNumeric",
        "GuiDistDir",
        "InstallerScriptPath",
        "HelperPyPath",
        "LauncherExePath",
        "PythonEmbedZipPath",
        "CPythonLicensePath",
        "ExpectedInstallerSha256",
        "ExpectedHelperSha256",
        "ExpectedLauncherSha256",
        "ExpectedPythonZipSha256",
        "OutputDir",
        "OutputBaseFilename",
    ]
    for define in required_defines:
        assert f"#ifndef {define}" in text

    assert "PrivilegesRequired=admin" in text
    assert "ArchitecturesAllowed=x64compatible" in text
    assert "ArchitecturesInstallIn64BitMode=x64compatible" in text
    assert "MinVersion=10.0.22000" in text
    assert r"DefaultDirName={autopf}\MyTunnel Desktop" in text
    assert "DisableDirPage=yes" in text
    non_comment_lines = [line for line in text.splitlines() if not line.lstrip().startswith(";")]
    non_comment_text = "\n".join(non_comment_lines)
    assert "AppId={{8C4F3E7A-91B2-4D6E-A5C1-2E7B8F4019D3}" in non_comment_lines
    assert re.search(r"^\s*\[Run\]\s*$", non_comment_text, re.MULTILINE) is None
    assert "{tmp}" not in non_comment_text

    assert "GetFileAttributesW" in text
    assert "$0400" in text
    assert "/reset" in text
    assert "/setowner *S-1-5-32-544" in text
    assert "/inheritance:r" in text
    assert "*S-1-5-18:(OI)(CI)F" in text
    assert "*S-1-5-32-544:(OI)(CI)F" in text
    assert r"{sys}\WindowsPowerShell\v1.0\powershell.exe" in text
    for flag in (
        "-ExpectedHelperSha256",
        "-ExpectedLauncherSha256",
        "-ExpectedInstallerSha256",
        "-ExpectedPythonZipSha256",
    ):
        assert flag in text

    assert "finally" in text
    assert "SafeRemoveProtectedDir(StagingDir);" in text
    assert r"SafeRemoveProtectedDir(ExpandConstant('{commonpf64}\MyTunnel'));" in text
    assert r"SafeRemoveProtectedDir(ExpandConstant('{commonpf64}\MyTunnel_Staging'));" in text
    assert r"DelTree(ExpandConstant('%LOCALAPPDATA%" not in text
    assert "profiles" in text

    assert "14.44" in text and "35211" in text
    assert "Major > 14" in text
    assert "https://aka.ms/vs/17/release/vc_redist.x64.exe" in text
    assert "ShellExecAsOriginalUser" in text
    assert "ShellExec(" not in non_comment_text

    staging_file_lines = [
        line for line in non_comment_lines
        if line.lstrip().startswith("Source:") and r"{commonpf64}\MyTunnel_Staging" in line
    ]
    assert len(staging_file_lines) == 4
    for line in staging_file_lines:
        assert "uninsneveruninstall" in line

    assert "procedure DeinitializeSetup();" in text
    assert "if StagingPrepared then" in text
    assert "DeinitializeSetup staging cleanup error" in text
    assert "if DirExists(ExpandConstant('{commonpf64}\\MyTunnel')) and (not UninstallSilent) then" in text


def test_build_installer_inno_dry_run_succeeds_and_fails_closed(tmp_path: Path) -> None:
    work_dir = tmp_path / "work"
    extracted_license = work_dir / "CPython-LICENSE.txt"

    # 1. Valid synthetic dry-run succeeds and emits exact /D defines + extracts LICENSE.txt into WorkDir
    fx = _create_synthetic_inno_inputs(tmp_path / "ok")
    res_ok = _run_inno_dry_run(
        "-GuiDistDir", fx["gui_dir"],
        "-InstallerScript", fx["installer_ps1"],
        "-HelperPy", fx["helper_py"],
        "-LauncherExe", fx["launcher_exe"],
        "-PythonEmbedZip", fx["embed_zip"],
        "-ExpectedPythonZipSha256", fx["zip_sha"],
        "-OutputDir", fx["output_dir"],
        "-WorkDir", str(work_dir),
    )
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr
    assert "[PASS] Dry-run pre-flight checks succeeded." in res_ok.stdout
    assert f"/DExpectedPythonZipSha256={fx['zip_sha']}" in res_ok.stdout
    assert f"/DExpectedHelperSha256={hashlib.sha256(Path(fx['helper_py']).read_bytes()).hexdigest()}" in res_ok.stdout
    assert extracted_license.is_file()
    assert "Synthetic CPython license text." in extracted_license.read_text(encoding="utf-8")

    # 2. Mismatched ZIP SHA-256 fails closed
    res_bad_zip = _run_inno_dry_run(
        "-GuiDistDir", fx["gui_dir"],
        "-InstallerScript", fx["installer_ps1"],
        "-HelperPy", fx["helper_py"],
        "-LauncherExe", fx["launcher_exe"],
        "-PythonEmbedZip", fx["embed_zip"],
        "-ExpectedPythonZipSha256", "0" * 64,
        "-OutputDir", fx["output_dir"],
        "-WorkDir", str(work_dir),
    )
    assert res_bad_zip.returncode != 0
    assert "SHA-256 mismatch" in (res_bad_zip.stdout + res_bad_zip.stderr)

    # 3. Non-PE64 launcher fails closed
    fx_pe32 = _create_synthetic_inno_inputs(tmp_path / "pe32", launcher_bytes=_make_pe32_bytes())
    res_pe32 = _run_inno_dry_run(
        "-GuiDistDir", fx_pe32["gui_dir"],
        "-InstallerScript", fx_pe32["installer_ps1"],
        "-HelperPy", fx_pe32["helper_py"],
        "-LauncherExe", fx_pe32["launcher_exe"],
        "-PythonEmbedZip", fx_pe32["embed_zip"],
        "-ExpectedPythonZipSha256", fx_pe32["zip_sha"],
        "-OutputDir", fx_pe32["output_dir"],
        "-WorkDir", str(work_dir),
    )
    assert res_pe32.returncode != 0
    assert "AMD64" in (res_pe32.stdout + res_pe32.stderr)

    # 4. Missing third-party notice fails closed
    fx_missing_notice = _create_synthetic_inno_inputs(tmp_path / "missing_notice")
    missing_file = Path(fx_missing_notice["gui_dir"]) / "licenses" / "third_party" / "OpenSSL-3.5.9-LICENSE.txt"
    missing_file.unlink()
    res_missing_notice = _run_inno_dry_run(
        "-GuiDistDir", fx_missing_notice["gui_dir"],
        "-InstallerScript", fx_missing_notice["installer_ps1"],
        "-HelperPy", fx_missing_notice["helper_py"],
        "-LauncherExe", fx_missing_notice["launcher_exe"],
        "-PythonEmbedZip", fx_missing_notice["embed_zip"],
        "-ExpectedPythonZipSha256", fx_missing_notice["zip_sha"],
        "-OutputDir", fx_missing_notice["output_dir"],
        "-WorkDir", str(work_dir),
    )
    assert res_missing_notice.returncode != 0
    assert "OpenSSL-3.5.9-LICENSE.txt" in (res_missing_notice.stdout + res_missing_notice.stderr)


def test_build_release_workflow_stage3_guardrails() -> None:
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "\t" not in text
    assert "build-installer-inno:" in text
    assert "needs: [build-native-launcher, build-gui-onedir]" in text
    assert "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38" in text
    assert "build_installer_inno.ps1" in text
    assert "$instCandidates.Count -ne 1" in text
    assert "contents: write" not in text
    assert "gh release" not in text.lower()
    assert "softprops/action-gh-release" not in text.lower()
