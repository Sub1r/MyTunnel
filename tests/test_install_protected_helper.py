"""Non-admin unit tests for `scripts/install_protected_helper.ps1` (Step 2)."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

INSTALLER_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "install_protected_helper.ps1"


def _run_powershell(args: list[str]) -> subprocess.CompletedProcess[str]:
    if sys.platform != "win32":
        pytest.skip("PowerShell installer tests require Windows.")
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )


def test_installer_rejects_missing_or_malformed_hashes(tmp_path: Path) -> None:
    fake_hash = "a" * 64

    # Missing ExpectedInstallerSha256 (even if ExpectedHelperSha256 is present)
    proc_missing_installer = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            str(tmp_path / "helper.py"),
            "-ExpectedHelperSha256",
            fake_hash,
        ]
    )
    assert proc_missing_installer.returncode != 0
    assert "ExpectedInstallerSha256" in (proc_missing_installer.stderr + proc_missing_installer.stdout)

    # Malformed ExpectedInstallerSha256
    proc_bad_installer = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            str(tmp_path / "helper.py"),
            "-ExpectedInstallerSha256",
            "bad-sha",
            "-ExpectedHelperSha256",
            fake_hash,
        ]
    )
    assert proc_bad_installer.returncode != 0
    assert "ExpectedInstallerSha256" in (proc_bad_installer.stderr + proc_bad_installer.stdout)

    # Missing ExpectedHelperSha256 (when ExpectedInstallerSha256 is valid)
    proc_missing_helper = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            str(tmp_path / "helper.py"),
            "-ExpectedInstallerSha256",
            fake_hash,
        ]
    )
    assert proc_missing_helper.returncode != 0
    assert "ExpectedHelperSha256" in (proc_missing_helper.stderr + proc_missing_helper.stdout)

    # Malformed short SHA-256 for ExpectedHelperSha256
    proc_malformed_helper = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            str(tmp_path / "helper.py"),
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            "not-a-valid-sha256",
        ]
    )
    assert proc_malformed_helper.returncode != 0
    assert "64-character hexadecimal" in (proc_malformed_helper.stderr + proc_malformed_helper.stdout)


def test_installer_rejects_unsafe_staging_and_install_directories(tmp_path: Path) -> None:
    fake_hash = "a" * 64
    unsafe_stage = tmp_path / "user_writable_stage"
    unsafe_stage.mkdir()
    helper = unsafe_stage / "elevated_helper.py"
    helper.write_text("print('hi')\n", encoding="utf-8")

    # Unsafe InstallRoot outside Program Files
    proc_unsafe_install = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            str(helper),
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            fake_hash,
            "-StagedLauncherPath",
            str(unsafe_stage / "mytunnel_launcher.exe"),
            "-ExpectedLauncherSha256",
            fake_hash,
            "-PythonEmbedZipPath",
            str(unsafe_stage / "py.zip"),
            "-ExpectedPythonZipSha256",
            fake_hash,
            "-InstallRoot",
            str(tmp_path / "FakeProgramFiles" / "MyTunnel"),
            "-StagingRoot",
            str(unsafe_stage),
        ]
    )
    assert proc_unsafe_install.returncode != 0
    assert "protected directory" in (proc_unsafe_install.stderr + proc_unsafe_install.stdout)

    # Unsafe StagingRoot outside Program Files even when InstallRoot is in Program Files
    proc_unsafe_stage = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            str(helper),
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            fake_hash,
            "-StagedLauncherPath",
            str(unsafe_stage / "mytunnel_launcher.exe"),
            "-ExpectedLauncherSha256",
            fake_hash,
            "-PythonEmbedZipPath",
            str(unsafe_stage / "py.zip"),
            "-ExpectedPythonZipSha256",
            fake_hash,
            "-StagingRoot",
            str(unsafe_stage),
        ]
    )
    assert proc_unsafe_stage.returncode != 0
    assert "protected directory" in (proc_unsafe_stage.stderr + proc_unsafe_stage.stdout)

    # Running directly from the project directory (PSCommandPath outside C:\Program Files\MyTunnel_Staging) must fail
    installer_sha = hashlib.sha256(INSTALLER_SCRIPT.read_bytes()).hexdigest()
    proc_direct_f = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            r"C:\Program Files\MyTunnel_Staging\elevated_helper.py",
            "-ExpectedInstallerSha256",
            installer_sha,
            "-ExpectedHelperSha256",
            fake_hash,
            "-StagedLauncherPath",
            r"C:\Program Files\MyTunnel_Staging\mytunnel_launcher.exe",
            "-ExpectedLauncherSha256",
            fake_hash,
            "-PythonEmbedZipPath",
            r"C:\Program Files\MyTunnel_Staging\py.zip",
            "-ExpectedPythonZipSha256",
            fake_hash,
        ]
    )
    assert proc_direct_f.returncode != 0
    assert "InstallerScriptPath" in (proc_direct_f.stderr + proc_direct_f.stdout)


def test_installer_helper_functions_reject_hash_mismatch_and_reparse_point(tmp_path: Path) -> None:
    helper = tmp_path / "helper.py"
    helper.write_bytes(b"clean-helper-content")
    actual_sha = hashlib.sha256(helper.read_bytes()).hexdigest()
    wrong_sha = "0" * 64

    # 1. Exact SHA-256 passes; mismatched SHA-256 fails closed
    ok_proc = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; $h = Assert-FileSha256 -FilePath '{helper}' -ExpectedSha256 '{actual_sha}' -Label 'TestHelper'; Write-Output $h",
        ]
    )
    assert ok_proc.returncode == 0
    assert actual_sha in ok_proc.stdout

    mismatch_proc = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; Assert-FileSha256 -FilePath '{helper}' -ExpectedSha256 '{wrong_sha}' -Label 'TestHelper'",
        ]
    )
    assert mismatch_proc.returncode != 0
    assert "SHA-256 mismatch" in (mismatch_proc.stderr + mismatch_proc.stdout)

    # 2. Missing path must fail Assert-NoReparsePoint unless -AllowMissing is set
    missing_path = tmp_path / "does_not_exist"
    missing_fail = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; Assert-NoReparsePoint -PathToCheck '{missing_path}'",
        ]
    )
    assert missing_fail.returncode != 0
    assert "does not exist" in (missing_fail.stderr + missing_fail.stdout).lower()

    missing_ok = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; Assert-NoReparsePoint -PathToCheck '{missing_path}' -AllowMissing; Write-Output 'OK'",
        ]
    )
    assert missing_ok.returncode == 0
    assert "OK" in missing_ok.stdout

    # 3. Real NTFS directory junction is rejected by Assert-NoReparsePoint
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    junction_dir = tmp_path / "junction"
    mk = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction_dir), str(target_dir)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if mk.returncode == 0:
        try:
            rep_proc = _run_powershell(
                [
                    "-Command",
                    f". '{INSTALLER_SCRIPT}'; Assert-NoReparsePoint -PathToCheck '{junction_dir}'",
                ]
            )
            assert rep_proc.returncode != 0
            assert "reparse point" in (rep_proc.stderr + rep_proc.stdout).lower()

            # 4. Intermediate reparse component inside Assert-ProtectedPathPrefix must fail closed
            sub_dir = target_dir / "nested"
            sub_dir.mkdir()
            (sub_dir / "helper.py").write_text("print('x')\n", encoding="utf-8")
            prefix_rep = _run_powershell(
                [
                    "-Command",
                    f". '{INSTALLER_SCRIPT}'; Assert-ProtectedPathPrefix -CandidatePath '{junction_dir}\\nested\\helper.py' -RequiredParentRoot '{tmp_path}' -Label 'StageLeaf'",
                ]
            )
            assert prefix_rep.returncode != 0
            assert "reparse point" in (prefix_rep.stderr + prefix_rep.stdout).lower()
        finally:
            subprocess.run(["cmd.exe", "/c", "rmdir", str(junction_dir)], shell=False, check=False)

    # 5. UNC / device prefixes and drive-relative paths rejected by Assert-ProtectedPathPrefix
    unc_proc = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; Assert-ProtectedPathPrefix -CandidatePath '\\\\?\\C:\\Program Files\\MyTunnel\\x.py' -RequiredParentRoot 'C:\\Program Files' -Label 'DevicePath'",
        ]
    )
    assert unc_proc.returncode != 0
    assert "UNC or device path" in (unc_proc.stderr + unc_proc.stdout)


def test_installer_helper_functions_reject_user_writable_acl(tmp_path: Path) -> None:
    user_dir = tmp_path / "user_dir"
    user_dir.mkdir()
    acl_proc = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'",
        ]
    )
    assert acl_proc.returncode != 0
    assert "Unsafe owner" in (acl_proc.stderr + acl_proc.stdout)

    # Mocked Get-Acl test verifying inheritance-protection, duplicates, flags, and masks
    ps_acl_checks = f"""
    . '{INSTALLER_SCRIPT}'
    function New-FakeRule($id, $rights, $inh, $type, $isInh, $prop='None') {{
        [PSCustomObject]@{{
            IdentityReference = [PSCustomObject]@{{ Value = $id }}
            FileSystemRights  = [System.Security.AccessControl.FileSystemRights]$rights
            InheritanceFlags  = [System.Security.AccessControl.InheritanceFlags]$inh
            PropagationFlags  = [System.Security.AccessControl.PropagationFlags]$prop
            AccessControlType = [System.Security.AccessControl.AccessControlType]$type
            IsInherited       = $isInh
        }}
    }}
    $inhBoth = 'ContainerInherit, ObjectInherit'
    $rSys = New-FakeRule 'NT AUTHORITY\\SYSTEM' 'FullControl' $inhBoth 'Allow' $false
    $rAdm = New-FakeRule 'BUILTIN\\Administrators' 'FullControl' $inhBoth 'Allow' $false
    $rUsr = New-FakeRule 'BUILTIN\\Users' 'ReadAndExecute, Synchronize' $inhBoth 'Allow' $false

    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$false; Access=@($rSys,$rAdm) }}
    function Get-Acl {{ param($LiteralPath) return $script:FakeAcl }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_1' }} catch {{ if ($_.Exception.Message -notmatch 'block inheritance') {{ throw }} }}

    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@($rSys,$rAdm,$rUsr) }}
    Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'

    $rUsrWrite = New-FakeRule 'BUILTIN\\Users' 'Modify' $inhBoth 'Allow' $false
    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@($rSys,$rAdm,$rUsrWrite) }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_2' }} catch {{ if ($_.Exception.Message -notmatch 'Unsafe write/modify ACE') {{ throw }} }}

    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@($rAdm) }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_3' }} catch {{ if ($_.Exception.Message -notmatch 'missing required FullControl') {{ throw }} }}

    # Duplicate SID ACE must be rejected
    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@($rSys,$rAdm,$rAdm) }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_4' }} catch {{ if ($_.Exception.Message -notmatch 'Duplicate or conflicting ACE') {{ throw }} }}

    # Unsupported PropagationFlags (InheritOnly) must be rejected
    $rSysBadProp = New-FakeRule 'NT AUTHORITY\\SYSTEM' 'FullControl' $inhBoth 'Allow' $false 'InheritOnly'
    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@($rSysBadProp,$rAdm) }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_5' }} catch {{ if ($_.Exception.Message -notmatch 'Unsupported PropagationFlags') {{ throw }} }}

    # Unsupported InheritanceFlags (ContainerInherit only) must be rejected
    $rUsrHalfInh = New-FakeRule 'BUILTIN\\Users' 'ReadAndExecute, Synchronize' 'ContainerInherit' 'Allow' $false
    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@($rSys,$rAdm,$rUsrHalfInh) }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_6' }} catch {{ if ($_.Exception.Message -notmatch 'Unsupported InheritanceFlags') {{ throw }} }}

    # Empty DACL must be rejected
    $script:FakeAcl = [PSCustomObject]@{{ Owner='BUILTIN\\Administrators'; AreAccessRulesProtected=$true; Access=@() }}
    try {{ Assert-SafeDirectoryAcl -DirectoryPath '{user_dir}'; throw 'UNEXPECTED_PASS_7' }} catch {{ if ($_.Exception.Message -notmatch 'missing or empty DACL') {{ throw }} }}

    Write-Output 'ACL_CHECKS_OK'
    """
    mock_acl_proc = _run_powershell(["-Command", ps_acl_checks])
    assert mock_acl_proc.returncode == 0, mock_acl_proc.stderr + mock_acl_proc.stdout
    assert "ACL_CHECKS_OK" in mock_acl_proc.stdout


def test_installer_staged_replacement_preserves_and_rolls_back_previous_install(tmp_path: Path) -> None:
    import json

    staging_root = tmp_path / "staging"
    staging_root.mkdir()

    helper_bytes = b"print('good helper')\n"
    py_bytes = b"MZ-fake-python"
    pth_bytes = b"python313.zip\r\n.\r\nDLLs\r\n"
    good_helper_sha = hashlib.sha256(helper_bytes).hexdigest()
    good_py_sha = hashlib.sha256(py_bytes).hexdigest()
    good_pth_sha = hashlib.sha256(pth_bytes).hexdigest()

    def _make_stage(name: str, *, bad_manifest: bool = False) -> Path:
        w = staging_root / name
        (w / "runtime_py").mkdir(parents=True)
        (w / "mytunnel_helper.py").write_bytes(helper_bytes)
        (w / "runtime_py" / "python.exe").write_bytes(py_bytes)
        (w / "runtime_py" / "python313._pth").write_bytes(pth_bytes)
        (w / "install_manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "files": {
                        "mytunnel_helper.py": good_helper_sha,
                        "runtime_py/python.exe": ("0" * 64) if bad_manifest else good_py_sha,
                        "runtime_py/python313._pth": good_pth_sha,
                    },
                }
            ),
            encoding="utf-8",
        )
        return w

    def _reset_target(target: Path, marker: str = "previous-verified-version") -> None:
        if target.exists():
            import shutil
            shutil.rmtree(target)
        target.mkdir()
        (target / "old_marker.txt").write_text(marker, encoding="utf-8")

    target_dir = tmp_path / "install_target"

    # (a) Failure moving old installation (Target -> backup) keeps Target intact
    _reset_target(target_dir, "marker-a")
    work_a = _make_stage("work_a")
    ps_fail_move_old = f"""
    . '{INSTALLER_SCRIPT}'
    function Assert-SafeDirectoryAcl {{ param($DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param($DirectoryPath) }}
    function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
    function Move-Item {{
        param([string]$LiteralPath, [string]$Destination, [switch]$Force, [string]$ErrorAction)
        if ($LiteralPath -eq '{target_dir}') {{ throw 'Simulated lock moving old installation' }}
        Microsoft.PowerShell.Management\\Move-Item -LiteralPath $LiteralPath -Destination $Destination -ErrorAction Stop
    }}
    $threw = $false
    try {{
        Install-StagedDirectoryWithRollback -WorkStageDir '{work_a}' -TargetInstallDir '{target_dir}' -StagingRootDir '{staging_root}' -ExpectedHelperSha256 '{good_helper_sha}'
    }} catch {{ $threw = $true }}
    if (-not $threw) {{ throw 'Expected move-old failure' }}
    Write-Output 'MOVE_OLD_FAIL_OK'
    """
    r_a = _run_powershell(["-Command", ps_fail_move_old])
    assert r_a.returncode == 0, r_a.stderr + r_a.stdout
    assert (target_dir / "old_marker.txt").read_text(encoding="utf-8") == "marker-a"
    assert work_a.exists()

    # (b) Failure moving new installation (WorkStage -> Target) restores Target from backup
    _reset_target(target_dir, "marker-b")
    work_b = _make_stage("work_b")
    ps_fail_move_new = f"""
    . '{INSTALLER_SCRIPT}'
    function Assert-SafeDirectoryAcl {{ param($DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param($DirectoryPath) }}
    function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
    function Move-Item {{
        param([string]$LiteralPath, [string]$Destination, [switch]$Force, [string]$ErrorAction)
        if ($LiteralPath -eq '{work_b}') {{ throw 'Simulated error moving new installation' }}
        Microsoft.PowerShell.Management\\Move-Item -LiteralPath $LiteralPath -Destination $Destination -ErrorAction Stop
    }}
    $threw = $false
    try {{
        Install-StagedDirectoryWithRollback -WorkStageDir '{work_b}' -TargetInstallDir '{target_dir}' -StagingRootDir '{staging_root}' -ExpectedHelperSha256 '{good_helper_sha}'
    }} catch {{ $threw = $true }}
    if (-not $threw) {{ throw 'Expected move-new failure' }}
    Write-Output 'MOVE_NEW_FAIL_OK'
    """
    r_b = _run_powershell(["-Command", ps_fail_move_new])
    assert r_b.returncode == 0, r_b.stderr + r_b.stdout
    assert (target_dir / "old_marker.txt").read_text(encoding="utf-8") == "marker-b"
    assert not list(staging_root.glob("backup_*"))

    # (c) Failure applying ACLs rolls back incomplete Target and restores backup
    _reset_target(target_dir, "marker-c")
    work_c = _make_stage("work_c")
    ps_fail_acl = f"""
    . '{INSTALLER_SCRIPT}'
    function Assert-SafeDirectoryAcl {{ param($DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param($DirectoryPath) throw 'Simulated icacls failure' }}
    function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
    $threw = $false
    try {{
        Install-StagedDirectoryWithRollback -WorkStageDir '{work_c}' -TargetInstallDir '{target_dir}' -StagingRootDir '{staging_root}' -ExpectedHelperSha256 '{good_helper_sha}'
    }} catch {{ $threw = $true }}
    if (-not $threw) {{ throw 'Expected Set-ProtectedDirectoryAcl failure' }}
    Write-Output 'ACL_FAIL_OK'
    """
    r_c = _run_powershell(["-Command", ps_fail_acl])
    assert r_c.returncode == 0, r_c.stderr + r_c.stdout
    assert (target_dir / "old_marker.txt").read_text(encoding="utf-8") == "marker-c"
    assert not list(staging_root.glob("backup_*"))

    # (d) Failure during post-install verification (tampered manifest hash) rolls back to backup
    _reset_target(target_dir, "marker-d")
    work_d = _make_stage("work_d", bad_manifest=True)
    ps_rollback = f"""
    . '{INSTALLER_SCRIPT}'
    function Assert-SafeDirectoryAcl {{ param($DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param($DirectoryPath) }}
    function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
    $failedAsExpected = $false
    try {{
        Install-StagedDirectoryWithRollback -WorkStageDir '{work_d}' -TargetInstallDir '{target_dir}' -StagingRootDir '{staging_root}' -ExpectedHelperSha256 '{good_helper_sha}'
    }} catch {{
        $failedAsExpected = $true
    }}
    if (-not $failedAsExpected) {{ throw 'Expected verification failure to trigger rollback' }}
    Write-Output 'ROLLBACK_TRIGGERED'
    """
    r_d = _run_powershell(["-Command", ps_rollback])
    assert r_d.returncode == 0, r_d.stderr + r_d.stdout
    assert (target_dir / "old_marker.txt").read_text(encoding="utf-8") == "marker-d"
    assert not list(staging_root.glob("backup_*"))

    # (e) Failure restoring previous installation preserves backup_* cleanly and throws explicit path
    _reset_target(target_dir, "marker-e")
    work_e = _make_stage("work_e", bad_manifest=True)
    ps_fail_restore = f"""
    . '{INSTALLER_SCRIPT}'
    function Assert-SafeDirectoryAcl {{ param($DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param($DirectoryPath) }}
    function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
    function Move-Item {{
        param([string]$LiteralPath, [string]$Destination, [switch]$Force, [string]$ErrorAction)
        if ($LiteralPath -like '*backup_*' -and $Destination -eq '{target_dir}') {{
            throw 'Simulated rollback restore failure'
        }}
        Microsoft.PowerShell.Management\\Move-Item -LiteralPath $LiteralPath -Destination $Destination -ErrorAction Stop
    }}
    $msg = ''
    try {{
        Install-StagedDirectoryWithRollback -WorkStageDir '{work_e}' -TargetInstallDir '{target_dir}' -StagingRootDir '{staging_root}' -ExpectedHelperSha256 '{good_helper_sha}'
    }} catch {{
        $msg = $_.Exception.Message
    }}
    if ($msg -notmatch 'Rollback failed' -or $msg -notmatch 'backup preserved at') {{
        throw "Expected explicit rollback preservation message, got: $msg"
    }}
    Write-Output 'RESTORE_FAIL_REPORTED_OK'
    """
    r_e = _run_powershell(["-Command", ps_fail_restore])
    assert r_e.returncode == 0, r_e.stderr + r_e.stdout
    preserved_backups = list(staging_root.glob("backup_*"))
    assert len(preserved_backups) == 1
    assert (preserved_backups[0] / "old_marker.txt").read_text(encoding="utf-8") == "marker-e"
    import shutil
    shutil.rmtree(preserved_backups[0])

    # (f) Valid replacement updates target_dir and removes backup directory cleanly
    _reset_target(target_dir, "marker-f")
    work_good = _make_stage("work_good", bad_manifest=False)
    ps_success = f"""
    . '{INSTALLER_SCRIPT}'
    function Assert-SafeDirectoryAcl {{ param($DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param($DirectoryPath) }}
    function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
    Install-StagedDirectoryWithRollback -WorkStageDir '{work_good}' -TargetInstallDir '{target_dir}' -StagingRootDir '{staging_root}' -ExpectedHelperSha256 '{good_helper_sha}'
    Write-Output 'REPLACE_OK'
    """
    ok_proc = _run_powershell(["-Command", ps_success])
    assert ok_proc.returncode == 0, ok_proc.stderr + ok_proc.stdout
    assert "REPLACE_OK" in ok_proc.stdout
    assert not (target_dir / "old_marker.txt").exists()
    assert (target_dir / "mytunnel_helper.py").read_bytes() == helper_bytes
    assert not list(staging_root.glob("backup_*"))


def test_installer_manifest_utf8_no_bom_compatible_with_python_verifier(tmp_path: Path) -> None:
    """H-1 regression: installer writes UTF-8 without BOM and Python consumes exact bytes."""
    from core import elevation_bridge as eb

    pf_root = tmp_path / "ProgramFiles"
    install_root = pf_root / "MyTunnel"
    runtime_dir = install_root / "runtime_py"
    runtime_dir.mkdir(parents=True)

    helper_bytes = b"print('mytunnel helper')\n"
    py_bytes = b"MZ-fake-python"
    pth_bytes = b"python313.zip\r\n.\r\nDLLs\r\n"
    (install_root / "mytunnel_helper.py").write_bytes(helper_bytes)
    (runtime_dir / "python.exe").write_bytes(py_bytes)
    (runtime_dir / "python313._pth").write_bytes(pth_bytes)

    helper_sha = hashlib.sha256(helper_bytes).hexdigest()
    py_sha = hashlib.sha256(py_bytes).hexdigest()
    pth_sha = hashlib.sha256(pth_bytes).hexdigest()
    manifest_path = install_root / "install_manifest.json"

    # Generate manifest via the installer's actual PowerShell writer function
    ps_write = f"""
    . '{INSTALLER_SCRIPT}'
    $manifestFiles = @{{
        'mytunnel_helper.py' = '{helper_sha}'
        'runtime_py/python.exe' = '{py_sha}'
        'runtime_py/python313._pth' = '{pth_sha}'
    }}
    $manifestObj = @{{
        schema_version = 1
        installed_utc  = '2026-12-23T00:00:00Z'
        helper_sha256  = '{helper_sha}'
        files          = $manifestFiles
    }}
    Write-ManifestJsonNoBom -ManifestPath '{manifest_path}' -ManifestObject $manifestObj
    $parsed = Read-ManifestJsonStrictNoBom -ManifestPath '{manifest_path}'
    if ($parsed.helper_sha256 -ne '{helper_sha}') {{ throw 'Manifest roundtrip mismatch' }}
    Write-Output 'MANIFEST_NO_BOM_OK'
    """
    proc_w = _run_powershell(["-Command", ps_write])
    assert proc_w.returncode == 0, proc_w.stderr + proc_w.stdout
    assert "MANIFEST_NO_BOM_OK" in proc_w.stdout

    raw_bytes = manifest_path.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf")

    # Verify Python's verify_protected_helper_installation consumes the exact installer bytes
    info = eb.verify_protected_helper_installation(
        install_root=install_root,
        program_files_root=pf_root,
        expected_helper_sha256=helper_sha,
        acl_check_fn=lambda _p: None,
        file_bytes_fn=lambda p: p.read_bytes(),
    )
    assert info.helper_sha256 == helper_sha
    assert info.verified_file_count == 3

    # Verify installer strict reader rejects a BOM-prefixed manifest (same rule as Python)
    bom_manifest = tmp_path / "bom_manifest.json"
    bom_manifest.write_bytes(b"\xef\xbb\xbf" + raw_bytes)
    ps_bom = f"""
    . '{INSTALLER_SCRIPT}'
    try {{
        $null = Read-ManifestJsonStrictNoBom -ManifestPath '{bom_manifest}'
        throw 'UNEXPECTED_BOM_ACCEPT'
    }} catch {{
        if ($_.Exception.Message -notmatch 'without BOM') {{ throw }}
    }}
    Write-Output 'BOM_REJECTED_OK'
    """
    proc_bom = _run_powershell(["-Command", ps_bom])
    assert proc_bom.returncode == 0, proc_bom.stderr + proc_bom.stdout
    assert "BOM_REJECTED_OK" in proc_bom.stdout


def test_m2_m3_installer_zip_validation_signer_icacls_and_extra_files(tmp_path: Path) -> None:
    """M-2 & M-3 regressions: ZIP entry validation, exact Authenticode CN/O, trusted icacls,
    exact python313._pth lines, ADS rejection, SourcePythonDir containment, and extra files."""
    import zipfile

    # 1. Valid ZIP extracts cleanly; hostile ZIPs fail before extracting any file
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("python313.zip", b"PK-dummy")
        zf.writestr("LICENSE.txt", b"ok")
    good_dst = tmp_path / "good_dst"
    good_dst.mkdir()
    r_good = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"function New-SecureProgramFilesDir {{ param($DirectoryPath) New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null }}; "
            f"Expand-ValidatedPythonZip -ZipPath '{good_zip}' -DestinationDir '{good_dst}'; "
            f"Write-Output 'ZIP_OK'",
        ]
    )
    assert r_good.returncode == 0, r_good.stderr + r_good.stdout
    assert (good_dst / "LICENSE.txt").read_bytes() == b"ok"

    bad_zip_cases = [
        ("traversal", "../evil.dll", b"x", 0),
        ("rooted", "/evil.dll", b"x", 0),
        ("drive", "C:/evil.dll", b"x", 0),
        ("ads", "file.txt:stream", b"x", 0),
        ("symlink", "link.dll", b"x", 0xA1FF0000),
        ("reparse", "rep.dll", b"x", 0x0400),
        ("py_drop", "sitecustomize.py", b"print(1)", 0),
        ("oversized", "big.bin", b"A" * 1024, 0),
    ]
    for label, entry_name, data, ext_attr in bad_zip_cases:
        zpath = tmp_path / f"bad_{label}.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            info = zipfile.ZipInfo(entry_name)
            info.external_attr = ext_attr
            zf.writestr(info, data)
        dst = tmp_path / f"dst_{label}"
        dst.mkdir()
        max_b = 128 if label == "oversized" else 67108864
        r_bad = _run_powershell(
            [
                "-Command",
                f". '{INSTALLER_SCRIPT}'; "
                f"function New-SecureProgramFilesDir {{ param($DirectoryPath) New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null }}; "
                f"Expand-ValidatedPythonZip -ZipPath '{zpath}' -DestinationDir '{dst}' -MaxEntryBytes {max_b}",
            ]
        )
        assert r_bad.returncode != 0, f"Expected failure for ZIP case {label}"
        assert not list(dst.iterdir()), f"Hostile ZIP case {label} wrote output files!"

    # Duplicate entry check
    dup_zip = tmp_path / "dup.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("a.txt", b"1")
        zf.writestr("a.txt", b"2")
    dup_dst = tmp_path / "dup_dst"
    dup_dst.mkdir()
    r_dup = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Expand-ValidatedPythonZip -ZipPath '{dup_zip}' -DestinationDir '{dup_dst}'",
        ]
    )
    assert r_dup.returncode != 0
    assert "duplicate" in (r_dup.stderr + r_dup.stdout).lower()

    # 2. Exact Authenticode CN/O checks (no wildcard matching) on real host binaries + spoofed subject
    py_base = Path(sys.base_prefix)
    real_py = py_base / "python.exe"
    real_vc = py_base / "vcruntime140.dll"
    if real_py.exists() and real_vc.exists():
        r_sig = _run_powershell(
            [
                "-Command",
                f". '{INSTALLER_SCRIPT}'; "
                f"Assert-AuthenticodeSigner -BinaryPath '{real_py}' -AllowedSigners @('Python Software Foundation'); "
                f"Assert-AuthenticodeSigner -BinaryPath '{real_vc}' -AllowedSigners @('Microsoft Corporation'); "
                f"try {{ Assert-AuthenticodeSigner -BinaryPath '{real_py}' -AllowedSigners @('Microsoft Corporation'); throw 'BAD_MS' }} catch {{ if ($_.Exception.Message -notmatch 'exact CN/O') {{ throw }} }}; "
                f"try {{ Assert-AuthenticodeSigner -BinaryPath '{real_vc}' -AllowedSigners @('Python Software Foundation'); throw 'BAD_PSF' }} catch {{ if ($_.Exception.Message -notmatch 'exact CN/O') {{ throw }} }}; "
                f"function Get-AuthenticodeSignature {{ param($LiteralPath) [PSCustomObject]@{{ Status = [System.Management.Automation.SignatureStatus]::Valid; SignerCertificate = [PSCustomObject]@{{ Thumbprint = 'ABCD'; Subject = 'CN=Evil Microsoft Corporation Impostor, O=Bad Corp' }} }} }}; "
                f"try {{ Assert-AuthenticodeSigner -BinaryPath '{real_py}' -AllowedSigners @('Microsoft Corporation'); throw 'SPOOF_PASS' }} catch {{ if ($_.Exception.Message -notmatch 'exact CN/O') {{ throw }} }}; "
                f"Write-Output 'EXACT_SIGNER_OK'",
            ]
        )
        assert r_sig.returncode == 0, r_sig.stderr + r_sig.stdout
        assert "EXACT_SIGNER_OK" in r_sig.stdout

    # 3. Trusted icacls path, exact _pth validation, extra-file detection, disallowed runtime files, ADS
    rt_dir = tmp_path / "rt_check"
    rt_dir.mkdir()
    pth_ok = rt_dir / "python313._pth"
    pth_ok.write_bytes(b"python313.zip\r\n.\r\nDLLs\r\n")
    pth_bad = rt_dir / "bad._pth"
    pth_bad.write_bytes(b"python313.zip\r\n.\r\nC:\\evil\r\n")
    (rt_dir / "rogue.py").write_text("print(1)\n", encoding="utf-8")

    r_m3 = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"$ic = Get-TrustedIcaclsPath; "
            f"if ($ic -notmatch '\\\\System32\\\\icacls\\.exe$') {{ throw \"Unexpected icacls: $ic\" }}; "
            f"Assert-ExactPythonPthFile -PthPath '{pth_ok}'; "
            f"try {{ Assert-ExactPythonPthFile -PthPath '{pth_bad}'; throw 'PTH_BAD_PASS' }} catch {{ if ($_.Exception.Message -notmatch 'does not match expected') {{ throw }} }}; "
            f"try {{ Assert-NoUnexpectedRuntimeFiles -RuntimeStageDir '{rt_dir}'; throw 'PY_PASS' }} catch {{ if ($_.Exception.Message -notmatch 'Disallowed file') {{ throw }} }}; "
            f"try {{ Assert-ExpectedFileSetOnly -RootDir '{rt_dir}' -AllowedRelativePaths @('python313._pth'); throw 'EXTRA_PASS' }} catch {{ if ($_.Exception.Message -notmatch 'Unexpected extra file') {{ throw }} }}; "
            f"try {{ Assert-ProtectedPathPrefix -CandidatePath 'C:\\Program Files\\MyTunnel:ads' -RequiredParentRoot 'C:\\Program Files' -Label 'ADS'; throw 'ADS_PASS' }} catch {{ if ($_.Exception.Message -notmatch 'alternate data stream') {{ throw }} }}; "
            f"Write-Output 'M3_PS_OK'",
        ]
    )
    assert r_m3.returncode == 0, r_m3.stderr + r_m3.stdout
    assert "M3_PS_OK" in r_m3.stdout

    # 4. SourcePythonDir outside StagingRoot fails closed
    fake_hash = "a" * 64
    r_src = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            r"C:\Program Files\MyTunnel_Staging\elevated_helper.py",
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            fake_hash,
            "-SourcePythonDir",
            str(tmp_path),
            "-ExpectedStdlibSha256",
            fake_hash,
        ]
    )
    assert r_src.returncode != 0
    assert "SourcePythonDir" in (r_src.stderr + r_src.stdout) or "InstallerScriptPath" in (r_src.stderr + r_src.stdout)

    # 5. Add-Type failure is NOT suppressed (uses -ErrorAction Stop)
    script_text = INSTALLER_SCRIPT.read_text(encoding="utf-8")
    assert "Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop" in script_text
    assert "SilentlyContinue" not in script_text.split("function ")[0]


def test_embed_runtime_normalization_with_verified_python313_zip_and_bridge_verifier(tmp_path: Path) -> None:
    """End-to-end normalization test against the verified CPython 3.13.17 embeddable ZIP
    (strictly inside tmp_path; never writes to Program Files/ProgramData)."""
    import json
    from core import elevation_bridge as eb

    embed_zip = (
        Path(__file__).resolve().parent.parent
        / "native"
        / "build"
        / "artifacts"
        / "python-3.13.17-embed-amd64.zip"
    )
    if not embed_zip.exists():
        pytest.skip("Verified python-3.13.17-embed-amd64.zip not present in native/build/artifacts/.")

    expected_zip_sha = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38"
    assert hashlib.sha256(embed_zip.read_bytes()).hexdigest() == expected_zip_sha

    pf_root = tmp_path / "ProgramFiles"
    install_root = pf_root / "MyTunnel"
    work_stage = tmp_path / "work_stage"
    runtime_stage = work_stage / "runtime_py"
    raw_extract = tmp_path / "raw_extract"
    license_dst = tmp_path / "licenses" / "python313" / "LICENSE.txt"
    work_stage.mkdir(parents=True)
    runtime_stage.mkdir(parents=True)
    raw_extract.mkdir(parents=True)

    helper_bytes = b"print('mytunnel test helper')\n"
    helper_sha = hashlib.sha256(helper_bytes).hexdigest()
    (work_stage / "mytunnel_helper.py").write_bytes(helper_bytes)

    ps_norm = f"""
    . '{INSTALLER_SCRIPT}'
    function New-SecureProgramFilesDir {{
        param([string]$DirectoryPath)
        if (-not (Test-Path -LiteralPath $DirectoryPath)) {{
            New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null
        }}
    }}
    $null = Assert-FileSha256 -FilePath '{embed_zip}' -ExpectedSha256 '{expected_zip_sha}' -Label 'PythonEmbedZip'
    Expand-ValidatedPythonZip -ZipPath '{embed_zip}' -DestinationDir '{raw_extract}'
    Normalize-ValidatedPythonEmbedRuntimeLayout `
        -RawExtractDir '{raw_extract}' `
        -RuntimeStageDir '{runtime_stage}' `
        -LicenseDestinationPath '{license_dst}'
    Remove-Item -LiteralPath '{raw_extract}' -Recurse -Force
    Assert-NormalizedPythonRuntimeLayout -RuntimeDir '{runtime_stage}'

    $manifestFiles = @{{}}
    Get-ChildItem -LiteralPath '{work_stage}' -Recurse -File | Sort-Object FullName | ForEach-Object {{
        $rel = $_.FullName.Substring('{work_stage}'.Length + 1).Replace('\\', '/')
        $manifestFiles[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }}
    $manifestObj = @{{
        schema_version = 1
        installed_utc  = '2026-12-23T00:00:00Z'
        helper_sha256  = '{helper_sha}'
        files          = $manifestFiles
    }}
    Write-ManifestJsonNoBom -ManifestPath '{work_stage}\\install_manifest.json' -ManifestObject $manifestObj
    Write-Output 'EMBED_NORM_OK'
    """
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_norm],
        shell=False,
        capture_output=True,
        text=True,
        timeout=60.0,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "EMBED_NORM_OK" in proc.stdout
    assert not raw_extract.exists()

    # Exact root files and single DLLs subdir
    root_files = sorted(p.name for p in runtime_stage.iterdir() if p.is_file())
    root_dirs = sorted(p.name for p in runtime_stage.iterdir() if p.is_dir())
    assert root_files == [
        "python.exe",
        "python313._pth",
        "python313.dll",
        "python313.zip",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
    ]
    assert root_dirs == ["DLLs"]

    # Excluded files absent from runtime_py and install root; LICENSE.txt stored separately
    assert not (runtime_stage / "pythonw.exe").exists()
    assert not (runtime_stage / "python.cat").exists()
    assert not (runtime_stage / "LICENSE.txt").exists()
    assert not (work_stage / "LICENSE.txt").exists()
    assert license_dst.exists() and license_dst.stat().st_size == 33861

    # All 25 DLL/PYD entries present in DLLs (including python3.dll, _ctypes.pyd, libffi-8.dll)
    dll_files = sorted(p.name for p in (runtime_stage / "DLLs").iterdir() if p.is_file())
    assert len(dll_files) == 25
    assert "python3.dll" in dll_files
    assert "_ctypes.pyd" in dll_files
    assert "libffi-8.dll" in dll_files
    assert "python313.dll" not in dll_files
    assert "vcruntime140.dll" not in dll_files
    assert "vcruntime140_1.dll" not in dll_files

    # Exact strict ASCII CRLF no-BOM _pth
    pth_bytes = (runtime_stage / "python313._pth").read_bytes()
    assert pth_bytes == b"python313.zip\r\n.\r\nDLLs\r\n"

    # Manifest matches normalized output exactly (1 helper + 6 root + 25 DLLs = 32 files)
    manifest_raw = (work_stage / "install_manifest.json").read_bytes()
    assert not manifest_raw.startswith(b"\xef\xbb\xbf")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    assert len(manifest["files"]) == 32
    assert "runtime_py/DLLs/python3.dll" in manifest["files"]
    assert "runtime_py/pythonw.exe" not in manifest["files"]
    assert "runtime_py/python.cat" not in manifest["files"]
    assert "runtime_py/LICENSE.txt" not in manifest["files"]
    assert "LICENSE.txt" not in manifest["files"]
    for rel, expected_sha in manifest["files"].items():
        actual_sha = hashlib.sha256((work_stage / rel).read_bytes()).hexdigest()
        assert actual_sha == expected_sha, f"Manifest hash mismatch for {rel}"

    # Verify unmodified core.elevation_bridge verifies the normalized installation cleanly
    pf_root.mkdir(parents=True)
    work_stage.rename(install_root)
    info = eb.verify_protected_helper_installation(
        install_root=install_root,
        program_files_root=pf_root,
        expected_helper_sha256=helper_sha,
        acl_check_fn=lambda _p: None,
        file_bytes_fn=lambda p: p.read_bytes(),
    )
    assert info.helper_sha256 == helper_sha
    assert info.verified_file_count == 32


def test_embed_runtime_normalization_negative_cases_and_rollback(tmp_path: Path) -> None:
    """Reject missing DLL, unexpected file, duplicate entry, reparse point, unexpected subdir,
    wrong signer, invalid PE arch, and verify failed normalization preserves existing install."""
    import shutil
    import zipfile

    expected_root_copy = [
        "python.exe",
        "python313.dll",
        "python313.zip",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
    ]
    expected_dlls = [
        "_asyncio.pyd",
        "_bz2.pyd",
        "_ctypes.pyd",
        "_decimal.pyd",
        "_elementtree.pyd",
        "_hashlib.pyd",
        "_lzma.pyd",
        "_multiprocessing.pyd",
        "_overlapped.pyd",
        "_queue.pyd",
        "_socket.pyd",
        "_sqlite3.pyd",
        "_ssl.pyd",
        "_uuid.pyd",
        "_wmi.pyd",
        "_zoneinfo.pyd",
        "libcrypto-3.dll",
        "libffi-8.dll",
        "libssl-3.dll",
        "pyexpat.pyd",
        "python3.dll",
        "select.pyd",
        "sqlite3.dll",
        "unicodedata.pyd",
        "winsound.pyd",
    ]

    def _populate_raw(d: Path) -> None:
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        for name in expected_root_copy + expected_dlls + ["pythonw.exe", "python.cat", "LICENSE.txt", "python313._pth"]:
            (d / name).write_bytes(b"dummy-data")

    def _run_norm(raw_d: Path, rt_d: Path, lic_p: Path) -> subprocess.CompletedProcess[str]:
        return _run_powershell(
            [
                "-Command",
                f". '{INSTALLER_SCRIPT}'; "
                f"function New-SecureProgramFilesDir {{ param($DirectoryPath) if (-not (Test-Path -LiteralPath $DirectoryPath)) {{ New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null }} }}; "
                f"Normalize-ValidatedPythonEmbedRuntimeLayout -RawExtractDir '{raw_d}' -RuntimeStageDir '{rt_d}' -LicenseDestinationPath '{lic_p}'",
            ]
        )

    # 1. Missing required DLL rejected
    r_raw = tmp_path / "case_missing_dll"
    r_rt = tmp_path / "work_missing_dll" / "runtime_py"
    r_rt.mkdir(parents=True)
    _populate_raw(r_raw)
    (r_raw / "libffi-8.dll").unlink()
    res = _run_norm(r_raw, r_rt, tmp_path / "lic1" / "LICENSE.txt")
    assert res.returncode != 0
    assert "missing required dll/pyd" in (res.stderr + res.stdout).lower()

    # 2. Unexpected file rejected (never silently skipped)
    r_raw2 = tmp_path / "case_extra_file"
    r_rt2 = tmp_path / "work_extra_file" / "runtime_py"
    r_rt2.mkdir(parents=True)
    _populate_raw(r_raw2)
    (r_raw2 / "unexpected.dll").write_bytes(b"bad")
    res2 = _run_norm(r_raw2, r_rt2, tmp_path / "lic2" / "LICENSE.txt")
    assert res2.returncode != 0
    assert "unexpected file" in (res2.stderr + res2.stdout).lower()

    # 3. Unexpected subdirectory rejected
    r_raw3 = tmp_path / "case_subdir"
    r_rt3 = tmp_path / "work_subdir" / "runtime_py"
    r_rt3.mkdir(parents=True)
    _populate_raw(r_raw3)
    (r_raw3 / "extra_dir").mkdir()
    res3 = _run_norm(r_raw3, r_rt3, tmp_path / "lic3" / "LICENSE.txt")
    assert res3.returncode != 0
    assert "unexpected subdirectory" in (res3.stderr + res3.stdout).lower()

    # 4. Duplicate ZIP entry (case-insensitive) rejected
    dup_zip = tmp_path / "dup_embed.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("libffi-8.dll", b"1")
        zf.writestr("LIBFFI-8.DLL", b"2")
    dup_dst = tmp_path / "dup_embed_dst"
    dup_dst.mkdir()
    res4 = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Expand-ValidatedPythonZip -ZipPath '{dup_zip}' -DestinationDir '{dup_dst}'",
        ]
    )
    assert res4.returncode != 0
    assert "duplicate" in (res4.stderr + res4.stdout).lower()

    # 5. Real NTFS reparse point (junction) inside raw extract rejected
    r_raw5 = tmp_path / "case_reparse"
    r_rt5 = tmp_path / "work_reparse" / "runtime_py"
    r_rt5.mkdir(parents=True)
    _populate_raw(r_raw5)
    j_target = tmp_path / "j_target"
    j_target.mkdir()
    j_link = r_raw5 / "junction_entry"
    mk = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(j_link), str(j_target)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if mk.returncode == 0:
        try:
            res5 = _run_norm(r_raw5, r_rt5, tmp_path / "lic5" / "LICENSE.txt")
            assert res5.returncode != 0
            assert "reparse point" in (res5.stderr + res5.stdout).lower()
        finally:
            subprocess.run(["cmd.exe", "/c", "rmdir", str(j_link)], shell=False, check=False)

    # 6. Incorrect signer & non-PE64 binary rejected by Assert-NormalizedPythonRuntimeLayout
    r_bad_rt = tmp_path / "case_bad_signer_rt"
    r_bad_rt_dlls = r_bad_rt / "DLLs"
    r_bad_rt_dlls.mkdir(parents=True)
    for name in expected_root_copy:
        (r_bad_rt / name).write_bytes(b"PK-data" if name.endswith(".zip") else b"not-pe64")
    (r_bad_rt / "python313._pth").write_bytes(b"python313.zip\r\n.\r\nDLLs\r\n")
    for name in expected_dlls:
        (r_bad_rt_dlls / name).write_bytes(b"not-pe64")

    res_pe = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}; "
            f"Assert-NormalizedPythonRuntimeLayout -RuntimeDir '{r_bad_rt}'",
        ]
    )
    assert res_pe.returncode != 0
    assert "pe" in (res_pe.stderr + res_pe.stdout).lower()

    res_sig = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"function Assert-Pe64Binary {{ param($BinaryPath) }}; "
            f"function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) throw 'Untrusted signer simulated' }}; "
            f"Assert-NormalizedPythonRuntimeLayout -RuntimeDir '{r_bad_rt}'",
        ]
    )
    assert res_sig.returncode != 0
    assert "untrusted signer" in (res_sig.stderr + res_sig.stdout).lower()

    # 7. Failed normalization leaves existing installation untouched and cleans staging
    existing_install = tmp_path / "existing_install"
    existing_install.mkdir()
    (existing_install / "sentinel.txt").write_text("stay-intact", encoding="utf-8")
    r_fail_raw = tmp_path / "case_rb_raw"
    _populate_raw(r_fail_raw)
    (r_fail_raw / "rogue.exe").write_bytes(b"bad")
    r_fail_work = tmp_path / "case_rb_work"
    r_fail_rt = r_fail_work / "runtime_py"
    r_fail_rt.mkdir(parents=True)

    ps_rb = f"""
    . '{INSTALLER_SCRIPT}'
    function New-SecureProgramFilesDir {{ param($DirectoryPath) if (-not (Test-Path -LiteralPath $DirectoryPath)) {{ New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null }} }}
    $threw = $false
    try {{
        try {{
            Normalize-ValidatedPythonEmbedRuntimeLayout -RawExtractDir '{r_fail_raw}' -RuntimeStageDir '{r_fail_rt}' -LicenseDestinationPath '{tmp_path}\\lic_rb\\LICENSE.txt'
        }} finally {{
            if (Test-Path -LiteralPath '{r_fail_raw}') {{ Remove-Item -LiteralPath '{r_fail_raw}' -Recurse -Force -ErrorAction SilentlyContinue }}
        }}
        Install-StagedDirectoryWithRollback -WorkStageDir '{r_fail_work}' -TargetInstallDir '{existing_install}' -StagingRootDir '{tmp_path}' -ExpectedHelperSha256 '{'a' * 64}'
    }} catch {{
        $threw = $true
        if (Test-Path -LiteralPath '{r_fail_work}') {{ Remove-Item -LiteralPath '{r_fail_work}' -Recurse -Force -ErrorAction SilentlyContinue }}
    }}
    if (-not $threw) {{ throw 'Expected normalization failure' }}
    Write-Output 'NORM_ROLLBACK_OK'
    """
    res_rb = _run_powershell(["-Command", ps_rb])
    assert res_rb.returncode == 0, res_rb.stderr + res_rb.stdout
    assert "NORM_ROLLBACK_OK" in res_rb.stdout
    assert (existing_install / "sentinel.txt").read_text(encoding="utf-8") == "stay-intact"
    assert not r_fail_raw.exists()
    assert not r_fail_work.exists()


def test_transactional_license_staging_rollback_idempotency_and_cleanup(tmp_path: Path) -> None:
    """Round 2 regressions against production Invoke-ValidatedInstallTransaction:
    1. Successful install publishes verified LICENSE.txt and cleans temp dirs.
    2. Normalization failure cleans raw + temp license staging, preserves existing license.
    3. PE/signature failure after normalization cleans temp license staging, preserves existing license.
    4. Manifest-generation failure cleans temp license staging, preserves existing license.
    5. Installation rollback preserves existing install AND existing published license.
    6. Existing published license is NOT overwritten before Install-StagedDirectoryWithRollback finishes.
    7. Repeated successful installation behaves deterministically/idempotently.
    8. Cleanup failures are NOT silently ignored.
    9. No LICENSE.txt or temporary license path appears in install_manifest.json.
    """
    import json
    import zipfile

    embed_zip = (
        Path(__file__).resolve().parent.parent
        / "native"
        / "build"
        / "artifacts"
        / "python-3.13.17-embed-amd64.zip"
    )
    if not embed_zip.exists():
        pytest.skip("Verified python-3.13.17-embed-amd64.zip not present in native/build/artifacts/.")

    expected_zip_sha = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38"
    assert hashlib.sha256(embed_zip.read_bytes()).hexdigest() == expected_zip_sha

    with zipfile.ZipFile(embed_zip) as zf:
        expected_license_bytes = zf.read("LICENSE.txt")
    expected_license_sha = hashlib.sha256(expected_license_bytes).hexdigest()

    launcher_exe = (
        Path(__file__).resolve().parent.parent
        / "native"
        / "build"
        / "x64"
        / "mytunnel_launcher.exe"
    )
    if not launcher_exe.exists():
        pytest.skip("Built mytunnel_launcher.exe not present in native/build/x64/.")
    expected_launcher_sha = hashlib.sha256(launcher_exe.read_bytes()).hexdigest()

    helper_bytes = b"print('mytunnel tx test helper')\n"
    helper_sha = hashlib.sha256(helper_bytes).hexdigest()
    old_license_bytes = b"OLD-PUBLISHED-LICENSE-SENTINEL\n"

    def _run_tx(scenario: str) -> tuple[subprocess.CompletedProcess[str], Path, Path, Path]:
        case_dir = tmp_path / scenario
        staging_dir = case_dir / "staging"
        install_dir = case_dir / "install"
        staging_dir.mkdir(parents=True)
        staged_helper = staging_dir / "elevated_helper.py"
        staged_helper.write_bytes(helper_bytes)
        published_lic = staging_dir / "licenses" / "python313" / "LICENSE.txt"

        if scenario != "success_first_and_repeat":
            install_dir.mkdir(parents=True)
            (install_dir / "old_install_marker.txt").write_text("old-install", encoding="utf-8")
            published_lic.parent.mkdir(parents=True)
            published_lic.write_bytes(old_license_bytes)

        hook = ""
        if scenario == "norm_failure":
            hook = """
            function Normalize-ValidatedPythonEmbedRuntimeLayout {
                param($RawExtractDir, $RuntimeStageDir, $LicenseDestinationPath)
                Set-Content -LiteralPath $LicenseDestinationPath -Value 'partial-temp' -Encoding ASCII
                throw 'Simulated normalization failure'
            }
            """
        elif scenario == "pe_sig_failure":
            hook = """
            function Assert-NormalizedPythonRuntimeLayout {
                param($RuntimeDir)
                throw 'Simulated PE/signature failure after normalization'
            }
            """
        elif scenario == "manifest_failure":
            hook = """
            function Write-ManifestJsonNoBom {
                param($ManifestPath, $ManifestObject)
                throw 'Simulated manifest write failure'
            }
            """
        elif scenario == "rollback_preserves_license":
            hook = """
            function Install-StagedDirectoryWithRollback {
                param($WorkStageDir, $TargetInstallDir, $StagingRootDir, $ExpectedHelperSha256, $ExpectedLauncherSha256)
                throw 'Simulated installation rollback failure'
            }
            """
        elif scenario == "no_premature_overwrite":
            hook = f"""
            $script:ObservedBeforePublish = ''
            function Install-StagedDirectoryWithRollback {{
                param($WorkStageDir, $TargetInstallDir, $StagingRootDir, $ExpectedHelperSha256, $ExpectedLauncherSha256)
                $script:ObservedBeforePublish = [System.IO.File]::ReadAllText('{published_lic}')
                if ($script:ObservedBeforePublish -ne 'OLD-PUBLISHED-LICENSE-SENTINEL' + "`n") {{
                    throw "PREMATURE_OVERWRITE: got [$($script:ObservedBeforePublish)]"
                }}
                $orig = Get-Command -Name Real-InstallStaged -CommandType Function
                & $orig -WorkStageDir $WorkStageDir -TargetInstallDir $TargetInstallDir -StagingRootDir $StagingRootDir -ExpectedHelperSha256 $ExpectedHelperSha256 -ExpectedLauncherSha256 $ExpectedLauncherSha256
            }}
            """
        elif scenario == "cleanup_failure_surfaced":
            hook = """
            function Remove-SecureTempDirectory {
                param($DirectoryPath, $Label)
                if ($Label -eq 'temporary-license') {
                    throw "Simulated locked temp dir '$DirectoryPath'"
                }
                if (Test-Path -LiteralPath $DirectoryPath) {
                    Remove-Item -LiteralPath $DirectoryPath -Recurse -Force -ErrorAction Stop
                }
            }
            """

        wrap_real = ""
        if scenario == "no_premature_overwrite":
            wrap_real = (
                "Copy-Item -Path Function:\\Install-StagedDirectoryWithRollback "
                "-Destination Function:\\Real-InstallStaged;"
            )

        ps = f"""
        . '{INSTALLER_SCRIPT}'
        {wrap_real}
        function New-SecureProgramFilesDir {{
            param([string]$DirectoryPath)
            if (-not (Test-Path -LiteralPath $DirectoryPath)) {{
                New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null
            }}
        }}
        function Assert-SafeDirectoryAcl {{ param([string]$DirectoryPath) }}
        function Set-ProtectedDirectoryAcl {{ param([string]$DirectoryPath) }}
        {hook}

        function Run-Once {{
            Invoke-ValidatedInstallTransaction `
                -SafeInstallRoot '{install_dir}' `
                -SafeStagingRoot '{staging_dir}' `
                -SafeStagedHelper '{staged_helper}' `
                -ActualHelperHash '{helper_sha}' `
                -UseEmbedZip $true `
                -SafeZipPath '{embed_zip}' `
                -ExpectedZipSha256 '{expected_zip_sha}' `
                -SafeStagedLauncher '{launcher_exe}' `
                -ExpectedLauncherSha256 '{expected_launcher_sha}'
        }}

        if ('{scenario}' -eq 'success_first_and_repeat') {{
            Run-Once
            $h1 = (Get-FileHash -LiteralPath '{published_lic}' -Algorithm SHA256).Hash.ToLowerInvariant()
            $m1 = (Get-FileHash -LiteralPath '{install_dir}\\install_manifest.json' -Algorithm SHA256).Hash.ToLowerInvariant()
            Run-Once
            $h2 = (Get-FileHash -LiteralPath '{published_lic}' -Algorithm SHA256).Hash.ToLowerInvariant()
            Write-Output "LIC_H1=$h1"
            Write-Output "LIC_H2=$h2"
            Write-Output "MANIFEST_H1=$m1"
        }} elseif ('{scenario}' -eq 'no_premature_overwrite') {{
            Run-Once
            Write-Output "NO_PREMATURE_OVERWRITE_OK"
        }} else {{
            $errMsg = ''
            try {{
                Run-Once
                throw 'EXPECTED_FAILURE_DID_NOT_THROW'
            }} catch {{
                $errMsg = $_.Exception.Message
            }}
            Write-Output "CAUGHT_ERR=$errMsg"
        }}
        """
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            shell=False,
            capture_output=True,
            text=True,
            timeout=90.0,
            check=False,
        )
        return proc, staging_dir, install_dir, published_lic

    def _assert_no_temp_dirs(staging_dir: Path) -> None:
        leftovers = [
            p.name
            for p in staging_dir.iterdir()
            if p.name.startswith(("extract_", "license_tmp_", "build_", "backup_"))
        ]
        assert not leftovers, f"Leftover temp staging entries: {leftovers}"
        lic_dir = staging_dir / "licenses" / "python313"
        if lic_dir.exists():
            lic_temps = [p.name for p in lic_dir.iterdir() if p.name != "LICENSE.txt"]
            assert not lic_temps, f"Leftover license temp entries: {lic_temps}"

    def _assert_manifest_excludes_license(install_dir: Path) -> dict:
        raw = (install_dir / "install_manifest.json").read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf")
        data = json.loads(raw.decode("utf-8"))
        for k in data["files"].keys():
            kl = k.lower()
            assert "license" not in kl, f"License leaked into manifest: {k}"
            assert "license_tmp" not in kl, f"Temp license leaked into manifest: {k}"
            assert "extract_" not in kl, f"Temp extract leaked into manifest: {k}"
        assert len(data["files"]) == 33
        assert data["files"]["mytunnel_launcher.exe"] == expected_launcher_sha
        return data

    # 1 + 7 + 9. First successful install & deterministic repeat
    p_ok, st_ok, inst_ok, lic_ok = _run_tx("success_first_and_repeat")
    assert p_ok.returncode == 0, p_ok.stderr + p_ok.stdout
    assert f"LIC_H1={expected_license_sha}" in p_ok.stdout
    assert f"LIC_H2={expected_license_sha}" in p_ok.stdout
    assert lic_ok.read_bytes() == expected_license_bytes
    _assert_no_temp_dirs(st_ok)
    _assert_manifest_excludes_license(inst_ok)

    # 2. Normalization failure
    p_nf, st_nf, inst_nf, lic_nf = _run_tx("norm_failure")
    assert p_nf.returncode == 0, p_nf.stderr + p_nf.stdout
    assert "Simulated normalization failure" in p_nf.stdout
    assert lic_nf.read_bytes() == old_license_bytes
    assert (inst_nf / "old_install_marker.txt").read_text(encoding="utf-8") == "old-install"
    _assert_no_temp_dirs(st_nf)

    # 3. PE/signature failure after normalization
    p_pe, st_pe, inst_pe, lic_pe = _run_tx("pe_sig_failure")
    assert p_pe.returncode == 0, p_pe.stderr + p_pe.stdout
    assert "Simulated PE/signature failure" in p_pe.stdout
    assert lic_pe.read_bytes() == old_license_bytes
    assert (inst_pe / "old_install_marker.txt").read_text(encoding="utf-8") == "old-install"
    _assert_no_temp_dirs(st_pe)

    # 4. Manifest-generation failure
    p_mf, st_mf, inst_mf, lic_mf = _run_tx("manifest_failure")
    assert p_mf.returncode == 0, p_mf.stderr + p_mf.stdout
    assert "Simulated manifest write failure" in p_mf.stdout
    assert lic_mf.read_bytes() == old_license_bytes
    assert (inst_mf / "old_install_marker.txt").read_text(encoding="utf-8") == "old-install"
    _assert_no_temp_dirs(st_mf)

    # 5. Rollback failure preserves existing install AND existing published license
    p_rb, st_rb, inst_rb, lic_rb = _run_tx("rollback_preserves_license")
    assert p_rb.returncode == 0, p_rb.stderr + p_rb.stdout
    assert "Simulated installation rollback failure" in p_rb.stdout
    assert lic_rb.read_bytes() == old_license_bytes
    assert (inst_rb / "old_install_marker.txt").read_text(encoding="utf-8") == "old-install"
    _assert_no_temp_dirs(st_rb)

    # 6. Existing published license is NOT overwritten before install succeeds
    p_np, st_np, inst_np, lic_np = _run_tx("no_premature_overwrite")
    assert p_np.returncode == 0, p_np.stderr + p_np.stdout
    assert "NO_PREMATURE_OVERWRITE_OK" in p_np.stdout
    assert lic_np.read_bytes() == expected_license_bytes
    _assert_no_temp_dirs(st_np)
    _assert_manifest_excludes_license(inst_np)

    # 8. Cleanup failure is NOT silently ignored
    p_cf, st_cf, _inst_cf, _lic_cf = _run_tx("cleanup_failure_surfaced")
    assert p_cf.returncode == 0, p_cf.stderr + p_cf.stdout
    assert "temporary staging cleanup failed" in p_cf.stdout.lower()
    assert "license_tmp_" in p_cf.stdout.lower()
    # Clean up the simulated leftover license_tmp_* created by the mocked cleanup failure
    import shutil
    for leftover in st_cf.glob("license_tmp_*"):
        shutil.rmtree(leftover)


def test_license_publication_failure_recovery_policy(tmp_path: Path) -> None:
    """Round 3 regressions against production Invoke-ValidatedInstallTransaction + Publish-StagedLicenseFile:
    1. Fresh publication succeeds cleanly.
    2. Fresh publication fails post-create/pre-verify -> newly created destination removed & verified absent;
       helper install remains intact and clearly reported as succeeded.
    3. Fresh publication fails AND removal fails -> preserves original error and reports exact retained path.
    4. Existing-license replacement fails -> restores original published license cleanly; helper install stays intact.
    5. Existing-license restoration itself fails (real NTFS exclusive lock) -> preserves LICENSE.txt.bak_* with
       explicit path; helper install stays intact; all other temp artifacts cleaned.
    6. Backup cleanup failure after successful replacement -> surfaces recoverable backup path explicitly;
       helper install succeeded and published license contains new verified bytes.
    """
    import shutil
    import zipfile

    embed_zip = (
        Path(__file__).resolve().parent.parent
        / "native"
        / "build"
        / "artifacts"
        / "python-3.13.17-embed-amd64.zip"
    )
    if not embed_zip.exists():
        pytest.skip("Verified python-3.13.17-embed-amd64.zip not present in native/build/artifacts/.")

    expected_zip_sha = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38"
    assert hashlib.sha256(embed_zip.read_bytes()).hexdigest() == expected_zip_sha

    with zipfile.ZipFile(embed_zip) as zf:
        expected_license_bytes = zf.read("LICENSE.txt")

    launcher_exe = (
        Path(__file__).resolve().parent.parent
        / "native"
        / "build"
        / "x64"
        / "mytunnel_launcher.exe"
    )
    if not launcher_exe.exists():
        pytest.skip("Built mytunnel_launcher.exe not present in native/build/x64/.")
    expected_launcher_sha = hashlib.sha256(launcher_exe.read_bytes()).hexdigest()

    helper_bytes = b"print('mytunnel r3 helper')\n"
    helper_sha = hashlib.sha256(helper_bytes).hexdigest()
    old_license_bytes = b"OLD-R3-PUBLISHED-LICENSE\n"

    def _run_case(scenario: str) -> tuple[subprocess.CompletedProcess[str], Path, Path, Path]:
        case_dir = tmp_path / scenario
        staging_dir = case_dir / "staging"
        install_dir = case_dir / "install"
        staging_dir.mkdir(parents=True)
        staged_helper = staging_dir / "elevated_helper.py"
        staged_helper.write_bytes(helper_bytes)
        published_lic = staging_dir / "licenses" / "python313" / "LICENSE.txt"

        has_existing = scenario in ("replace_fail_restores", "replace_restore_fails_keeps_bak", "backup_cleanup_fails")
        if has_existing:
            install_dir.mkdir(parents=True)
            (install_dir / "previous_marker.txt").write_text("old-r3", encoding="utf-8")
            published_lic.parent.mkdir(parents=True)
            published_lic.write_bytes(old_license_bytes)

        hook = ""
        if scenario == "fresh_verify_fail_removes_new":
            hook = """
            Copy-Item -Path Function:\\Assert-FileSha256 -Destination Function:\\Real-AssertFileSha256
            function Assert-FileSha256 {
                param([string]$FilePath, [string]$ExpectedSha256, [string]$Label)
                if ($Label -eq 'PublishedLicense') {
                    throw 'Simulated post-publish SHA-256 mismatch'
                }
                return (Real-AssertFileSha256 -FilePath $FilePath -ExpectedSha256 $ExpectedSha256 -Label $Label)
            }
            """
        elif scenario == "fresh_verify_and_remove_fail":
            hook = f"""
            Copy-Item -Path Function:\\Assert-FileSha256 -Destination Function:\\Real-AssertFileSha256
            function Assert-FileSha256 {{
                param([string]$FilePath, [string]$ExpectedSha256, [string]$Label)
                if ($Label -eq 'PublishedLicense') {{
                    throw 'Simulated post-publish SHA-256 mismatch'
                }}
                return (Real-AssertFileSha256 -FilePath $FilePath -ExpectedSha256 $ExpectedSha256 -Label $Label)
            }}
            function Remove-Item {{
                [CmdletBinding()]
                param(
                    [Parameter(Position=0, ValueFromPipeline=$true)]$Path,
                    [string]$LiteralPath,
                    [switch]$Recurse,
                    [switch]$Force
                )
                process {{
                    $target = if (-not [string]::IsNullOrEmpty($LiteralPath)) {{ $LiteralPath }} elseif ($Path -is [System.IO.FileSystemInfo]) {{ $Path.FullName }} elseif ($null -ne $Path) {{ [string]$Path }} else {{ '' }}
                    if ($target -eq '{published_lic}') {{
                        throw 'Simulated removal denied on fresh license'
                    }}
                    if (-not [string]::IsNullOrEmpty($LiteralPath)) {{
                        Microsoft.PowerShell.Management\\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -ErrorAction Stop
                    }} else {{
                        Microsoft.PowerShell.Management\\Remove-Item -LiteralPath $target -Recurse:$Recurse -Force:$Force -ErrorAction Stop
                    }}
                }}
            }}
            """
        elif scenario == "replace_fail_restores":
            hook = """
            Copy-Item -Path Function:\\Assert-FileSha256 -Destination Function:\\Real-AssertFileSha256
            function Assert-FileSha256 {
                param([string]$FilePath, [string]$ExpectedSha256, [string]$Label)
                if ($Label -eq 'PublishedLicense') {
                    throw 'Simulated replace post-verify failure'
                }
                return (Real-AssertFileSha256 -FilePath $FilePath -ExpectedSha256 $ExpectedSha256 -Label $Label)
            }
            """
        elif scenario == "replace_restore_fails_keeps_bak":
            hook = f"""
            $script:LockStream = $null
            Copy-Item -Path Function:\\Assert-FileSha256 -Destination Function:\\Real-AssertFileSha256
            function Assert-FileSha256 {{
                param([string]$FilePath, [string]$ExpectedSha256, [string]$Label)
                if ($Label -eq 'PublishedLicense') {{
                    # Real NTFS exclusive lock forces [System.IO.File]::Replace restore to fail cleanly.
                    $script:LockStream = [System.IO.File]::Open('{published_lic}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
                    throw 'Simulated replace verify failure while target locked'
                }}
                return (Real-AssertFileSha256 -FilePath $FilePath -ExpectedSha256 $ExpectedSha256 -Label $Label)
            }}
            """
        elif scenario == "backup_cleanup_fails":
            hook = """
            function Remove-Item {
                [CmdletBinding()]
                param(
                    [Parameter(Position=0, ValueFromPipeline=$true)]$Path,
                    [string]$LiteralPath,
                    [switch]$Recurse,
                    [switch]$Force
                )
                process {
                    $target = if (-not [string]::IsNullOrEmpty($LiteralPath)) { $LiteralPath } elseif ($Path -is [System.IO.FileSystemInfo]) { $Path.FullName } elseif ($null -ne $Path) { [string]$Path } else { '' }
                    if ($target -like '*LICENSE.txt.bak_*') {
                        throw 'Simulated backup delete denied'
                    }
                    if (-not [string]::IsNullOrEmpty($LiteralPath)) {
                        Microsoft.PowerShell.Management\\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -ErrorAction Stop
                    } else {
                        Microsoft.PowerShell.Management\\Remove-Item -LiteralPath $target -Recurse:$Recurse -Force:$Force -ErrorAction Stop
                    }
                }
            }
            """

        release_lock = (
            "if ($null -ne $script:LockStream) { $script:LockStream.Dispose(); $script:LockStream = $null }"
            if scenario == "replace_restore_fails_keeps_bak"
            else ""
        )

        ps = f"""
        . '{INSTALLER_SCRIPT}'
        function New-SecureProgramFilesDir {{
            param([string]$DirectoryPath)
            if (-not (Test-Path -LiteralPath $DirectoryPath)) {{
                New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null
            }}
        }}
        function Assert-SafeDirectoryAcl {{ param([string]$DirectoryPath) }}
        function Set-ProtectedDirectoryAcl {{ param([string]$DirectoryPath) }}
        {hook}

        $errMsg = ''
        $ok = $false
        try {{
            Invoke-ValidatedInstallTransaction `
                -SafeInstallRoot '{install_dir}' `
                -SafeStagingRoot '{staging_dir}' `
                -SafeStagedHelper '{staged_helper}' `
                -ActualHelperHash '{helper_sha}' `
                -UseEmbedZip $true `
                -SafeZipPath '{embed_zip}' `
                -ExpectedZipSha256 '{expected_zip_sha}' `
                -SafeStagedLauncher '{launcher_exe}' `
                -ExpectedLauncherSha256 '{expected_launcher_sha}'
            $ok = $true
        }} catch {{
            $errMsg = $_.Exception.Message
        }} finally {{
            {release_lock}
        }}
        Write-Output "TX_OK=$ok"
        Write-Output "TX_ERR=$errMsg"
        """
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            shell=False,
            capture_output=True,
            text=True,
            timeout=90.0,
            check=False,
        )
        return proc, staging_dir, install_dir, published_lic

    def _assert_staging_clean(staging_dir: Path, *, allow_lic_files: set[str] | None = None) -> None:
        leftovers = [
            p.name
            for p in staging_dir.iterdir()
            if p.name.startswith(("extract_", "license_tmp_", "build_", "backup_"))
        ]
        assert not leftovers, f"Leftover temp staging dirs: {leftovers}"
        lic_dir = staging_dir / "licenses" / "python313"
        if lic_dir.exists():
            allowed = allow_lic_files or set()
            extra = [
                p.name
                for p in lic_dir.iterdir()
                if p.name not in allowed and not (p.name.startswith("LICENSE.txt.bak_") and "BAK*" in allowed)
            ]
            assert not extra, f"Unexpected leftover license artifacts: {extra}"

    # 1. Fresh publication succeeds
    p1, st1, inst1, lic1 = _run_case("fresh_success")
    assert p1.returncode == 0, p1.stderr + p1.stdout
    assert "TX_OK=True" in p1.stdout
    assert (inst1 / "mytunnel_helper.py").read_bytes() == helper_bytes
    assert lic1.read_bytes() == expected_license_bytes
    _assert_staging_clean(st1, allow_lic_files={"LICENSE.txt"})

    # 2. Fresh publication fails post-create / pre-verify -> newly created file removed & verified absent
    p2, st2, inst2, lic2 = _run_case("fresh_verify_fail_removes_new")
    assert p2.returncode == 0, p2.stderr + p2.stdout
    assert "TX_OK=False" in p2.stdout
    assert "succeeded" in p2.stdout.lower() and "not rolled back" in p2.stdout.lower()
    assert "simulated post-publish sha-256 mismatch" in p2.stdout.lower()
    assert (inst2 / "mytunnel_helper.py").read_bytes() == helper_bytes
    assert not lic2.exists()
    _assert_staging_clean(st2, allow_lic_files=set())

    # 3. Fresh publication fails AND removal fails -> preserves original error and reports exact retained path
    p3, st3, inst3, lic3 = _run_case("fresh_verify_and_remove_fail")
    assert p3.returncode == 0, p3.stderr + p3.stdout
    assert "TX_OK=False" in p3.stdout
    assert "succeeded" in p3.stdout.lower() and "not rolled back" in p3.stdout.lower()
    assert "simulated post-publish sha-256 mismatch" in p3.stdout.lower()
    assert "fresh license cleanup failed" in p3.stdout.lower()
    assert str(lic3).lower() in p3.stdout.lower()
    assert (inst3 / "mytunnel_helper.py").read_bytes() == helper_bytes
    assert lic3.exists()
    _assert_staging_clean(st3, allow_lic_files={"LICENSE.txt"})

    # 4. Existing-license replacement fails -> restores original license; helper install stays intact
    p4, st4, inst4, lic4 = _run_case("replace_fail_restores")
    assert p4.returncode == 0, p4.stderr + p4.stdout
    assert "TX_OK=False" in p4.stdout
    assert "succeeded" in p4.stdout.lower() and "not rolled back" in p4.stdout.lower()
    assert (inst4 / "mytunnel_helper.py").read_bytes() == helper_bytes
    assert not (inst4 / "previous_marker.txt").exists()
    assert lic4.read_bytes() == old_license_bytes
    _assert_staging_clean(st4, allow_lic_files={"LICENSE.txt"})

    # 5. Existing-license restoration itself fails -> backup preserved with explicit path
    p5, st5, inst5, lic5 = _run_case("replace_restore_fails_keeps_bak")
    assert p5.returncode == 0, p5.stderr + p5.stdout
    assert "TX_OK=False" in p5.stdout
    assert "succeeded" in p5.stdout.lower() and "not rolled back" in p5.stdout.lower()
    assert "license restore failed" in p5.stdout.lower()
    assert "backup preserved at" in p5.stdout.lower()
    assert (inst5 / "mytunnel_helper.py").read_bytes() == helper_bytes
    baks5 = list(lic5.parent.glob("LICENSE.txt.bak_*"))
    assert len(baks5) == 1
    assert baks5[0].read_bytes() == old_license_bytes
    assert str(baks5[0]).lower() in p5.stdout.lower()
    _assert_staging_clean(st5, allow_lic_files={"LICENSE.txt", "BAK*"})

    # 6. Backup cleanup failure after successful replacement -> explicit recoverable backup path
    p6, st6, inst6, lic6 = _run_case("backup_cleanup_fails")
    assert p6.returncode == 0, p6.stderr + p6.stdout
    assert "TX_OK=False" in p6.stdout
    assert "succeeded" in p6.stdout.lower() and "not rolled back" in p6.stdout.lower()
    assert "recoverable backup retained at" in p6.stdout.lower()
    assert (inst6 / "mytunnel_helper.py").read_bytes() == helper_bytes
    assert lic6.read_bytes() == expected_license_bytes
    baks6 = list(lic6.parent.glob("LICENSE.txt.bak_*"))
    assert len(baks6) == 1
    assert baks6[0].read_bytes() == old_license_bytes
    assert str(baks6[0]).lower() in p6.stdout.lower()
    _assert_staging_clean(st6, allow_lic_files={"LICENSE.txt", "BAK*"})
    shutil.rmtree(st6 / "licenses", ignore_errors=True)


def test_native_launcher_staging_manifest_verification_and_rollback(tmp_path: Path) -> None:
    """Milestone 5 Step 1 regressions for native launcher integration:
    1. Missing launcher path fails closed.
    2. Invalid SHA-256 format fails closed.
    3. Launcher SHA-256 mismatch fails closed.
    4. Wrong PE architecture (x86 PE32) and non-PE file fail closed.
    5. Reparse-point launcher path (NTFS junction parent) and directory path fail closed.
    6. CLI rejects embed-ZIP mode without -StagedLauncherPath / -ExpectedLauncherSha256
       and rejects partial launcher pair in legacy SourcePythonDir mode.
    7. Successful staging installs mytunnel_launcher.exe without executing it.
    8. Exact final install directory layout matches native launcher allowlists.
    9. install_manifest.json is strict UTF-8 no-BOM with 33 entries including
       mytunnel_launcher.exe and excluding LICENSE.txt.
    10. Unmodified core.elevation_bridge.verify_protected_helper_installation()
        verifies the installed 33-file layout including mytunnel_launcher.exe.
    11. Post-install launcher tampering triggers rollback preserving existing
        install AND existing published LICENSE.txt with no leftover temp dirs.
    12. Post-install missing launcher / missing manifest entry triggers rollback.
    """
    import json
    import struct
    import zipfile
    from core import elevation_bridge as eb

    repo_root = Path(__file__).resolve().parent.parent
    embed_zip = repo_root / "native" / "build" / "artifacts" / "python-3.13.17-embed-amd64.zip"
    launcher_exe = repo_root / "native" / "build" / "x64" / "mytunnel_launcher.exe"
    if not embed_zip.exists() or not launcher_exe.exists():
        pytest.skip("Verified embed ZIP or built mytunnel_launcher.exe missing.")

    expected_zip_sha = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38"
    assert hashlib.sha256(embed_zip.read_bytes()).hexdigest() == expected_zip_sha
    launcher_bytes = launcher_exe.read_bytes()
    expected_launcher_sha = hashlib.sha256(launcher_bytes).hexdigest()
    with zipfile.ZipFile(embed_zip) as zf:
        expected_license_bytes = zf.read("LICENSE.txt")

    # 1. Missing launcher
    missing_launcher = tmp_path / "does_not_exist.exe"
    r_missing = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Assert-ValidatedLauncherExecutable -LauncherPath '{missing_launcher}' -ExpectedSha256 '{'a' * 64}'",
        ]
    )
    assert r_missing.returncode != 0
    assert "missing or not a regular file" in (r_missing.stderr + r_missing.stdout).lower()

    # 2. Invalid SHA-256 format (empty and short)
    for bad_sha in ("", "not-a-sha", "a" * 63):
        r_bad_sha = _run_powershell(
            [
                "-Command",
                f". '{INSTALLER_SCRIPT}'; "
                f"Assert-ValidatedLauncherExecutable -LauncherPath '{launcher_exe}' -ExpectedSha256 '{bad_sha}'",
            ]
        )
        assert r_bad_sha.returncode != 0
        assert "64-character hexadecimal" in (r_bad_sha.stderr + r_bad_sha.stdout).lower()

    # 3. Hash mismatch against real launcher
    wrong_sha = "0" * 64
    r_mismatch = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Assert-ValidatedLauncherExecutable -LauncherPath '{launcher_exe}' -ExpectedSha256 '{wrong_sha}'",
        ]
    )
    assert r_mismatch.returncode != 0
    assert "sha-256 mismatch" in (r_mismatch.stderr + r_mismatch.stdout).lower()

    # 4. Wrong PE architecture (x86 PE32) and non-PE file
    pe32 = bytearray(256)
    pe32[0:2] = b"MZ"
    struct.pack_into("<I", pe32, 0x3C, 0x80)
    pe32[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe32, 0x84, 0x014C)  # IMAGE_FILE_MACHINE_I386
    struct.pack_into("<H", pe32, 0x98, 0x010B)  # PE32 magic
    pe32_path = tmp_path / "fake_x86.exe"
    pe32_path.write_bytes(bytes(pe32))
    pe32_sha = hashlib.sha256(pe32_path.read_bytes()).hexdigest()
    r_pe32 = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Assert-ValidatedLauncherExecutable -LauncherPath '{pe32_path}' -ExpectedSha256 '{pe32_sha}'",
        ]
    )
    assert r_pe32.returncode != 0
    assert "amd64" in (r_pe32.stderr + r_pe32.stdout).lower()

    non_pe_path = tmp_path / "not_pe.exe"
    non_pe_path.write_bytes(b"X" * 256)
    non_pe_sha = hashlib.sha256(non_pe_path.read_bytes()).hexdigest()
    r_non_pe = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Assert-ValidatedLauncherExecutable -LauncherPath '{non_pe_path}' -ExpectedSha256 '{non_pe_sha}'",
        ]
    )
    assert r_non_pe.returncode != 0
    assert "mz dos signature" in (r_non_pe.stderr + r_non_pe.stdout).lower()

    # 5. Directory path and reparse-point launcher path (NTFS junction parent)
    dir_as_launcher = tmp_path / "launcher_dir.exe"
    dir_as_launcher.mkdir()
    r_dir = _run_powershell(
        [
            "-Command",
            f". '{INSTALLER_SCRIPT}'; "
            f"Assert-ValidatedLauncherExecutable -LauncherPath '{dir_as_launcher}' -ExpectedSha256 '{expected_launcher_sha}'",
        ]
    )
    assert r_dir.returncode != 0
    assert "regular file" in (r_dir.stderr + r_dir.stdout).lower()

    j_target = tmp_path / "j_launcher_target"
    j_target.mkdir()
    (j_target / "mytunnel_launcher.exe").write_bytes(launcher_bytes)
    j_link = tmp_path / "j_launcher_link"
    mk = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(j_link), str(j_target)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if mk.returncode == 0:
        try:
            r_rep = _run_powershell(
                [
                    "-Command",
                    f". '{INSTALLER_SCRIPT}'; "
                    f"Assert-ValidatedLauncherExecutable -LauncherPath '{j_link}\\mytunnel_launcher.exe' -ExpectedSha256 '{expected_launcher_sha}'",
                ]
            )
            assert r_rep.returncode != 0
            assert "reparse point" in (r_rep.stderr + r_rep.stdout).lower()
        finally:
            subprocess.run(["cmd.exe", "/c", "rmdir", str(j_link)], shell=False, check=False)

    # 6. CLI rejects embed-ZIP mode missing launcher path or hash, and partial pair in legacy mode
    fake_hash = "a" * 64
    r_cli_no_path = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            r"C:\Program Files\MyTunnel_Staging\elevated_helper.py",
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            fake_hash,
            "-PythonEmbedZipPath",
            r"C:\Program Files\MyTunnel_Staging\py.zip",
            "-ExpectedPythonZipSha256",
            fake_hash,
        ]
    )
    assert r_cli_no_path.returncode != 0
    assert "stagedlauncherpath" in (r_cli_no_path.stderr + r_cli_no_path.stdout).lower()

    r_cli_no_hash = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            r"C:\Program Files\MyTunnel_Staging\elevated_helper.py",
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            fake_hash,
            "-StagedLauncherPath",
            r"C:\Program Files\MyTunnel_Staging\mytunnel_launcher.exe",
            "-PythonEmbedZipPath",
            r"C:\Program Files\MyTunnel_Staging\py.zip",
            "-ExpectedPythonZipSha256",
            fake_hash,
        ]
    )
    assert r_cli_no_hash.returncode != 0
    assert "expectedlaunchersha256" in (r_cli_no_hash.stderr + r_cli_no_hash.stdout).lower()

    r_cli_partial = _run_powershell(
        [
            "-File",
            str(INSTALLER_SCRIPT),
            "-StagedHelperPath",
            r"C:\Program Files\MyTunnel_Staging\elevated_helper.py",
            "-ExpectedInstallerSha256",
            fake_hash,
            "-ExpectedHelperSha256",
            fake_hash,
            "-ExpectedLauncherSha256",
            fake_hash,
            "-SourcePythonDir",
            r"C:\Program Files\MyTunnel_Staging\py_src",
            "-ExpectedStdlibSha256",
            fake_hash,
        ]
    )
    assert r_cli_partial.returncode != 0
    assert "stagedlauncherpath" in (r_cli_partial.stderr + r_cli_partial.stdout).lower()

    # 7-10. Successful full staging (without executing mytunnel_launcher.exe), exact layout, manifest, bridge check
    helper_bytes = b"print('mytunnel launcher integration helper')\n"
    helper_sha = hashlib.sha256(helper_bytes).hexdigest()

    ok_case = tmp_path / "ok_case"
    ok_pf = ok_case / "ProgramFiles"
    ok_install = ok_pf / "MyTunnel"
    ok_staging = ok_case / "staging"
    ok_pf.mkdir(parents=True)
    ok_staging.mkdir(parents=True)
    ok_helper = ok_staging / "elevated_helper.py"
    ok_helper.write_bytes(helper_bytes)

    ps_ok = f"""
    . '{INSTALLER_SCRIPT}'
    function New-SecureProgramFilesDir {{
        param([string]$DirectoryPath)
        if (-not (Test-Path -LiteralPath $DirectoryPath)) {{
            New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null
        }}
    }}
    function Assert-SafeDirectoryAcl {{ param([string]$DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{ param([string]$DirectoryPath) }}
    Invoke-ValidatedInstallTransaction `
        -SafeInstallRoot '{ok_install}' `
        -SafeStagingRoot '{ok_staging}' `
        -SafeStagedHelper '{ok_helper}' `
        -ActualHelperHash '{helper_sha}' `
        -UseEmbedZip $true `
        -SafeZipPath '{embed_zip}' `
        -ExpectedZipSha256 '{expected_zip_sha}' `
        -SafeStagedLauncher '{launcher_exe}' `
        -ExpectedLauncherSha256 '{expected_launcher_sha}'
    Write-Output 'LAUNCHER_INSTALL_OK'
    """
    p_ok = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_ok],
        shell=False,
        capture_output=True,
        text=True,
        timeout=90.0,
        check=False,
    )
    assert p_ok.returncode == 0, p_ok.stderr + p_ok.stdout
    assert "LAUNCHER_INSTALL_OK" in p_ok.stdout

    # Exact top-level and runtime_py directory layout
    assert sorted(p.name for p in ok_install.iterdir() if p.is_file()) == [
        "install_manifest.json",
        "mytunnel_helper.py",
        "mytunnel_launcher.exe",
    ]
    assert sorted(p.name for p in ok_install.iterdir() if p.is_dir()) == ["runtime_py"]
    assert sorted(p.name for p in (ok_install / "runtime_py").iterdir() if p.is_file()) == [
        "python.exe",
        "python313._pth",
        "python313.dll",
        "python313.zip",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
    ]
    assert sorted(p.name for p in (ok_install / "runtime_py").iterdir() if p.is_dir()) == ["DLLs"]
    assert len([p for p in (ok_install / "runtime_py" / "DLLs").iterdir() if p.is_file()]) == 25
    assert (ok_install / "mytunnel_launcher.exe").read_bytes() == launcher_bytes
    assert (ok_staging / "licenses" / "python313" / "LICENSE.txt").read_bytes() == expected_license_bytes
    assert not [
        p.name for p in ok_staging.iterdir() if p.name.startswith(("extract_", "license_tmp_", "build_", "backup_"))
    ]

    # Strict UTF-8 no-BOM manifest with 33 entries including mytunnel_launcher.exe and excluding LICENSE.txt
    manifest_raw = (ok_install / "install_manifest.json").read_bytes()
    assert not manifest_raw.startswith(b"\xef\xbb\xbf")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    assert len(manifest["files"]) == 33
    assert manifest["files"]["mytunnel_launcher.exe"] == expected_launcher_sha
    assert manifest["files"]["mytunnel_helper.py"] == helper_sha
    assert all("license" not in k.lower() for k in manifest["files"])

    # Unmodified core.elevation_bridge verifier confirms installed 33-file set
    info = eb.verify_protected_helper_installation(
        install_root=ok_install,
        program_files_root=ok_pf,
        expected_helper_sha256=helper_sha,
        acl_check_fn=lambda _p: None,
        file_bytes_fn=lambda p: p.read_bytes(),
    )
    assert info.helper_sha256 == helper_sha
    assert info.verified_file_count == 33

    # 11. Post-install launcher tampering triggers rollback preserving existing install & LICENSE.txt
    rb_case = tmp_path / "rb_launcher_tamper"
    rb_install = rb_case / "install"
    rb_staging = rb_case / "staging"
    rb_install.mkdir(parents=True)
    rb_staging.mkdir(parents=True)
    (rb_install / "previous_install.txt").write_text("keep-me-intact", encoding="utf-8")
    rb_helper = rb_staging / "elevated_helper.py"
    rb_helper.write_bytes(helper_bytes)
    rb_lic = rb_staging / "licenses" / "python313" / "LICENSE.txt"
    rb_lic.parent.mkdir(parents=True)
    old_lic = b"OLD-LAUNCHER-RB-LICENSE\n"
    rb_lic.write_bytes(old_lic)

    ps_rb_tamper = f"""
    . '{INSTALLER_SCRIPT}'
    function New-SecureProgramFilesDir {{
        param([string]$DirectoryPath)
        if (-not (Test-Path -LiteralPath $DirectoryPath)) {{
            New-Item -ItemType Directory -Path $DirectoryPath -Force | Out-Null
        }}
    }}
    function Assert-SafeDirectoryAcl {{ param([string]$DirectoryPath) }}
    function Set-ProtectedDirectoryAcl {{
        param([string]$DirectoryPath)
        $targetExe = Join-Path $DirectoryPath 'mytunnel_launcher.exe'
        if (Test-Path -LiteralPath $targetExe -PathType Leaf) {{
            $bytes = [System.IO.File]::ReadAllBytes($targetExe)
            $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
            [System.IO.File]::WriteAllBytes($targetExe, $bytes)
        }}
    }}
    $errMsg = ''
    try {{
        Invoke-ValidatedInstallTransaction `
            -SafeInstallRoot '{rb_install}' `
            -SafeStagingRoot '{rb_staging}' `
            -SafeStagedHelper '{rb_helper}' `
            -ActualHelperHash '{helper_sha}' `
            -UseEmbedZip $true `
            -SafeZipPath '{embed_zip}' `
            -ExpectedZipSha256 '{expected_zip_sha}' `
            -SafeStagedLauncher '{launcher_exe}' `
            -ExpectedLauncherSha256 '{expected_launcher_sha}'
        throw 'EXPECTED_TAMPER_ROLLBACK'
    }} catch {{
        $errMsg = $_.Exception.Message
    }}
    Write-Output "RB_ERR=$errMsg"
    """
    p_rb = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_rb_tamper],
        shell=False,
        capture_output=True,
        text=True,
        timeout=90.0,
        check=False,
    )
    assert p_rb.returncode == 0, p_rb.stderr + p_rb.stdout
    assert "installedlauncher" in p_rb.stdout.lower() and "sha-256 mismatch" in p_rb.stdout.lower()
    assert (rb_install / "previous_install.txt").read_text(encoding="utf-8") == "keep-me-intact"
    assert not (rb_install / "mytunnel_launcher.exe").exists()
    assert rb_lic.read_bytes() == old_lic
    assert not [
        p.name for p in rb_staging.iterdir() if p.name.startswith(("extract_", "license_tmp_", "build_", "backup_"))
    ]

    # 12. Install-StagedDirectoryWithRollback rejects missing launcher and missing manifest entry
    for miss_mode in ("missing_exe", "missing_manifest_entry"):
        m_case = tmp_path / miss_mode
        m_stage = m_case / "staging"
        m_target = m_case / "install"
        m_work = m_stage / "work"
        (m_work / "runtime_py").mkdir(parents=True)
        m_target.mkdir(parents=True)
        (m_target / "sentinel.txt").write_text(miss_mode, encoding="utf-8")
        py_bytes = b"MZ-fake-python"
        pth_bytes = b"python313.zip\r\n.\r\nDLLs\r\n"
        (m_work / "mytunnel_helper.py").write_bytes(helper_bytes)
        (m_work / "runtime_py" / "python.exe").write_bytes(py_bytes)
        (m_work / "runtime_py" / "python313._pth").write_bytes(pth_bytes)
        files_map = {
            "mytunnel_helper.py": helper_sha,
            "runtime_py/python.exe": hashlib.sha256(py_bytes).hexdigest(),
            "runtime_py/python313._pth": hashlib.sha256(pth_bytes).hexdigest(),
        }
        if miss_mode == "missing_manifest_entry":
            (m_work / "mytunnel_launcher.exe").write_bytes(launcher_bytes)
        (m_work / "install_manifest.json").write_text(
            json.dumps({"schema_version": 1, "files": files_map}),
            encoding="utf-8",
        )
        ps_miss = f"""
        . '{INSTALLER_SCRIPT}'
        function Assert-SafeDirectoryAcl {{ param([string]$DirectoryPath) }}
        function Set-ProtectedDirectoryAcl {{ param([string]$DirectoryPath) }}
        function Assert-AuthenticodeSigner {{ param($BinaryPath, $AllowedSigners) }}
        $errMsg = ''
        try {{
            Install-StagedDirectoryWithRollback `
                -WorkStageDir '{m_work}' `
                -TargetInstallDir '{m_target}' `
                -StagingRootDir '{m_stage}' `
                -ExpectedHelperSha256 '{helper_sha}' `
                -ExpectedLauncherSha256 '{expected_launcher_sha}'
            throw 'EXPECTED_MISSING_LAUNCHER_FAIL'
        }} catch {{
            $errMsg = $_.Exception.Message
        }}
        Write-Output "MISS_ERR=$errMsg"
        """
        p_miss = _run_powershell(["-Command", ps_miss])
        assert p_miss.returncode == 0, p_miss.stderr + p_miss.stdout
        if miss_mode == "missing_exe":
            assert "installed native launcher missing" in p_miss.stdout.lower()
        else:
            assert "missing required 'mytunnel_launcher.exe' entry" in p_miss.stdout.lower()
        assert (m_target / "sentinel.txt").read_text(encoding="utf-8") == miss_mode
        assert not list(m_stage.glob("backup_*"))




