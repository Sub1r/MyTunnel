param(
    [string]$LauncherExe = "native\build\x64\mytunnel_launcher.exe",
    [string]$HelperPy = "core\elevated_helper.py",
    [ValidateSet("false", "true")]
    [string]$RequireAuthenticode = "false",
    [string]$ExpectedSigner = "",
    [string]$PyInstallerVersion = "6.22.3",
    [string]$PythonExe = "",
    [string]$ExpectedPythonVersion = "3.13.17",
    [switch]$KeepReleasePins
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot

function Resolve-RepoPath([string]$InputPath) {
    if ([System.IO.Path]::IsPathRooted($InputPath)) {
        return [System.IO.Path]::GetFullPath($InputPath)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $RepoRoot $InputPath))
}

function Assert-PE64X64([string]$ExePath) {
    $bytes = [System.IO.File]::ReadAllBytes($ExePath)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Invalid MZ header on $ExePath"
    }
    $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 26) -gt $bytes.Length) {
        throw "Invalid PE offset on $ExePath"
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "Missing PE signature on $ExePath"
    }
    $machine = [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
    $magic = [System.BitConverter]::ToUInt16($bytes, $peOffset + 24)
    if ($machine -ne 0x8664) {
        throw ("Expected AMD64 machine (0x8664), got 0x{0:X4} for {1}" -f $machine, $ExePath)
    }
    if ($magic -ne 0x020B) {
        throw ("Expected PE32+ magic (0x020B), got 0x{0:X4} for {1}" -f $magic, $ExePath)
    }
}

$LauncherPath = Resolve-RepoPath $LauncherExe
$HelperPath = Resolve-RepoPath $HelperPy
$PinsPath = Join-Path $RepoRoot "core\_release_pins.py"
$VenvPkgDir = Join-Path $RepoRoot ".venv-packaging"
$VenvPkgPy = Join-Path $VenvPkgDir "Scripts\python.exe"
$ReqGuiPath = Join-Path $RepoRoot "requirements-gui.txt"
$SpecPath = Join-Path $RepoRoot "packaging\mytunnel.spec"
$GenScript = Join-Path $RepoRoot "scripts\generate_release_pins.py"
$DistDir = Join-Path $RepoRoot "dist\MyTunnel"
$BuildDir = Join-Path $RepoRoot "build\mytunnel"
$ExePath = Join-Path $DistDir "MyTunnel.exe"
$InternalDir = Join-Path $DistDir "_internal"

if (-not (Test-Path -LiteralPath $LauncherPath -PathType Leaf)) {
    throw "Missing launcher executable: $LauncherPath"
}
if (-not (Test-Path -LiteralPath $HelperPath -PathType Leaf)) {
    throw "Missing helper script: $HelperPath"
}
if (-not (Test-Path -LiteralPath $ReqGuiPath -PathType Leaf)) {
    throw "Missing requirements-gui.txt: $ReqGuiPath"
}
if (-not (Test-Path -LiteralPath $SpecPath -PathType Leaf)) {
    throw "Missing PyInstaller spec: $SpecPath"
}
if (-not (Test-Path -LiteralPath $GenScript -PathType Leaf)) {
    throw "Missing pin generator script: $GenScript"
}

Write-Output "[INFO] Repo root: $RepoRoot"
Write-Output "[INFO] Launcher input: $LauncherPath"
Write-Output "[INFO] Helper input: $HelperPath"
Write-Output "[INFO] RequireAuthenticode: $RequireAuthenticode"
Write-Output "[INFO] Target PyInstaller version: $PyInstallerVersion"

if (-not (Test-Path -LiteralPath $VenvPkgPy -PathType Leaf)) {
    Write-Output "[INFO] Creating isolated packaging venv: $VenvPkgDir"
    $devPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    $expectedVerText = "Python $ExpectedPythonVersion"

    if ($PythonExe -ne "") {
        if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
            throw "Explicit -PythonExe path does not exist: $PythonExe"
        }
        $selectedVer = (& $PythonExe --version 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $selectedVer -ne $expectedVerText) {
            throw "Explicit -PythonExe version mismatch (got '$selectedVer', expected '$expectedVerText')."
        }
        Write-Output "[INFO] Using explicit -PythonExe: $PythonExe ($selectedVer)"
        & $PythonExe -m venv $VenvPkgDir
        if ($LASTEXITCODE -ne 0) {
            throw "Failed creating .venv-packaging via explicit -PythonExe (exit $LASTEXITCODE)."
        }
    } else {
        $resolvedBase = $null
        $pathPython = Get-Command "python.exe" -ErrorAction SilentlyContinue
        if ($pathPython) {
            $pathVer = (& $pathPython.Source --version 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0 -and $pathVer -eq $expectedVerText) {
                $resolvedBase = $pathPython.Source
                Write-Output "[INFO] Using python.exe from PATH: $resolvedBase ($pathVer)"
            }
        }
        if (-not $resolvedBase) {
            $pyLauncher = Get-Command "py.exe" -ErrorAction SilentlyContinue
            if ($pyLauncher) {
                Write-Output "[INFO] Using py.exe -3.13 to create .venv-packaging"
                & $pyLauncher.Source -3.13 -m venv $VenvPkgDir
                if ($LASTEXITCODE -ne 0) {
                    throw "Failed creating .venv-packaging via py -3.13 (exit $LASTEXITCODE)."
                }
            } elseif (Test-Path -LiteralPath $devPy -PathType Leaf) {
                $basePy = (& $devPy -c "import sys; print(sys._base_executable)").Trim()
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $basePy -PathType Leaf)) {
                    throw "Unable to locate base Python 3.13 interpreter for .venv-packaging."
                }
                $resolvedBase = $basePy
                Write-Output "[INFO] Using base interpreter from .venv: $resolvedBase"
            } else {
                throw "No Python $ExpectedPythonVersion interpreter found to create .venv-packaging."
            }
        }
        if ($resolvedBase) {
            & $resolvedBase -m venv $VenvPkgDir
            if ($LASTEXITCODE -ne 0) {
                throw "Failed creating .venv-packaging via $resolvedBase (exit $LASTEXITCODE)."
            }
        }
    }
}

$pkgPyVer = (& $VenvPkgPy --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $pkgPyVer -ne "Python $ExpectedPythonVersion") {
    throw "Unexpected .venv-packaging Python version: '$pkgPyVer' (expected 'Python $ExpectedPythonVersion')."
}
Write-Output "[INFO] Packaging venv Python: $pkgPyVer"

Write-Output "[INFO] Installing requirements-gui.txt and pyinstaller==$PyInstallerVersion into .venv-packaging..."
& $VenvPkgPy -m pip install --disable-pip-version-check -r $ReqGuiPath "pyinstaller==$PyInstallerVersion"
if ($LASTEXITCODE -ne 0) {
    throw "pip install into .venv-packaging failed (exit $LASTEXITCODE)."
}

$installedPyInstaller = (& $VenvPkgPy -c "import importlib.metadata as m; print(m.version('pyinstaller'))").Trim()
if ($LASTEXITCODE -ne 0) {
    throw "Failed querying installed PyInstaller version."
}
Write-Output "[INFO] Installed PyInstaller version: $installedPyInstaller"

$PinsRemoved = $false
try {
    $genArgs = @(
        $GenScript,
        "--launcher-exe", $LauncherPath,
        "--helper-py", $HelperPath,
        "--require-authenticode", $RequireAuthenticode,
        "--output", $PinsPath
    )
    if ($ExpectedSigner -ne "") {
        $genArgs += @("--expected-signer", $ExpectedSigner)
    }

    Write-Output "[INFO] Generating ephemeral core\_release_pins.py..."
    & $VenvPkgPy @genArgs
    if ($LASTEXITCODE -ne 0) {
        throw "generate_release_pins.py failed (exit $LASTEXITCODE)."
    }

    if (Test-Path -LiteralPath $DistDir) {
        Write-Output "[INFO] Removing pre-existing dist output: $DistDir"
        Remove-Item -LiteralPath $DistDir -Recurse -Force
    }
    if (Test-Path -LiteralPath $BuildDir) {
        Write-Output "[INFO] Removing pre-existing build cache: $BuildDir"
        Remove-Item -LiteralPath $BuildDir -Recurse -Force
    }

    Write-Output "[INFO] Running PyInstaller --onedir build..."
    Push-Location $RepoRoot
    try {
        & $VenvPkgPy -m PyInstaller --noconfirm --clean $SpecPath
        if ($LASTEXITCODE -ne 0) {
            throw "PyInstaller build failed (exit $LASTEXITCODE)."
        }
    } finally {
        Pop-Location
    }
} finally {
    if (-not $KeepReleasePins) {
        if (Test-Path -LiteralPath $PinsPath) {
            Remove-Item -LiteralPath $PinsPath -Force
            $PinsRemoved = -not (Test-Path -LiteralPath $PinsPath)
            Write-Output "[INFO] Ephemeral core\_release_pins.py cleaned up: $PinsRemoved"
        }
        $pycacheDir = Join-Path $RepoRoot "core\__pycache__"
        if (Test-Path -LiteralPath $pycacheDir) {
            Get-ChildItem -LiteralPath $pycacheDir -Filter "_release_pins.*.pyc" -File -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force
                Write-Output "[INFO] Removed cached bytecode: $($_.FullName)"
            }
        }
    } elseif ($KeepReleasePins) {
        Write-Output "[INFO] Keeping core\_release_pins.py (-KeepReleasePins specified)."
    }
}

Write-Output "[INFO] Copying compliance and license files into $DistDir..."
$ComplianceFiles = @(
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "licenses\LGPL-3.0.txt",
    "licenses\GPL-3.0.txt",
    "docs\QT_RELINKING.md",
    "licenses\third_party\OpenSSL-3.5.9-LICENSE.txt",
    "licenses\third_party\SQLite-3.50.4-NOTICE.txt",
    "licenses\third_party\zlib-1.3.1-LICENSE.txt",
    "licenses\third_party\Expat-2.8.5-COPYING.txt",
    "licenses\third_party\liblzma-COPYING.txt",
    "licenses\third_party\libmpdec-LICENSE.txt",
    "licenses\third_party\Unicode-15.1.0-LICENSE.txt",
    "licenses\third_party\Mesa3D-LICENSE.txt",
    "licenses\third_party\Mesa3D-MIT.txt"
)
foreach ($rel in $ComplianceFiles) {
    $src = Join-Path $RepoRoot $rel
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Missing compliance source file: $src"
    }
    $dst = Join-Path $DistDir $rel
    $dstDir = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dstDir)) {
        New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Write-Output "[INFO] Running post-build compliance and security assertions..."
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "Missing built executable: $ExePath"
}
Assert-PE64X64 $ExePath
Write-Output "[PASS] MyTunnel.exe exists and is PE32+ x64."

$RequiredLooseFiles = @(
    "Qt6Core.dll",
    "Qt6Gui.dll",
    "Qt6Widgets.dll",
    "Qt6Svg.dll",
    "qwindows.dll",
    "qsvgicon.dll",
    "qsvg.dll",
    "pyside6.abi3.dll",
    "shiboken6.abi3.dll"
)
$internalItems = Get-ChildItem -LiteralPath $InternalDir -Recurse -File
foreach ($reqFile in $RequiredLooseFiles) {
    $found = $internalItems | Where-Object { $_.Name -ieq $reqFile } | Select-Object -First 1
    if (-not $found) {
        throw "Missing required replaceable library under _internal\: $reqFile"
    }
}
Write-Output "[PASS] All required loose Qt/PySide6/shiboken6 binaries present under _internal\."

$ExpectedIcons = @("activity.svg", "globe.svg", "power.svg", "server.svg", "settings.svg", "shield.svg")
$bundledIconsDir = Join-Path $InternalDir "resources\icons"
foreach ($icon in $ExpectedIcons) {
    $iconPath = Join-Path $bundledIconsDir $icon
    if (-not (Test-Path -LiteralPath $iconPath -PathType Leaf)) {
        throw "Missing bundled SVG icon: $iconPath"
    }
}
Write-Output "[PASS] All 6 SVG icons present under _internal\resources\icons\."

$ForbiddenPatterns = @(
    "*WebEngine*",
    "*Qt6Pdf*",
    "*PySide6_Addons*",
    "*pytest*",
    "*qopensslbackend*",
    "*qcertonlybackend*",
    "*qschannelbackend*"
)
$allDistItems = Get-ChildItem -LiteralPath $DistDir -Recurse
foreach ($pat in $ForbiddenPatterns) {
    $badHits = $allDistItems | Where-Object { $_.Name -like $pat }
    if ($badHits) {
        $names = ($badHits | Select-Object -ExpandProperty FullName) -join ", "
        throw "Forbidden bloat item matching '$pat' found under dist\MyTunnel\: $names"
    }
}
Write-Output "[PASS] Zero forbidden bloat files detected under dist\MyTunnel\."

foreach ($rel in $ComplianceFiles) {
    $dst = Join-Path $DistDir $rel
    if (-not (Test-Path -LiteralPath $dst -PathType Leaf)) {
        throw "Missing copied compliance file: $dst"
    }
    if ((Get-Item -LiteralPath $dst).Length -le 0) {
        throw "Copied compliance file is empty: $dst"
    }
}
Write-Output "[PASS] All $($ComplianceFiles.Count) compliance/license files present and non-empty in dist\MyTunnel\."

Write-Output "[INFO] Running frozen CLI override lockout smoke test..."
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $ExePath
$psi.Arguments = "--expected-launcher-sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
$psi.WorkingDirectory = $DistDir
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$proc = [System.Diagnostics.Process]::Start($psi)
if (-not $proc.WaitForExit(15000)) {
    try { $proc.Kill() } catch {}
    throw "Frozen binary lockout smoke test timed out after 15 seconds."
}
$smokeExit = $proc.ExitCode
if ($smokeExit -ne 2) {
    throw "Frozen binary lockout smoke test returned exit code $smokeExit (expected 2)."
}
Write-Output "[PASS] Frozen binary lockout smoke test exited 2."

Write-Output "[INFO] Verifying embedded core._release_pins inside MyTunnel.exe..."
$expectedHelperHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $HelperPath).Hash.ToLowerInvariant()
$expectedLauncherHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $LauncherPath).Hash.ToLowerInvariant()
$env:MYTUNNEL_VERIFY_EXE = $ExePath
$env:MYTUNNEL_VERIFY_HELPER_SHA = $expectedHelperHash
$env:MYTUNNEL_VERIFY_LAUNCHER_SHA = $expectedLauncherHash
$env:MYTUNNEL_VERIFY_REQ_AUTH = $RequireAuthenticode
$env:MYTUNNEL_VERIFY_SIGNER = $ExpectedSigner
try {
    $verifyScript = @'
import marshal
import os
import types
from PyInstaller.archive.readers import CArchiveReader

exe_path = os.environ["MYTUNNEL_VERIFY_EXE"]
exp_helper = os.environ["MYTUNNEL_VERIFY_HELPER_SHA"]
exp_launcher = os.environ["MYTUNNEL_VERIFY_LAUNCHER_SHA"]
exp_req_auth = os.environ["MYTUNNEL_VERIFY_REQ_AUTH"] == "true"
raw_signer = os.environ.get("MYTUNNEL_VERIFY_SIGNER", "")
if not exp_req_auth and raw_signer != "":
    raise SystemExit("ERROR: ExpectedSigner must be empty when RequireAuthenticode is false.")
exp_signer = raw_signer.strip() if exp_req_auth else None

archive = CArchiveReader(exe_path)
pyz_names = [n for n in ("PYZ.pyz", "PYZ-00.pyz") if n in archive.toc]
if len(pyz_names) != 1:
    raise SystemExit(f"ERROR: Expected exactly one embedded PYZ archive in MyTunnel.exe, found {pyz_names!r}")
pyz = archive.open_embedded_archive(pyz_names[0])
if "core._release_pins" not in pyz.toc:
    raise SystemExit(f"ERROR: core._release_pins not found in {pyz_names[0]}")
extracted = pyz.extract("core._release_pins")
code = marshal.loads(extracted) if isinstance(extracted, (bytes, bytearray)) else extracted
if not isinstance(code, types.CodeType):
    raise SystemExit(f"ERROR: Unexpected embedded entry type: {type(code).__name__}")

allowed_names = {
    "EXPECTED_HELPER_SHA256",
    "EXPECTED_LAUNCHER_SHA256",
    "REQUIRE_LAUNCHER_AUTHENTICODE",
    "EXPECTED_LAUNCHER_SIGNER",
    "__doc__",
    "__future__",
    "annotations",
    "__annotations__",
    "str",
}
actual_names = set(code.co_names)
unexpected = actual_names - allowed_names
if unexpected:
    raise SystemExit(f"ERROR: Unexpected symbols in embedded core._release_pins: {sorted(unexpected)}")

def _safe_future_import(name, globals=None, locals=None, fromlist=(), level=0):
    if name == "__future__" and level == 0:
        import __future__
        return __future__
    raise ImportError(f"Blocked import in embedded pin verification: {name}")

ns = {"__builtins__": {"str": str, "__import__": _safe_future_import}}
exec(code, ns)

checks = {
    "EXPECTED_HELPER_SHA256": exp_helper,
    "EXPECTED_LAUNCHER_SHA256": exp_launcher,
    "REQUIRE_LAUNCHER_AUTHENTICODE": exp_req_auth,
    "EXPECTED_LAUNCHER_SIGNER": exp_signer,
}
for key, expected in checks.items():
    actual = ns.get(key)
    if type(actual) is not type(expected) or actual != expected:
        raise SystemExit(f"ERROR: Embedded {key} mismatch (actual={actual!r}, expected={expected!r})")

print("[PASS] Embedded core._release_pins matches exact build inputs.")
'@
    $verifyScript | & $VenvPkgPy -
    if ($LASTEXITCODE -ne 0) {
        throw "Embedded core._release_pins verification failed (exit $LASTEXITCODE)."
    }
} finally {
    Remove-Item Env:MYTUNNEL_VERIFY_EXE -ErrorAction SilentlyContinue
    Remove-Item Env:MYTUNNEL_VERIFY_HELPER_SHA -ErrorAction SilentlyContinue
    Remove-Item Env:MYTUNNEL_VERIFY_LAUNCHER_SHA -ErrorAction SilentlyContinue
    Remove-Item Env:MYTUNNEL_VERIFY_REQ_AUTH -ErrorAction SilentlyContinue
    Remove-Item Env:MYTUNNEL_VERIFY_SIGNER -ErrorAction SilentlyContinue
}

$exeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ExePath).Hash.ToLowerInvariant()
$distFiles = Get-ChildItem -LiteralPath $DistDir -Recurse -File
$totalBytes = ($distFiles | Measure-Object -Property Length -Sum).Sum
$totalMB = [Math]::Round($totalBytes / 1MB, 2)

Write-Output "[INFO] MyTunnel.exe SHA-256: $exeHash"
Write-Output "[INFO] dist\MyTunnel\ total files: $($distFiles.Count)"
Write-Output "[INFO] dist\MyTunnel\ total size: $totalBytes bytes ($totalMB MB)"
Write-Output "[INFO] core\_release_pins.py present after build: $(Test-Path -LiteralPath $PinsPath)"
Write-Output "[INFO] Top-level contents of dist\MyTunnel\:"
Get-ChildItem -LiteralPath $DistDir | Sort-Object PSIsContainer -Descending | Format-Table Mode, Length, Name -AutoSize
