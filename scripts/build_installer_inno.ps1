param(
    [string]$GuiDistDir = "dist\MyTunnel",
    [string]$InstallerScript = "scripts\install_protected_helper.ps1",
    [string]$HelperPy = "core\elevated_helper.py",
    [string]$LauncherExe = "native\build\x64\mytunnel_launcher.exe",
    [string]$PythonEmbedZip = "native\build\artifacts\python-3.13.17-embed-amd64.zip",
    [string]$ExpectedPythonZipSha256 = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38",
    [string]$OutputDir = "dist\installer",
    [string]$OutputBaseFilename = "",
    [string]$IsccPath = "",
    [string]$WorkDir = "build\inno",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop

$RepoRoot = Split-Path -Parent $PSScriptRoot

function Resolve-RepoPath([string]$InputPath) {
    if ([System.IO.Path]::IsPathRooted($InputPath)) {
        return [System.IO.Path]::GetFullPath($InputPath)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $RepoRoot $InputPath))
}

function Assert-NoReparseItem([string]$TargetPath, [string]$Label) {
    $item = Get-Item -LiteralPath $TargetPath -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label must not be a symlink, junction, or reparse point: $TargetPath"
    }
    return $item
}

function Assert-RegularFile([string]$FilePath, [string]$Label) {
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Missing required $Label file: $FilePath"
    }
    $null = Assert-NoReparseItem -TargetPath $FilePath -Label $Label
}

function Assert-Directory([string]$DirPath, [string]$Label) {
    if (-not (Test-Path -LiteralPath $DirPath -PathType Container)) {
        throw "Missing required $Label directory: $DirPath"
    }
    $null = Assert-NoReparseItem -TargetPath $DirPath -Label $Label
}

function Assert-PE64X64([string]$ExePath, [string]$Label) {
    $bytes = [System.IO.File]::ReadAllBytes($ExePath)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Invalid MZ header on $Label ($ExePath)."
    }
    $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0x40 -or ($peOffset + 26) -gt $bytes.Length) {
        throw "Invalid PE header offset on $Label ($ExePath)."
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "Missing PE signature on $Label ($ExePath)."
    }
    $machine = [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
    $magic = [System.BitConverter]::ToUInt16($bytes, $peOffset + 24)
    if ($machine -ne 0x8664) {
        throw ("Expected AMD64 machine (0x8664) for {0}, got 0x{1:X4} ({2})." -f $Label, $machine, $ExePath)
    }
    if ($magic -ne 0x020B) {
        throw ("Expected PE32+ magic (0x020B) for {0}, got 0x{1:X4} ({2})." -f $Label, $magic, $ExePath)
    }
}

function Assert-ValidPe([string]$ExePath, [string]$Label) {
    $bytes = [System.IO.File]::ReadAllBytes($ExePath)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Invalid MZ header on $Label ($ExePath)."
    }
    $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0x40 -or ($peOffset + 26) -gt $bytes.Length) {
        throw "Invalid PE header offset on $Label ($ExePath)."
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "Missing PE signature on $Label ($ExePath)."
    }
}

# 1. Read APP_VERSION and APP_VERSION_TUPLE directly from core/version.py
$VersionPy = Join-Path $RepoRoot "core\version.py"
Assert-RegularFile -FilePath $VersionPy -Label "core/version.py"
$versionText = Get-Content -LiteralPath $VersionPy -Raw
$verMatch = [regex]::Match($versionText, 'APP_VERSION\s*=\s*"([^"]+)"')
$tupleMatch = [regex]::Match($versionText, 'APP_VERSION_TUPLE\s*=\s*\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)')
if (-not $verMatch.Success -or -not $tupleMatch.Success) {
    throw "Unable to parse APP_VERSION and APP_VERSION_TUPLE from $VersionPy."
}
$appVersion = $verMatch.Groups[1].Value
$appVersionNumeric = "{0}.{1}.{2}.{3}" -f $tupleMatch.Groups[1].Value, $tupleMatch.Groups[2].Value, $tupleMatch.Groups[3].Value, $tupleMatch.Groups[4].Value
if ([string]::IsNullOrWhiteSpace($OutputBaseFilename)) {
    $OutputBaseFilename = "MyTunnelSetup-$appVersion-x64-unsigned"
}

if ($ExpectedPythonZipSha256.Trim() -notmatch '^[0-9a-fA-F]{64}$') {
    throw "ExpectedPythonZipSha256 must be a valid 64-character hexadecimal SHA-256 digest."
}
$expectedZipSha = $ExpectedPythonZipSha256.Trim().ToLowerInvariant()

# 2. Resolve and validate all inputs (fail closed on missing/reparse/bad-PE)
$IssPath = Join-Path $RepoRoot "packaging\mytunnel_setup.iss"
$GuiDistPath = Resolve-RepoPath $GuiDistDir
$GuiExePath = Join-Path $GuiDistPath "MyTunnel.exe"
$InstallerScriptFull = Resolve-RepoPath $InstallerScript
$HelperPyFull = Resolve-RepoPath $HelperPy
$LauncherExeFull = Resolve-RepoPath $LauncherExe
$PythonZipFull = Resolve-RepoPath $PythonEmbedZip
$OutputDirFull = Resolve-RepoPath $OutputDir
$InnoBuildDir = Resolve-RepoPath $WorkDir
$CPythonLicenseOut = Join-Path $InnoBuildDir "CPython-LICENSE.txt"

Assert-RegularFile -FilePath $IssPath -Label "Inno Setup script"
Assert-Directory -DirPath $GuiDistPath -Label "GUI dist directory"
Assert-RegularFile -FilePath $GuiExePath -Label "GUI executable"
Assert-RegularFile -FilePath $InstallerScriptFull -Label "protected helper installer script"
Assert-RegularFile -FilePath $HelperPyFull -Label "elevated helper script"
Assert-RegularFile -FilePath $LauncherExeFull -Label "native launcher executable"
Assert-RegularFile -FilePath $PythonZipFull -Label "CPython embeddable ZIP"

Assert-PE64X64 -ExePath $LauncherExeFull -Label "native launcher executable"
Assert-PE64X64 -ExePath $GuiExePath -Label "GUI executable"

$RequiredCompliance = @(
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
foreach ($rel in $RequiredCompliance) {
    $compPath = Join-Path $GuiDistPath $rel
    Assert-RegularFile -FilePath $compPath -Label "compliance file '$rel'"
    if ((Get-Item -LiteralPath $compPath).Length -le 0) {
        throw "Required compliance file '$rel' is empty: $compPath"
    }
}

# 3. Compute SHA-256 digests and verify pinned CPython ZIP
$installerSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $InstallerScriptFull).Hash.ToLowerInvariant()
$helperSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $HelperPyFull).Hash.ToLowerInvariant()
$launcherSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $LauncherExeFull).Hash.ToLowerInvariant()
$pythonZipSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $PythonZipFull).Hash.ToLowerInvariant()

if ($pythonZipSha -ne $expectedZipSha) {
    throw "CPython embeddable ZIP SHA-256 mismatch (expected=$expectedZipSha, actual=$pythonZipSha)."
}

# 4. Extract LICENSE.txt from verified CPython embeddable ZIP
if (-not (Test-Path -LiteralPath $InnoBuildDir)) {
    New-Item -ItemType Directory -Path $InnoBuildDir -Force | Out-Null
}
$zip = [System.IO.Compression.ZipFile]::OpenRead($PythonZipFull)
try {
    $licenseEntry = $zip.Entries | Where-Object { $_.FullName -eq "LICENSE.txt" } | Select-Object -First 1
    if (-not $licenseEntry -or $licenseEntry.Length -le 0) {
        throw "CPython embeddable ZIP is missing a non-empty LICENSE.txt entry."
    }
    $inStream = $licenseEntry.Open()
    try {
        $outStream = [System.IO.File]::Create($CPythonLicenseOut)
        try {
            $inStream.CopyTo($outStream)
        } finally {
            $outStream.Dispose()
        }
    } finally {
        $inStream.Dispose()
    }
} finally {
    $zip.Dispose()
}
if ((Get-Item -LiteralPath $CPythonLicenseOut).Length -le 0) {
    throw "Extracted CPython-LICENSE.txt is empty: $CPythonLicenseOut"
}

# 5. Assemble ISCC defines and print pinned digests
$isccArgs = @(
    "/DMyAppVersion=$appVersion",
    "/DMyAppVersionNumeric=$appVersionNumeric",
    "/DGuiDistDir=$GuiDistPath",
    "/DInstallerScriptPath=$InstallerScriptFull",
    "/DHelperPyPath=$HelperPyFull",
    "/DLauncherExePath=$LauncherExeFull",
    "/DPythonEmbedZipPath=$PythonZipFull",
    "/DCPythonLicensePath=$CPythonLicenseOut",
    "/DExpectedInstallerSha256=$installerSha",
    "/DExpectedHelperSha256=$helperSha",
    "/DExpectedLauncherSha256=$launcherSha",
    "/DExpectedPythonZipSha256=$pythonZipSha",
    "/DOutputDir=$OutputDirFull",
    "/DOutputBaseFilename=$OutputBaseFilename",
    $IssPath
)

Write-Output "[INFO] AppVersion: $appVersion ($appVersionNumeric)"
Write-Output "[INFO] ExpectedInstallerSha256: $installerSha"
Write-Output "[INFO] ExpectedHelperSha256: $helperSha"
Write-Output "[INFO] ExpectedLauncherSha256: $launcherSha"
Write-Output "[INFO] ExpectedPythonZipSha256: $pythonZipSha"
Write-Output "[INFO] Extracted CPython license: $CPythonLicenseOut"
Write-Output ("[INFO] ISCC command: ISCC.exe " + ($isccArgs -join " "))

if ($DryRun) {
    Write-Output "[PASS] Dry-run pre-flight checks succeeded."
    exit 0
}

# 6. Locate and run Inno Setup 6 compiler
$resolvedIscc = $null
if (-not [string]::IsNullOrWhiteSpace($IsccPath)) {
    if (-not (Test-Path -LiteralPath $IsccPath -PathType Leaf)) {
        throw "Explicit -IsccPath not found: $IsccPath"
    }
    $resolvedIscc = [System.IO.Path]::GetFullPath($IsccPath)
} else {
    $cmdIscc = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($cmdIscc) {
        $resolvedIscc = $cmdIscc.Source
    } else {
        foreach ($cand in @("C:\Program Files (x86)\Inno Setup 6\ISCC.exe", "C:\Program Files\Inno Setup 6\ISCC.exe")) {
            if (Test-Path -LiteralPath $cand -PathType Leaf) {
                $resolvedIscc = $cand
                break
            }
        }
    }
}
if (-not $resolvedIscc) {
    throw "Inno Setup 6 compiler (ISCC.exe) not found. Install Inno Setup 6 or supply -IsccPath."
}

if (-not (Test-Path -LiteralPath $OutputDirFull)) {
    New-Item -ItemType Directory -Path $OutputDirFull -Force | Out-Null
}

Write-Output "[INFO] Running Inno Setup compiler: $resolvedIscc"
& $resolvedIscc @isccArgs
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed (exit $LASTEXITCODE)."
}

$OutputExe = Join-Path $OutputDirFull ($OutputBaseFilename + ".exe")
Assert-RegularFile -FilePath $OutputExe -Label "built installer executable"
Assert-ValidPe -ExePath $OutputExe -Label "built installer executable"
$outSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $OutputExe).Hash.ToLowerInvariant()
$outSize = (Get-Item -LiteralPath $OutputExe).Length
Write-Output "[PASS] Built installer: $OutputExe ($outSize bytes)"
Write-Output "[INFO] Installer SHA-256: $outSha"
