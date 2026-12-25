<#
.SYNOPSIS
    Protected Administrator installer for MyTunnel's elevated helper.
.DESCRIPTION
    Installs the MyTunnel helper and an isolated, signature-verified Python 3.13
    runtime into C:\Program Files\MyTunnel\.

    IMPORTANT EXTERNAL TRUST MODEL:
    An executing script cannot establish its own pre-launch integrity or trust root.
    Before invoking this installer as Administrator, the operator MUST externally:
    1. Copy this script, elevated_helper.py, mytunnel_launcher.exe, and Python
       distribution into protected C:\Program Files\MyTunnel_Staging\.
    2. Compute and verify the SHA-256 of the staged installer script against an
       independently trusted checksum before launching PowerShell.
    3. Invoke powershell.exe -NoProfile as Administrator passing explicit
       -ExpectedInstallerSha256, -ExpectedHelperSha256, -StagedLauncherPath,
       and -ExpectedLauncherSha256 parameters.
    Internal hash checks validate post-launch consistency only, never pre-launch trust.

    RUNTIME MODE SUPPORT:
    - -PythonEmbedZipPath + -ExpectedPythonZipSha256 + -StagedLauncherPath +
      -ExpectedLauncherSha256 (APPROVED TARGET PATH):
      Validates the staged native launcher (regular file, non-reparse, SHA-256,
      AMD64 PE32+), extracts the verified official CPython 3.13.17 x64
      embeddable ZIP into a per-run temporary directory, normalizes it to the
      exact 6-file root + 25-file DLLs\ layout required by the native launcher,
      installs mytunnel_launcher.exe into the root alongside mytunnel_helper.py
      and install_manifest.json, transactionally publishes LICENSE.txt outside
      runtime_py and install_manifest.json only after installation succeeds,
      and cleans up all temporary directories.
    - -SourcePythonDir + -ExpectedStdlibSha256 (LEGACY MINIMAL-COPY MODE):
      Copies only 6 binaries (python.exe, python313.dll, vcruntime140.dll,
      vcruntime140_1.dll, DLLs\_ctypes.pyd, DLLs\libffi-8.dll) plus pre-built
      python313.zip. It is NOT equivalent to the normalized 25-file embeddable
      runtime layout and is NOT approved for full native-launcher parity until
      all runtime dependencies are separately audited and validated.
#>

[CmdletBinding()]
param(
    [string]$StagedHelperPath = "",
    [string]$ExpectedHelperSha256 = "",
    [string]$StagedLauncherPath = "",
    [string]$ExpectedLauncherSha256 = "",
    [string]$ExpectedInstallerSha256 = "",

    [string]$PythonEmbedZipPath = "",
    [string]$ExpectedPythonZipSha256 = "",

    [string]$SourcePythonDir = "",
    [string]$ExpectedStdlibSha256 = "",

    [string]$InstallRoot = "C:\Program Files\MyTunnel",
    [string]$StagingRoot = "C:\Program Files\MyTunnel_Staging"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop

function Assert-Sha256Hex {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($Value) -or ($Value.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
        throw "$Label must be a valid 64-character hexadecimal SHA-256 digest."
    }
    return $Value.Trim().ToLowerInvariant()
}

function Assert-PathComponentsNoReparse {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath,
        [int]$RequireExistingPrefixLen = 0
    )
    $trimmed = $FullPath.TrimEnd('\')
    $root = [System.IO.Path]::GetPathRoot($trimmed)
    if ([string]::IsNullOrWhiteSpace($root) -or $root.StartsWith("\\")) {
        throw "Path '$FullPath' must use a local drive root without UNC/device prefixes."
    }
    $rootTrim = $root.TrimEnd('\')
    Assert-NoReparsePoint -PathToCheck ($rootTrim + "\")

    if ($trimmed.Length -le $rootTrim.Length) {
        return
    }
    $rel = $trimmed.Substring($rootTrim.Length).TrimStart('\')
    if ([string]::IsNullOrWhiteSpace($rel)) {
        return
    }
    $current = $rootTrim + "\"
    foreach ($segment in $rel.Split('\')) {
        if ([string]::IsNullOrWhiteSpace($segment)) {
            continue
        }
        $current = Join-Path $current $segment
        if ($RequireExistingPrefixLen -gt 0 -and $current.Length -le $RequireExistingPrefixLen) {
            Assert-NoReparsePoint -PathToCheck $current
        } else {
            Assert-NoReparsePoint -PathToCheck $current -AllowMissing
        }
    }
}

function Assert-ProtectedPathPrefix {
    param(
        [Parameter(Mandatory = $true)][string]$CandidatePath,
        [Parameter(Mandatory = $true)][string]$RequiredParentRoot,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($CandidatePath) -or [string]::IsNullOrWhiteSpace($RequiredParentRoot)) {
        throw "$Label path and parent root cannot be empty."
    }
    if ($CandidatePath.StartsWith("\\") -or $RequiredParentRoot.StartsWith("\\")) {
        throw "$Label path must not use UNC or device path prefixes ('\\')."
    }
    if (-not [System.IO.Path]::IsPathRooted($CandidatePath) -or -not [System.IO.Path]::IsPathRooted($RequiredParentRoot)) {
        throw "$Label path must be fully rooted."
    }
    if ($CandidatePath.Length -gt 2 -and $CandidatePath.Substring(2).Contains(":")) {
        throw "$Label path must not contain alternate data stream colons (':')."
    }
    if ($CandidatePath -match '(^|[\\/])\.\.([\\/]|$)' -or $RequiredParentRoot -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "$Label path must not contain traversal segments ('..')."
    }
    $fullCandidate = [System.IO.Path]::GetFullPath($CandidatePath).TrimEnd('\')
    $fullParent = [System.IO.Path]::GetFullPath($RequiredParentRoot).TrimEnd('\')

    if ($fullCandidate.Equals($fullParent, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "$Label must be a subdirectory inside '$fullParent', not the root itself."
    }
    if (-not $fullCandidate.StartsWith(($fullParent + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "$Label ('$fullCandidate') must reside inside protected directory '$fullParent'."
    }
    Assert-PathComponentsNoReparse -FullPath $fullCandidate -RequireExistingPrefixLen $fullParent.Length
    return $fullCandidate
}

function Assert-NoReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string]$PathToCheck,
        [switch]$AllowMissing
    )
    $item = $null
    try {
        $item = Get-Item -LiteralPath $PathToCheck -Force -ErrorAction Stop
    } catch {
        $inner = $_.Exception
        $isMissing = (
            ($inner -is [System.Management.Automation.ItemNotFoundException]) -or
            ($null -ne $_.ErrorRecord -and $_.ErrorRecord.Exception -is [System.Management.Automation.ItemNotFoundException])
        )
        if ($isMissing) {
            if ($AllowMissing) {
                return
            }
            throw "Required path does not exist for reparse-point check: '$PathToCheck'."
        }
        throw "Failed to inspect file attributes for '$PathToCheck': $($inner.Message)"
    }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Security violation: '$PathToCheck' is a reparse point / junction / symlink."
    }
}

function Assert-SafeDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$DirectoryPath
    )
    Assert-NoReparsePoint -PathToCheck $DirectoryPath
    $acl = Get-Acl -LiteralPath $DirectoryPath -ErrorAction Stop
    if ($null -eq $acl -or $null -eq $acl.Access -or $acl.Access.Count -eq 0) {
        throw "Directory '$DirectoryPath' has a missing or empty DACL."
    }
    $allowedOwners = @("NT AUTHORITY\SYSTEM", "BUILTIN\Administrators")
    if ($allowedOwners -notcontains $acl.Owner) {
        throw "Unsafe owner '$($acl.Owner)' on '$DirectoryPath' (must be SYSTEM or Administrators)."
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "Directory '$DirectoryPath' DACL must block inheritance (AreAccessRulesProtected=true)."
    }

    $allowedUsersMask = [int](
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute `
        -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
    )
    $requiredInherit = (
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit `
        -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    )
    $fullControlMask = [int][System.Security.AccessControl.FileSystemRights]::FullControl
    $rxMask = [int][System.Security.AccessControl.FileSystemRights]::ReadAndExecute

    $hasSystemFull = $false
    $hasAdminFull = $false
    $seenIdentities = @{}

    foreach ($rule in $acl.Access) {
        if ($rule.IsInherited) {
            throw "Unexpected inherited ACE found on '$DirectoryPath'."
        }
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "Unexpected non-Allow ACE type '$($rule.AccessControlType)' on '$DirectoryPath'."
        }
        if ($rule.InheritanceFlags -ne $requiredInherit) {
            throw "Unsupported InheritanceFlags '$($rule.InheritanceFlags)' on '$DirectoryPath' (must be ContainerInherit|ObjectInherit)."
        }
        $propProp = $rule.PSObject.Properties["PropagationFlags"]
        if ($null -ne $propProp -and $propProp.Value -ne [System.Security.AccessControl.PropagationFlags]::None) {
            throw "Unsupported PropagationFlags '$($propProp.Value)' on '$DirectoryPath' (must be None)."
        }

        $id = $rule.IdentityReference.Value
        if ([string]::IsNullOrWhiteSpace($id)) {
            throw "Malformed ACE with empty identity on '$DirectoryPath'."
        }
        if ($seenIdentities.ContainsKey($id)) {
            throw "Duplicate or conflicting ACE found for '$id' on '$DirectoryPath'."
        }
        $seenIdentities[$id] = $true

        $maskInt = [int]$rule.FileSystemRights
        if ($id -eq "NT AUTHORITY\SYSTEM" -or $id -eq "BUILTIN\Administrators") {
            if ($maskInt -ne $fullControlMask) {
                throw "Unexpected or incomplete permissions ($maskInt) for '$id' on '$DirectoryPath' (exact FullControl required)."
            }
            if ($id -eq "NT AUTHORITY\SYSTEM") { $hasSystemFull = $true }
            if ($id -eq "BUILTIN\Administrators") { $hasAdminFull = $true }
            continue
        }

        if ($id -eq "BUILTIN\Users") {
            if (($maskInt -band (-bnot $allowedUsersMask)) -ne 0) {
                throw "Unsafe write/modify ACE for 'BUILTIN\Users' on '$DirectoryPath'."
            }
            if (($maskInt -band $rxMask) -ne $rxMask) {
                throw "Unexpected permission mask for 'BUILTIN\Users' on '$DirectoryPath'."
            }
            continue
        }

        throw "Unexpected identity '$id' in DACL of '$DirectoryPath'."
    }

    if (-not $hasSystemFull -or -not $hasAdminFull) {
        throw "Directory '$DirectoryPath' is missing required FullControl ACEs for SYSTEM and Administrators."
    }
}

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $expected = Assert-Sha256Hex -Value $ExpectedSha256 -Label $Label
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Missing file for $Label integrity check: '$FilePath'."
    }
    Assert-NoReparsePoint -PathToCheck $FilePath
    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for $Label ('$FilePath'). Expected $expected, got $actual."
    }
    return $actual
}

function Parse-X500Rdns {
    param(
        [Parameter(Mandatory = $true)][string]$Subject
    )
    $rdns = @{}
    $len = $Subject.Length
    $i = 0
    while ($i -lt $len) {
        while ($i -lt $len -and ($Subject[$i] -eq ' ' -or $Subject[$i] -eq ',')) { $i++ }
        if ($i -ge $len) { break }
        $keyStart = $i
        while ($i -lt $len -and $Subject[$i] -ne '=') { $i++ }
        if ($i -ge $len) { break }
        $key = $Subject.Substring($keyStart, $i - $keyStart).Trim().ToUpperInvariant()
        $i++ # skip '='
        while ($i -lt $len -and $Subject[$i] -eq ' ') { $i++ }
        $valBuilder = New-Object System.Text.StringBuilder
        if ($i -lt $len -and $Subject[$i] -eq '"') {
            $i++
            while ($i -lt $len) {
                $ch = $Subject[$i]
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    $i++
                    [void]$valBuilder.Append($Subject[$i])
                } elseif ($ch -eq '"') {
                    $i++
                    break
                } else {
                    [void]$valBuilder.Append($ch)
                }
                $i++
            }
        } else {
            while ($i -lt $len -and $Subject[$i] -ne ',') {
                $ch = $Subject[$i]
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    $i++
                    [void]$valBuilder.Append($Subject[$i])
                } else {
                    [void]$valBuilder.Append($ch)
                }
                $i++
            }
        }
        $val = $valBuilder.ToString().Trim()
        if (-not $rdns.ContainsKey($key)) {
            $rdns[$key] = $val
        }
    }
    return $rdns
}

function Assert-AuthenticodeSigner {
    param(
        [Parameter(Mandatory = $true)][string]$BinaryPath,
        [string[]]$AllowedSigners = @("Python Software Foundation", "Microsoft Corporation")
    )
    Assert-NoReparsePoint -PathToCheck $BinaryPath
    $sig = Get-AuthenticodeSignature -LiteralPath $BinaryPath
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "Authenticode signature invalid for '$BinaryPath' (status: $($sig.Status))."
    }
    if ($null -eq $sig.SignerCertificate -or [string]::IsNullOrWhiteSpace($sig.SignerCertificate.Thumbprint)) {
        throw "Authenticode certificate metadata missing for '$BinaryPath'."
    }
    $subject = [string]$sig.SignerCertificate.Subject
    $rdns = Parse-X500Rdns -Subject $subject
    $cn = if ($rdns.ContainsKey("CN")) { [string]$rdns["CN"] } else { "" }
    $org = if ($rdns.ContainsKey("O")) { [string]$rdns["O"] } else { "" }

    $exactProfiles = @{
        "Python Software Foundation" = @(
            @{ CN = "Python Software Foundation"; O = "Python Software Foundation" }
        )
        "Microsoft Corporation" = @(
            @{ CN = "Microsoft Windows Software Compatibility Publisher"; O = "Microsoft Corporation" },
            @{ CN = "Microsoft Corporation"; O = "Microsoft Corporation" }
        )
    }

    $matched = $false
    foreach ($allowed in $AllowedSigners) {
        if (-not $exactProfiles.ContainsKey($allowed)) {
            throw "Unsupported signer policy label '$allowed'."
        }
        foreach ($prof in $exactProfiles[$allowed]) {
            if ($cn -ceq $prof.CN -and $org -ceq $prof.O) {
                $matched = $true
                break
            }
        }
        if ($matched) { break }
    }
    if (-not $matched) {
        throw "Untrusted signer '$subject' on '$BinaryPath' (exact CN/O mismatch)."
    }
}

function Get-TrustedIcaclsPath {
    $sysDir = [Environment]::GetFolderPath("System")
    if ([string]::IsNullOrWhiteSpace($sysDir) -or $sysDir.StartsWith("\\") -or -not [System.IO.Path]::IsPathRooted($sysDir)) {
        throw "Unable to resolve authoritative Windows System32 directory for icacls.exe."
    }
    $fullSysDir = [System.IO.Path]::GetFullPath($sysDir).TrimEnd('\')
    Assert-PathComponentsNoReparse -FullPath $fullSysDir -RequireExistingPrefixLen $fullSysDir.Length
    $icaclsPath = Join-Path $fullSysDir "icacls.exe"
    Assert-NoReparsePoint -PathToCheck $icaclsPath
    if (-not (Test-Path -LiteralPath $icaclsPath -PathType Leaf)) {
        throw "Trusted icacls.exe not found at '$icaclsPath'."
    }
    return $icaclsPath
}

function Get-ExpectedRuntimePthContent {
    return "python313.zip`r`n.`r`nDLLs`r`n"
}

function Assert-ExactPythonPthFile {
    param(
        [Parameter(Mandatory = $true)][string]$PthPath
    )
    Assert-NoReparsePoint -PathToCheck $PthPath
    if (-not (Test-Path -LiteralPath $PthPath -PathType Leaf)) {
        throw "Missing isolated Python _pth file at '$PthPath'."
    }
    $bytes = [System.IO.File]::ReadAllBytes($PthPath)
    $strictAscii = New-Object System.Text.ASCIIEncoding
    $text = $strictAscii.GetString($bytes)
    foreach ($b in $bytes) {
        if ($b -gt 127) {
            throw "Python _pth file '$PthPath' contains non-ASCII bytes."
        }
    }
    $expectedLines = @("python313.zip", ".", "DLLs")
    $actualLines = @($text -split "`r?`n")
    while ($actualLines.Count -gt 0 -and $actualLines[$actualLines.Count - 1] -eq "") {
        if ($actualLines.Count -eq 1) { $actualLines = @() }
        else { $actualLines = $actualLines[0..($actualLines.Count - 2)] }
    }
    if ($actualLines.Count -ne $expectedLines.Count) {
        throw "Python _pth file '$PthPath' does not match exact allowed line count."
    }
    for ($idx = 0; $idx -lt $expectedLines.Count; $idx++) {
        if ($actualLines[$idx] -cne $expectedLines[$idx]) {
            throw "Python _pth file '$PthPath' line $($idx + 1) does not match expected configuration."
        }
    }
}

function Assert-NoUnexpectedRuntimeFiles {
    param(
        [Parameter(Mandatory = $true)][string]$RuntimeStageDir
    )
    $disallowedExts = @(".py", ".pyc", ".pyo", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".hta")
    $items = Get-ChildItem -LiteralPath $RuntimeStageDir -Recurse -Force
    foreach ($item in $items) {
        Assert-NoReparsePoint -PathToCheck $item.FullName
        if (-not $item.PSIsContainer) {
            $ext = $item.Extension.ToLowerInvariant()
            if ($disallowedExts -contains $ext) {
                throw "Disallowed file '$($item.Name)' detected inside Python runtime staging directory."
            }
        }
    }
}

function Get-ExpectedEmbedRootFiles {
    return @(
        "python.exe",
        "python313.dll",
        "python313.zip",
        "python313._pth",
        "vcruntime140.dll",
        "vcruntime140_1.dll"
    )
}

function Get-ExpectedEmbedRootCopyFiles {
    return @(
        "python.exe",
        "python313.dll",
        "python313.zip",
        "vcruntime140.dll",
        "vcruntime140_1.dll"
    )
}

function Get-ExpectedEmbedDllsFiles {
    # Verified CPython 3.13.17 windows x64 embeddable package DLL/PYD set (25 files).
    return @(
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
        "winsound.pyd"
    )
}

function Get-ExcludedEmbedFiles {
    return @("pythonw.exe", "python.cat")
}

function Assert-Pe64Binary {
    param(
        [Parameter(Mandatory = $true)][string]$BinaryPath
    )
    Assert-NoReparsePoint -PathToCheck $BinaryPath
    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        throw "Missing binary for PE64 verification: '$BinaryPath'."
    }
    $fs = [System.IO.File]::Open($BinaryPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($fs.Length -lt 128) {
            throw "Binary '$BinaryPath' is too small to be a valid PE32+ image."
        }
        $br = New-Object System.IO.BinaryReader($fs)
        $mz = $br.ReadUInt16()
        if ($mz -ne 0x5A4D) {
            throw "Binary '$BinaryPath' is missing MZ DOS signature."
        }
        $fs.Position = 0x3C
        $peOff = $br.ReadInt32()
        if ($peOff -le 0 -or ([long]$peOff + 26) -gt $fs.Length) {
            throw "Binary '$BinaryPath' has invalid PE header offset ($peOff)."
        }
        $fs.Position = $peOff
        $peSig = $br.ReadUInt32()
        if ($peSig -ne 0x00004550) {
            throw "Binary '$BinaryPath' is missing PE signature."
        }
        $machine = $br.ReadUInt16()
        if ($machine -ne 0x8664) {
            throw "Binary '$BinaryPath' is not AMD64 (machine 0x$($machine.ToString('X4')))."
        }
        $fs.Position = $peOff + 24
        $optMagic = $br.ReadUInt16()
        if ($optMagic -ne 0x020B) {
            throw "Binary '$BinaryPath' is not PE32+ (magic 0x$($optMagic.ToString('X4')))."
        }
    } finally {
        $fs.Dispose()
    }
}

function Assert-ValidatedLauncherExecutable {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$LauncherPath,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ExpectedSha256
    )
    $expected = Assert-Sha256Hex -Value $ExpectedSha256 -Label "ExpectedLauncherSha256"
    if ([string]::IsNullOrWhiteSpace($LauncherPath)) {
        throw "StagedLauncherPath is required."
    }
    if ($LauncherPath.StartsWith("\\")) {
        throw "StagedLauncherPath must not use UNC or device path prefixes ('\\')."
    }
    if (-not [System.IO.Path]::IsPathRooted($LauncherPath)) {
        throw "StagedLauncherPath must be fully rooted."
    }
    if ($LauncherPath.Length -gt 2 -and $LauncherPath.Substring(2).Contains(":")) {
        throw "StagedLauncherPath must not contain alternate data stream colons (':')."
    }
    if ($LauncherPath -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "StagedLauncherPath must not contain traversal segments ('..')."
    }
    $fullPath = [System.IO.Path]::GetFullPath($LauncherPath)
    Assert-PathComponentsNoReparse -FullPath $fullPath
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Staged native launcher executable is missing or not a regular file: '$fullPath'."
    }
    Assert-NoReparsePoint -PathToCheck $fullPath
    Assert-Pe64Binary -BinaryPath $fullPath
    $actual = Assert-FileSha256 -FilePath $fullPath -ExpectedSha256 $expected -Label "StagedLauncher"
    return $actual
}

function Write-ExactRuntimePthFile {
    param(
        [Parameter(Mandatory = $true)][string]$RuntimeDir
    )
    Assert-NoReparsePoint -PathToCheck $RuntimeDir
    $pthPath = Join-Path $RuntimeDir "python313._pth"
    Assert-NoReparsePoint -PathToCheck $pthPath -AllowMissing
    $expectedBytes = [System.Text.Encoding]::ASCII.GetBytes((Get-ExpectedRuntimePthContent))
    [System.IO.File]::WriteAllBytes($pthPath, $expectedBytes)
    $actualBytes = [System.IO.File]::ReadAllBytes($pthPath)
    if ($actualBytes.Length -ne $expectedBytes.Length) {
        throw "Written python313._pth length mismatch at '$pthPath'."
    }
    for ($i = 0; $i -lt $expectedBytes.Length; $i++) {
        if ($actualBytes[$i] -ne $expectedBytes[$i]) {
            throw "Written python313._pth byte mismatch at offset $i."
        }
    }
    Assert-ExactPythonPthFile -PthPath $pthPath
    return $pthPath
}

function Assert-NormalizedPythonRuntimeLayout {
    param(
        [Parameter(Mandatory = $true)][string]$RuntimeDir
    )
    if (-not (Test-Path -LiteralPath $RuntimeDir -PathType Container)) {
        throw "Normalized runtime directory missing: '$RuntimeDir'."
    }
    Assert-NoReparsePoint -PathToCheck $RuntimeDir

    $expectedRootFiles = @(Get-ExpectedEmbedRootFiles | Sort-Object)
    $expectedDllsFiles = @(Get-ExpectedEmbedDllsFiles | Sort-Object)

    $rootItems = @(Get-ChildItem -LiteralPath $RuntimeDir -Force)
    foreach ($ri in $rootItems) {
        Assert-NoReparsePoint -PathToCheck $ri.FullName
    }
    $actualRootDirs = @($rootItems | Where-Object { $_.PSIsContainer } | Select-Object -ExpandProperty Name | Sort-Object)
    if ($actualRootDirs.Count -ne 1 -or $actualRootDirs[0] -cne "DLLs") {
        throw "Normalized runtime root must contain ONLY the 'DLLs' subdirectory (found: '$($actualRootDirs -join ',')')."
    }
    $actualRootFiles = @($rootItems | Where-Object { -not $_.PSIsContainer } | Select-Object -ExpandProperty Name | Sort-Object)
    if ($actualRootFiles.Count -ne $expectedRootFiles.Count) {
        throw "Normalized runtime root file count mismatch (expected $($expectedRootFiles.Count), got $($actualRootFiles.Count): '$($actualRootFiles -join ',')')."
    }
    for ($i = 0; $i -lt $expectedRootFiles.Count; $i++) {
        if ($actualRootFiles[$i] -cne $expectedRootFiles[$i]) {
            throw "Normalized runtime root mismatch: expected '$($expectedRootFiles[$i])', found '$($actualRootFiles[$i])'."
        }
    }

    $dllsDir = Join-Path $RuntimeDir "DLLs"
    Assert-NoReparsePoint -PathToCheck $dllsDir
    $dllItems = @(Get-ChildItem -LiteralPath $dllsDir -Force)
    foreach ($di in $dllItems) {
        Assert-NoReparsePoint -PathToCheck $di.FullName
        if ($di.PSIsContainer) {
            throw "Unexpected subdirectory '$($di.Name)' inside normalized runtime DLLs directory."
        }
        $ext = $di.Extension.ToLowerInvariant()
        if ($ext -notin @(".dll", ".pyd")) {
            throw "Unexpected file extension '$($di.Name)' inside normalized runtime DLLs directory."
        }
        if ($di.Name.ToLowerInvariant() -in @("python313.dll", "vcruntime140.dll", "vcruntime140_1.dll")) {
            throw "Root runtime binary '$($di.Name)' must not be placed inside DLLs directory."
        }
    }
    $actualDllsFiles = @($dllItems | Select-Object -ExpandProperty Name | Sort-Object)
    if ($actualDllsFiles.Count -ne $expectedDllsFiles.Count) {
        throw "Normalized runtime DLLs file count mismatch (expected $($expectedDllsFiles.Count), got $($actualDllsFiles.Count))."
    }
    for ($i = 0; $i -lt $expectedDllsFiles.Count; $i++) {
        if ($actualDllsFiles[$i] -cne $expectedDllsFiles[$i]) {
            throw "Normalized runtime DLLs mismatch: expected '$($expectedDllsFiles[$i])', found '$($actualDllsFiles[$i])'."
        }
    }

    $zipInfo = Get-Item -LiteralPath (Join-Path $RuntimeDir "python313.zip") -Force
    if ($zipInfo.Length -le 0) {
        throw "Normalized runtime python313.zip is empty."
    }

    $pthPath = Join-Path $RuntimeDir "python313._pth"
    $expectedPthBytes = [System.Text.Encoding]::ASCII.GetBytes((Get-ExpectedRuntimePthContent))
    $actualPthBytes = [System.IO.File]::ReadAllBytes($pthPath)
    if ($actualPthBytes.Length -ne $expectedPthBytes.Length) {
        throw "Normalized python313._pth must be exact ASCII CRLF without BOM ($($expectedPthBytes.Length) bytes)."
    }
    for ($i = 0; $i -lt $expectedPthBytes.Length; $i++) {
        if ($actualPthBytes[$i] -ne $expectedPthBytes[$i]) {
            throw "Normalized python313._pth content differs from exact expected bytes at offset $i."
        }
    }
    Assert-ExactPythonPthFile -PthPath $pthPath

    $msRuntimeNames = @("vcruntime140.dll", "vcruntime140_1.dll")
    $allBins = @(Get-ChildItem -LiteralPath $RuntimeDir -Recurse -File | Where-Object { $_.Extension.ToLowerInvariant() -in @(".exe", ".dll", ".pyd") })
    foreach ($bin in $allBins) {
        Assert-Pe64Binary -BinaryPath $bin.FullName
        $allowedForBin = if ($msRuntimeNames -contains $bin.Name.ToLowerInvariant()) {
            @("Microsoft Corporation")
        } else {
            @("Python Software Foundation")
        }
        Assert-AuthenticodeSigner -BinaryPath $bin.FullName -AllowedSigners $allowedForBin
    }
}

function Remove-SecureTempDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$DirectoryPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($DirectoryPath)) {
        return
    }
    Assert-NoReparsePoint -PathToCheck $DirectoryPath -AllowMissing
    if (-not (Test-Path -LiteralPath $DirectoryPath)) {
        return
    }
    Remove-Item -LiteralPath $DirectoryPath -Recurse -Force -ErrorAction Stop
    Assert-NoReparsePoint -PathToCheck $DirectoryPath -AllowMissing
    if (Test-Path -LiteralPath $DirectoryPath) {
        throw "Failed to remove temporary $Label directory '$DirectoryPath'."
    }
}

function Publish-StagedLicenseFile {
    param(
        [Parameter(Mandatory = $true)][string]$TempLicensePath,
        [Parameter(Mandatory = $true)][string]$PublishedLicensePath,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$StagingRootDir
    )
    $expected = Assert-Sha256Hex -Value $ExpectedSha256 -Label "ExpectedLicenseSha256"
    $safeStaging = [System.IO.Path]::GetFullPath($StagingRootDir).TrimEnd('\')
    $safeTemp = Assert-ProtectedPathPrefix -CandidatePath $TempLicensePath -RequiredParentRoot $safeStaging -Label "TempLicensePath"
    $safePublished = Assert-ProtectedPathPrefix -CandidatePath $PublishedLicensePath -RequiredParentRoot $safeStaging -Label "PublishedLicensePath"

    $null = Assert-FileSha256 -FilePath $safeTemp -ExpectedSha256 $expected -Label "TempLicense"
    if (Test-Path -LiteralPath $safePublished -PathType Container) {
        throw "Published license path '$safePublished' must be a file, not a directory."
    }
    Assert-NoReparsePoint -PathToCheck $safePublished -AllowMissing

    # Ensure every parent directory between StagingRootDir and PublishedLicensePath exists securely.
    $pubDir = Split-Path -Path $safePublished -Parent
    $relPubDir = $pubDir.Substring($safeStaging.Length).TrimStart('\')
    if (-not [string]::IsNullOrWhiteSpace($relPubDir)) {
        $cur = $safeStaging
        foreach ($seg in $relPubDir.Split('\')) {
            if ([string]::IsNullOrWhiteSpace($seg)) { continue }
            $cur = Join-Path $cur $seg
            New-SecureProgramFilesDir -DirectoryPath $cur
        }
    }
    Assert-NoReparsePoint -PathToCheck $pubDir

    $stageSibling = Join-Path $pubDir ("LICENSE.txt.new_" + [guid]::NewGuid().ToString("N"))
    $backupLicense = Join-Path $pubDir ("LICENSE.txt.bak_" + [guid]::NewGuid().ToString("N"))
    Assert-NoReparsePoint -PathToCheck $stageSibling -AllowMissing
    Assert-NoReparsePoint -PathToCheck $backupLicense -AllowMissing

    $replacedExisting = $false
    $createdFresh = $false
    $backupCleanupError = $null
    try {
        Copy-Item -LiteralPath $safeTemp -Destination $stageSibling -ErrorAction Stop
        $null = Assert-FileSha256 -FilePath $stageSibling -ExpectedSha256 $expected -Label "StagedPublishLicense"

        if (Test-Path -LiteralPath $safePublished -PathType Leaf) {
            [System.IO.File]::Replace($stageSibling, $safePublished, $backupLicense, $true)
            $replacedExisting = $true
        } else {
            Move-Item -LiteralPath $stageSibling -Destination $safePublished -ErrorAction Stop
            $createdFresh = $true
        }

        $null = Assert-FileSha256 -FilePath $safePublished -ExpectedSha256 $expected -Label "PublishedLicense"
    } catch {
        $pubErr = $_.Exception.Message
        $recoveryErrors = New-Object System.Collections.Generic.List[string]
        if ($createdFresh -and -not $replacedExisting) {
            try {
                Assert-NoReparsePoint -PathToCheck $safePublished -AllowMissing
                if (Test-Path -LiteralPath $safePublished) {
                    Remove-Item -LiteralPath $safePublished -Force -ErrorAction Stop
                    Assert-NoReparsePoint -PathToCheck $safePublished -AllowMissing
                    if (Test-Path -LiteralPath $safePublished) {
                        throw "Newly created license file remained present after removal attempt."
                    }
                }
            } catch {
                [void]$recoveryErrors.Add("Fresh license cleanup failed (retained at '$safePublished'): $($_.Exception.Message)")
            }
        } elseif ($replacedExisting -and (Test-Path -LiteralPath $backupLicense -PathType Leaf)) {
            try {
                $restoreTmp = Join-Path $pubDir ("LICENSE.txt.rst_" + [guid]::NewGuid().ToString("N"))
                Assert-NoReparsePoint -PathToCheck $restoreTmp -AllowMissing
                if (Test-Path -LiteralPath $safePublished -PathType Leaf) {
                    [System.IO.File]::Replace($backupLicense, $safePublished, $restoreTmp, $true)
                    if (Test-Path -LiteralPath $restoreTmp) {
                        Remove-Item -LiteralPath $restoreTmp -Force -ErrorAction Stop
                        if (Test-Path -LiteralPath $restoreTmp) {
                            [void]$recoveryErrors.Add("Temporary restore artifact retained at '$restoreTmp'.")
                        }
                    }
                } else {
                    Move-Item -LiteralPath $backupLicense -Destination $safePublished -ErrorAction Stop
                }
            } catch {
                [void]$recoveryErrors.Add("License restore failed (backup preserved at '$backupLicense'): $($_.Exception.Message)")
            }
        }
        if (Test-Path -LiteralPath $stageSibling) {
            try {
                Remove-Item -LiteralPath $stageSibling -Force -ErrorAction Stop
                if (Test-Path -LiteralPath $stageSibling) {
                    [void]$recoveryErrors.Add("Temporary staged publish file retained at '$stageSibling'.")
                }
            } catch {
                [void]$recoveryErrors.Add("Temporary staged publish cleanup failed (retained at '$stageSibling'): $($_.Exception.Message)")
            }
        }
        if ($recoveryErrors.Count -gt 0) {
            throw "License publication failed ($pubErr). $($recoveryErrors -join ' | ')"
        }
        throw
    } finally {
        if (Test-Path -LiteralPath $stageSibling) {
            try {
                Remove-Item -LiteralPath $stageSibling -Force -ErrorAction Stop
            } catch {
                Write-Warning "Temporary staged license file could not be deleted: '$stageSibling' ($($_.Exception.Message))."
            }
        }
    }

    if ($replacedExisting -and (Test-Path -LiteralPath $backupLicense)) {
        try {
            Remove-Item -LiteralPath $backupLicense -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $backupLicense) {
                $backupCleanupError = "Recoverable backup retained at '$backupLicense'."
            }
        } catch {
            $backupCleanupError = "Recoverable backup retained at '$backupLicense': $($_.Exception.Message)"
        }
        if ($null -ne $backupCleanupError) {
            throw "Published license updated cleanly, but backup cleanup failed. $backupCleanupError"
        }
    }
}

function Normalize-ValidatedPythonEmbedRuntimeLayout {
    param(
        [Parameter(Mandatory = $true)][string]$RawExtractDir,
        [Parameter(Mandatory = $true)][string]$RuntimeStageDir,
        [Parameter(Mandatory = $true)][string]$LicenseDestinationPath
    )
    if (-not (Test-Path -LiteralPath $RawExtractDir -PathType Container)) {
        throw "Raw embeddable extraction directory does not exist: '$RawExtractDir'."
    }
    Assert-NoReparsePoint -PathToCheck $RawExtractDir
    Assert-NoReparsePoint -PathToCheck $RuntimeStageDir
    $fullRuntime = [System.IO.Path]::GetFullPath($RuntimeStageDir).TrimEnd('\')
    $fullLicense = [System.IO.Path]::GetFullPath($LicenseDestinationPath)
    if ($fullLicense.StartsWith(($fullRuntime + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "LicenseDestinationPath must not reside inside runtime_py."
    }
    $runtimeParent = Split-Path -Path $fullRuntime -Parent
    if (-not [string]::IsNullOrWhiteSpace($runtimeParent) -and $fullLicense.StartsWith(($runtimeParent.TrimEnd('\') + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "LicenseDestinationPath must not reside inside the helper installation root."
    }
    Assert-NoReparsePoint -PathToCheck $fullLicense -AllowMissing

    $rootCopySet = @{}
    foreach ($name in (Get-ExpectedEmbedRootCopyFiles)) { $rootCopySet[$name.ToLowerInvariant()] = $name }
    $dllsSet = @{}
    foreach ($name in (Get-ExpectedEmbedDllsFiles)) { $dllsSet[$name.ToLowerInvariant()] = $name }
    $excludeSet = @{}
    foreach ($name in (Get-ExcludedEmbedFiles)) { $excludeSet[$name.ToLowerInvariant()] = $true }

    # Reject unexpected entries, subdirs, reparse points, and duplicates BEFORE moving/copying anything.
    $rawItems = @(Get-ChildItem -LiteralPath $RawExtractDir -Force)
    if ($rawItems.Count -eq 0) {
        throw "Raw embeddable extraction directory is empty."
    }
    $seenLower = @{}
    $foundRootCopy = @{}
    $foundDlls = @{}
    $foundLicense = $false
    $foundRawPth = $false

    foreach ($item in $rawItems) {
        Assert-NoReparsePoint -PathToCheck $item.FullName
        if ($item.PSIsContainer) {
            throw "Unexpected subdirectory '$($item.Name)' in extracted flat embeddable runtime."
        }
        $ln = $item.Name.ToLowerInvariant()
        if ($seenLower.ContainsKey($ln)) {
            throw "Duplicate entry '$($item.Name)' detected in extracted embeddable runtime."
        }
        $seenLower[$ln] = $true

        if ($rootCopySet.ContainsKey($ln)) {
            if ($item.Name -cne $rootCopySet[$ln]) {
                throw "Unexpected filename casing '$($item.Name)' (expected '$($rootCopySet[$ln])')."
            }
            $foundRootCopy[$ln] = $item.FullName
        } elseif ($dllsSet.ContainsKey($ln)) {
            if ($item.Name -cne $dllsSet[$ln]) {
                throw "Unexpected filename casing '$($item.Name)' (expected '$($dllsSet[$ln])')."
            }
            $foundDlls[$ln] = $item.FullName
        } elseif ($excludeSet.ContainsKey($ln)) {
            continue
        } elseif ($ln -eq "license.txt") {
            if ($item.Name -cne "LICENSE.txt") {
                throw "Unexpected license filename casing '$($item.Name)'."
            }
            $foundLicense = $true
        } elseif ($ln -eq "python313._pth") {
            if ($item.Name -cne "python313._pth") {
                throw "Unexpected _pth filename casing '$($item.Name)'."
            }
            $foundRawPth = $true
        } else {
            throw "Unexpected file '$($item.Name)' in extracted Python 3.13.17 embeddable runtime."
        }
    }

    foreach ($req in (Get-ExpectedEmbedRootCopyFiles)) {
        if (-not $foundRootCopy.ContainsKey($req.ToLowerInvariant())) {
            throw "Missing required root runtime file '$req' in embeddable runtime."
        }
    }
    foreach ($reqDll in (Get-ExpectedEmbedDllsFiles)) {
        if (-not $foundDlls.ContainsKey($reqDll.ToLowerInvariant())) {
            throw "Missing required DLL/PYD file '$reqDll' in embeddable runtime."
        }
    }
    if (-not $foundLicense) {
        throw "Missing LICENSE.txt in extracted embeddable runtime."
    }
    if (-not $foundRawPth) {
        throw "Missing python313._pth in extracted embeddable runtime."
    }

    # Ensure RuntimeStageDir starts empty before populating the normalized layout.
    $existingDest = @(Get-ChildItem -LiteralPath $RuntimeStageDir -Force)
    if ($existingDest.Count -ne 0) {
        throw "Runtime stage directory must be empty prior to normalization: '$RuntimeStageDir'."
    }

    $dllStage = Join-Path $RuntimeStageDir "DLLs"
    New-SecureProgramFilesDir -DirectoryPath $dllStage

    foreach ($req in (Get-ExpectedEmbedRootCopyFiles)) {
        $src = $foundRootCopy[$req.ToLowerInvariant()]
        $dst = Join-Path $RuntimeStageDir $req
        Assert-NoReparsePoint -PathToCheck $src
        Assert-NoReparsePoint -PathToCheck $dst -AllowMissing
        Copy-Item -LiteralPath $src -Destination $dst -ErrorAction Stop
    }

    foreach ($reqDll in (Get-ExpectedEmbedDllsFiles)) {
        $src = $foundDlls[$reqDll.ToLowerInvariant()]
        $dst = Join-Path $dllStage $reqDll
        Assert-NoReparsePoint -PathToCheck $src
        Assert-NoReparsePoint -PathToCheck $dst -AllowMissing
        Copy-Item -LiteralPath $src -Destination $dst -ErrorAction Stop
    }

    # Stage LICENSE.txt into the per-run temporary license path (never overwrite in place).
    $licParent = Split-Path -Path $fullLicense -Parent
    if (-not [string]::IsNullOrWhiteSpace($licParent)) {
        if (-not (Test-Path -LiteralPath $licParent)) {
            New-SecureProgramFilesDir -DirectoryPath $licParent
        }
        Assert-NoReparsePoint -PathToCheck $licParent
    }
    if (Test-Path -LiteralPath $fullLicense) {
        throw "Temporary license destination already exists (refusing to overwrite): '$fullLicense'."
    }
    $srcLicense = Join-Path $RawExtractDir "LICENSE.txt"
    Assert-NoReparsePoint -PathToCheck $srcLicense
    Copy-Item -LiteralPath $srcLicense -Destination $fullLicense -ErrorAction Stop
    $srcLicHash = (Get-FileHash -LiteralPath $srcLicense -Algorithm SHA256).Hash.ToLowerInvariant()
    $dstLicHash = (Get-FileHash -LiteralPath $fullLicense -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($srcLicHash -ne $dstLicHash) {
        throw "License copy SHA-256 mismatch at '$fullLicense'."
    }

    # Write strict isolated python313._pth (ASCII, no BOM, CRLF).
    $null = Write-ExactRuntimePthFile -RuntimeDir $RuntimeStageDir
    return $dstLicHash
}

function Assert-ExpectedFileSetOnly {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string[]]$AllowedRelativePaths
    )
    $allowedSet = @{}
    foreach ($rel in $AllowedRelativePaths) {
        $norm = $rel.Replace("\", "/").TrimStart("/").ToLowerInvariant()
        $allowedSet[$norm] = $true
    }
    $items = Get-ChildItem -LiteralPath $RootDir -Recurse -Force
    foreach ($item in $items) {
        Assert-NoReparsePoint -PathToCheck $item.FullName
        if (-not $item.PSIsContainer) {
            $relActual = $item.FullName.Substring($RootDir.TrimEnd('\').Length + 1).Replace("\", "/").ToLowerInvariant()
            if (-not $allowedSet.ContainsKey($relActual)) {
                throw "Unexpected extra file '$relActual' detected inside protected directory '$RootDir'."
            }
        }
    }
}

function Expand-ValidatedPythonZip {
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [int]$MaxEntries = 512,
        [long]$MaxEntryBytes = 67108864,
        [long]$MaxTotalBytes = 134217728
    )
    Assert-NoReparsePoint -PathToCheck $ZipPath
    Assert-NoReparsePoint -PathToCheck $DestinationDir
    $destFullRoot = [System.IO.Path]::GetFullPath($DestinationDir).TrimEnd('\')
    $disallowedExts = @(".py", ".pyc", ".pyo", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".hta")

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        if ($archive.Entries.Count -eq 0 -or $archive.Entries.Count -gt $MaxEntries) {
            throw "ZIP entry count ($($archive.Entries.Count)) outside allowed range (1..$MaxEntries)."
        }
        $seen = @{}
        [long]$totalWritten = 0

        # Pass 1: validate EVERY entry before extracting anything
        $validated = New-Object System.Collections.Generic.List[object]
        foreach ($entry in $archive.Entries) {
            $rawName = [string]$entry.FullName
            if ([string]::IsNullOrEmpty($rawName)) {
                throw "ZIP archive contains an empty entry name."
            }
            if ($rawName.IndexOf([char]0) -ge 0) {
                throw "ZIP entry contains a NUL byte."
            }
            if ($rawName -match '[\x00-\x1F]') {
                throw "ZIP entry contains control characters."
            }
            if ($rawName.StartsWith("/") -or $rawName.StartsWith("\") -or $rawName.StartsWith("\\")) {
                throw "ZIP entry '$rawName' uses a rooted or UNC path."
            }
            if ($rawName.Contains(":") -or $rawName -match '^[A-Za-z]:') {
                throw "ZIP entry '$rawName' contains a drive or alternate data stream colon."
            }
            # Reject Unix symlink (0xA000) and Windows ReparsePoint (0x0400) attributes
            $extAttr = [int]$entry.ExternalAttributes
            $unixType = (($extAttr -shr 16) -band 0xF000)
            if ($unixType -eq 0xA000) {
                throw "ZIP entry '$rawName' is a symbolic link."
            }
            if (($extAttr -band 0x0400) -ne 0) {
                throw "ZIP entry '$rawName' has the reparse-point attribute set."
            }

            $isDir = ($rawName.EndsWith("/") -or $rawName.EndsWith("\")) -and [string]::IsNullOrEmpty($entry.Name)
            $trimmed = $rawName.TrimEnd('/', '\')
            if ([string]::IsNullOrEmpty($trimmed)) {
                throw "ZIP entry '$rawName' resolves to an empty path."
            }
            $segments = $trimmed -split '[\\/]'
            foreach ($seg in $segments) {
                if ([string]::IsNullOrEmpty($seg) -or $seg -eq "." -or $seg -eq "..") {
                    throw "ZIP entry '$rawName' contains disallowed traversal or empty segment."
                }
                if ($seg.EndsWith(".") -or $seg.EndsWith(" ")) {
                    throw "ZIP entry '$rawName' contains unsafe trailing dot/space segment."
                }
            }

            $relWin = $segments -join "\"
            $destPath = [System.IO.Path]::GetFullPath((Join-Path $destFullRoot $relWin))
            if (-not $destPath.StartsWith(($destFullRoot + "\"), [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP entry '$rawName' escapes destination directory."
            }
            $normKey = $destPath.ToLowerInvariant()
            if ($seen.ContainsKey($normKey)) {
                throw "ZIP archive contains duplicate entry '$rawName'."
            }
            $seen[$normKey] = $true

            if (-not $isDir) {
                $ext = [System.IO.Path]::GetExtension($relWin).ToLowerInvariant()
                if ($disallowedExts -contains $ext) {
                    throw "ZIP entry '$rawName' uses disallowed extension '$ext'."
                }
                if ($entry.Length -lt 0 -or $entry.Length -gt $MaxEntryBytes) {
                    throw "ZIP entry '$rawName' exceeds max uncompressed entry size ($MaxEntryBytes bytes)."
                }
            }
            [void]$validated.Add([PSCustomObject]@{
                Entry    = $entry
                IsDir    = $isDir
                DestPath = $destPath
                RawName  = $rawName
            })
        }

        # Pass 2: bounded stream extraction with protected directory creation
        $buf = New-Object byte[] 16384
        foreach ($item in $validated) {
            if ($item.IsDir) {
                Assert-PathComponentsNoReparse -FullPath $item.DestPath -RequireExistingPrefixLen $destFullRoot.Length
                New-SecureProgramFilesDir -DirectoryPath $item.DestPath
                continue
            }
            $parentDir = Split-Path -Path $item.DestPath -Parent
            Assert-PathComponentsNoReparse -FullPath $parentDir -RequireExistingPrefixLen $destFullRoot.Length
            New-SecureProgramFilesDir -DirectoryPath $parentDir
            Assert-NoReparsePoint -PathToCheck $item.DestPath -AllowMissing

            $inStream = $item.Entry.Open()
            try {
                $outStream = [System.IO.File]::Open(
                    $item.DestPath,
                    [System.IO.FileMode]::CreateNew,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                try {
                    [long]$entryWritten = 0
                    while ($true) {
                        $read = $inStream.Read($buf, 0, $buf.Length)
                        if ($read -le 0) { break }
                        $entryWritten += $read
                        $totalWritten += $read
                        if ($entryWritten -gt $MaxEntryBytes) {
                            throw "ZIP entry '$($item.RawName)' exceeded uncompressed cap during extraction."
                        }
                        if ($totalWritten -gt $MaxTotalBytes) {
                            throw "ZIP archive exceeded total uncompressed cap ($MaxTotalBytes bytes)."
                        }
                        $outStream.Write($buf, 0, $read)
                    }
                } finally {
                    $outStream.Dispose()
                }
            } finally {
                $inStream.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }
}

function Write-ManifestJsonNoBom {
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][hashtable]$ManifestObject
    )
    $manifestJson = $ManifestObject | ConvertTo-Json -Depth 4
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($ManifestPath, $manifestJson, $utf8NoBom)
}

function Read-ManifestJsonStrictNoBom {
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath
    )
    $manifestBytes = [System.IO.File]::ReadAllBytes($ManifestPath)
    if (
        $manifestBytes.Length -ge 3 -and
        $manifestBytes[0] -eq 0xEF -and
        $manifestBytes[1] -eq 0xBB -and
        $manifestBytes[2] -eq 0xBF
    ) {
        throw "Installed manifest at '$ManifestPath' must be UTF-8 without BOM."
    }
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $manifestText = $strictUtf8.GetString($manifestBytes)
    return ($manifestText | ConvertFrom-Json)
}

function Set-ProtectedDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$DirectoryPath
    )
    Assert-NoReparsePoint -PathToCheck $DirectoryPath
    $icaclsExe = Get-TrustedIcaclsPath
    & $icaclsExe $DirectoryPath /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed securing '$DirectoryPath' (exit $LASTEXITCODE)."
    }
    Assert-SafeDirectoryAcl -DirectoryPath $DirectoryPath
}

function New-SecureProgramFilesDir {
    param(
        [Parameter(Mandatory = $true)][string]$DirectoryPath
    )
    Assert-NoReparsePoint -PathToCheck $DirectoryPath -AllowMissing
    if (-not (Test-Path -LiteralPath $DirectoryPath)) {
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $sidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
        $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
        $sidUsers = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
        $inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, "FullControl", $inh, $prop, "Allow")))
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, "FullControl", $inh, $prop, "Allow")))
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, "ReadAndExecute", $inh, $prop, "Allow")))
        [System.IO.Directory]::CreateDirectory($DirectoryPath, $sec) | Out-Null
    }
    Assert-SafeDirectoryAcl -DirectoryPath $DirectoryPath
}

function Install-StagedDirectoryWithRollback {
    param(
        [Parameter(Mandatory = $true)][string]$WorkStageDir,
        [Parameter(Mandatory = $true)][string]$TargetInstallDir,
        [Parameter(Mandatory = $true)][string]$StagingRootDir,
        [Parameter(Mandatory = $true)][string]$ExpectedHelperSha256,
        [string]$ExpectedLauncherSha256 = ""
    )

    $requireLauncher = -not [string]::IsNullOrWhiteSpace($ExpectedLauncherSha256)
    $expectedLauncher = ""
    if ($requireLauncher) {
        $expectedLauncher = Assert-Sha256Hex -Value $ExpectedLauncherSha256 -Label "ExpectedLauncherSha256"
    }

    Assert-SafeDirectoryAcl -DirectoryPath $WorkStageDir
    $targetParent = Split-Path -Path $TargetInstallDir -Parent
    if (-not [string]::IsNullOrWhiteSpace($targetParent)) {
        Assert-NoReparsePoint -PathToCheck $targetParent
    }
    Assert-NoReparsePoint -PathToCheck $TargetInstallDir -AllowMissing

    $backupDir = Join-Path $StagingRootDir ("backup_" + [guid]::NewGuid().ToString("N"))
    $hadExisting = $false
    $movedNew = $false

    if (Test-Path -LiteralPath $TargetInstallDir) {
        Assert-SafeDirectoryAcl -DirectoryPath $TargetInstallDir
        Move-Item -LiteralPath $TargetInstallDir -Destination $backupDir -ErrorAction Stop
        $hadExisting = $true
    }

    try {
        Move-Item -LiteralPath $WorkStageDir -Destination $TargetInstallDir -ErrorAction Stop
        $movedNew = $true
        Set-ProtectedDirectoryAcl -DirectoryPath $TargetInstallDir

        $null = Assert-FileSha256 -FilePath (Join-Path $TargetInstallDir "mytunnel_helper.py") -ExpectedSha256 $ExpectedHelperSha256 -Label "InstalledHelper"
        $installedManifest = Join-Path $TargetInstallDir "install_manifest.json"
        if (-not (Test-Path -LiteralPath $installedManifest -PathType Leaf)) {
            throw "Installed manifest missing at '$installedManifest'."
        }
        $manifestObj = Read-ManifestJsonStrictNoBom -ManifestPath $installedManifest
        if ($null -eq $manifestObj -or $null -eq $manifestObj.files) {
            throw "Installed manifest at '$installedManifest' has an invalid structure."
        }
        if ($requireLauncher) {
            $installedLauncher = Join-Path $TargetInstallDir "mytunnel_launcher.exe"
            if (-not (Test-Path -LiteralPath $installedLauncher -PathType Leaf)) {
                throw "Installed native launcher missing at '$installedLauncher'."
            }
            Assert-NoReparsePoint -PathToCheck $installedLauncher
            Assert-Pe64Binary -BinaryPath $installedLauncher
            $null = Assert-FileSha256 -FilePath $installedLauncher -ExpectedSha256 $expectedLauncher -Label "InstalledLauncher"
            $launcherProp = $manifestObj.files.PSObject.Properties["mytunnel_launcher.exe"]
            if ($null -eq $launcherProp) {
                throw "Installed manifest at '$installedManifest' is missing required 'mytunnel_launcher.exe' entry."
            }
            if (([string]$launcherProp.Value).ToLowerInvariant() -ne $expectedLauncher) {
                throw "Installed manifest 'mytunnel_launcher.exe' SHA-256 does not match ExpectedLauncherSha256."
            }
        }
        foreach ($prop in $manifestObj.files.PSObject.Properties) {
            $relPath = $prop.Name.Replace("/", "\")
            $expectedHash = [string]$prop.Value
            $targetFile = Join-Path $TargetInstallDir $relPath
            $null = Assert-FileSha256 -FilePath $targetFile -ExpectedSha256 $expectedHash -Label ("InstalledFile:" + $prop.Name)
        }
        $installedPython = Join-Path $TargetInstallDir "runtime_py\python.exe"
        Assert-AuthenticodeSigner -BinaryPath $installedPython -AllowedSigners @("Python Software Foundation")
        $installedPth = Join-Path $TargetInstallDir "runtime_py\python313._pth"
        Assert-ExactPythonPthFile -PthPath $installedPth
        $expectedRelList = @("install_manifest.json")
        foreach ($prop in $manifestObj.files.PSObject.Properties) {
            $expectedRelList += [string]$prop.Name
        }
        Assert-ExpectedFileSetOnly -RootDir $TargetInstallDir -AllowedRelativePaths $expectedRelList
        $installedRuntimeDir = Join-Path $TargetInstallDir "runtime_py"
        if (Test-Path -LiteralPath $installedRuntimeDir -PathType Container) {
            Assert-SafeDirectoryAcl -DirectoryPath $installedRuntimeDir
        }
    } catch {
        $installErr = $_.Exception.Message
        $rollbackFailure = $null
        try {
            if ($movedNew -and (Test-Path -LiteralPath $TargetInstallDir)) {
                Assert-NoReparsePoint -PathToCheck $TargetInstallDir
                Remove-Item -LiteralPath $TargetInstallDir -Recurse -Force -ErrorAction Stop
            }
            if ($hadExisting -and (Test-Path -LiteralPath $backupDir)) {
                Move-Item -LiteralPath $backupDir -Destination $TargetInstallDir -ErrorAction Stop
                Assert-SafeDirectoryAcl -DirectoryPath $TargetInstallDir
            }
        } catch {
            $rollbackFailure = "Rollback failed (backup preserved at '$backupDir'): $($_.Exception.Message)"
        }
        if ($rollbackFailure) {
            throw "Installation replacement failed ($installErr). $rollbackFailure"
        }
        throw
    }

    if ($hadExisting -and (Test-Path -LiteralPath $backupDir)) {
        Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $backupDir) {
            Write-Warning "New helper installed cleanly, but backup directory '$backupDir' could not be deleted."
        }
    }
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-ValidatedInstallTransaction {
    param(
        [Parameter(Mandatory = $true)][string]$SafeInstallRoot,
        [Parameter(Mandatory = $true)][string]$SafeStagingRoot,
        [Parameter(Mandatory = $true)][string]$SafeStagedHelper,
        [Parameter(Mandatory = $true)][string]$ActualHelperHash,
        [Parameter(Mandatory = $true)][bool]$UseEmbedZip,
        [string]$SafeZipPath = "",
        [string]$ExpectedZipSha256 = "",
        [string]$SafeStagedLauncher = "",
        [string]$ExpectedLauncherSha256 = "",
        [string]$SafeSourcePythonDir = "",
        [string]$ExpectedStdlibSha256 = ""
    )

    $includeLauncher = $UseEmbedZip -or (-not [string]::IsNullOrWhiteSpace($SafeStagedLauncher)) -or (-not [string]::IsNullOrWhiteSpace($ExpectedLauncherSha256))
    $actualLauncherHash = ""
    if ($includeLauncher) {
        $actualLauncherHash = Assert-ValidatedLauncherExecutable -LauncherPath $SafeStagedLauncher -ExpectedSha256 $ExpectedLauncherSha256
    }

    $workStage = Join-Path $SafeStagingRoot ("build_" + [guid]::NewGuid().ToString("N"))
    $rawExtractDir = ""
    $tempLicenseDir = ""
    $tempLicensePath = ""
    $stagedLicenseSha256 = ""
    $publishedLicensePath = Join-Path $SafeStagingRoot "licenses\python313\LICENSE.txt"
    $installSucceeded = $false
    $primaryError = $null
    $cleanupErrors = New-Object System.Collections.Generic.List[string]

    New-SecureProgramFilesDir -DirectoryPath $workStage

    try {
        $runtimeStage = Join-Path $workStage "runtime_py"
        New-SecureProgramFilesDir -DirectoryPath $runtimeStage

        if ($UseEmbedZip) {
            $null = Assert-FileSha256 -FilePath $SafeZipPath -ExpectedSha256 $ExpectedZipSha256 -Label "PythonEmbedZip"
            $rawExtractDir = Join-Path $SafeStagingRoot ("extract_" + [guid]::NewGuid().ToString("N"))
            $tempLicenseDir = Join-Path $SafeStagingRoot ("license_tmp_" + [guid]::NewGuid().ToString("N"))
            $tempLicensePath = Join-Path $tempLicenseDir "LICENSE.txt"
            New-SecureProgramFilesDir -DirectoryPath $rawExtractDir
            New-SecureProgramFilesDir -DirectoryPath $tempLicenseDir

            try {
                Expand-ValidatedPythonZip -ZipPath $SafeZipPath -DestinationDir $rawExtractDir
                $stagedLicenseSha256 = Normalize-ValidatedPythonEmbedRuntimeLayout `
                    -RawExtractDir $rawExtractDir `
                    -RuntimeStageDir $runtimeStage `
                    -LicenseDestinationPath $tempLicensePath
            } finally {
                if (-not [string]::IsNullOrWhiteSpace($rawExtractDir)) {
                    try {
                        Remove-SecureTempDirectory -DirectoryPath $rawExtractDir -Label "raw-extract"
                    } catch {
                        [void]$cleanupErrors.Add($_.Exception.Message)
                    }
                    $rawExtractDir = ""
                }
            }
            if ($cleanupErrors.Count -gt 0) {
                throw "Temporary staging cleanup failed: $($cleanupErrors -join ' | ')"
            }
            Assert-NormalizedPythonRuntimeLayout -RuntimeDir $runtimeStage
        } else {
            # LEGACY MINIMAL-COPY MODE: copies only 6 binaries + python313.zip.
            # NOT equivalent to the normalized 25-file CPython 3.13.17 embeddable
            # runtime layout and NOT approved for full native-launcher parity.
            if (-not (Test-Path -LiteralPath $SafeSourcePythonDir -PathType Container)) {
                throw "SourcePythonDir does not exist: '$SafeSourcePythonDir'."
            }
            Assert-NoReparsePoint -PathToCheck $SafeSourcePythonDir
            $allowBinaries = @(
                @{ Rel = "python.exe"; Signers = @("Python Software Foundation") },
                @{ Rel = "python313.dll"; Signers = @("Python Software Foundation") },
                @{ Rel = "vcruntime140.dll"; Signers = @("Microsoft Corporation") },
                @{ Rel = "vcruntime140_1.dll"; Signers = @("Microsoft Corporation") },
                @{ Rel = "DLLs\_ctypes.pyd"; Signers = @("Python Software Foundation") },
                @{ Rel = "DLLs\libffi-8.dll"; Signers = @("Python Software Foundation") }
            )
            $dllStage = Join-Path $runtimeStage "DLLs"
            New-SecureProgramFilesDir -DirectoryPath $dllStage
            foreach ($entry in $allowBinaries) {
                $srcBin = Join-Path $SafeSourcePythonDir $entry.Rel
                if (-not (Test-Path -LiteralPath $srcBin -PathType Leaf)) {
                    throw "Required Python runtime binary missing: '$srcBin'."
                }
                Assert-NoReparsePoint -PathToCheck $srcBin
                $dstBin = Join-Path $runtimeStage $entry.Rel
                Copy-Item -LiteralPath $srcBin -Destination $dstBin -Force
                Assert-AuthenticodeSigner -BinaryPath $dstBin -AllowedSigners $entry.Signers
            }
            $srcStdlibZip = Join-Path $SafeSourcePythonDir "python313.zip"
            if (-not (Test-Path -LiteralPath $srcStdlibZip -PathType Leaf)) {
                throw "Expected pre-built python313.zip inside '$SafeSourcePythonDir' or provide -PythonEmbedZipPath."
            }
            Assert-NoReparsePoint -PathToCheck $srcStdlibZip
            $dstStdlibZip = Join-Path $runtimeStage "python313.zip"
            Copy-Item -LiteralPath $srcStdlibZip -Destination $dstStdlibZip -Force
            $null = Assert-FileSha256 -FilePath $dstStdlibZip -ExpectedSha256 $ExpectedStdlibSha256 -Label "StdlibZip"
        }

        Assert-NoUnexpectedRuntimeFiles -RuntimeStageDir $runtimeStage

        # Verify Authenticode signature on EVERY binary inside runtime_py\ with per-file signer policy
        $binaries = Get-ChildItem -LiteralPath $runtimeStage -Recurse -File | Where-Object {
            $_.Extension -in @(".exe", ".dll", ".pyd")
        }
        $msRuntimeNames = @("vcruntime140.dll", "vcruntime140_1.dll")
        foreach ($bin in $binaries) {
            $allowedForBin = if ($msRuntimeNames -contains $bin.Name.ToLowerInvariant()) {
                @("Microsoft Corporation")
            } else {
                @("Python Software Foundation")
            }
            Assert-AuthenticodeSigner -BinaryPath $bin.FullName -AllowedSigners $allowedForBin
        }

        # Enforce isolated python313._pth (no site, no user site-packages, exact ASCII CRLF no BOM)
        Get-ChildItem -LiteralPath $runtimeStage -Filter "*._pth" -File | Remove-Item -Force
        $null = Write-ExactRuntimePthFile -RuntimeDir $runtimeStage

        # Copy verified helper into build staging
        $stagedHelperTarget = Join-Path $workStage "mytunnel_helper.py"
        Copy-Item -LiteralPath $SafeStagedHelper -Destination $stagedHelperTarget -Force
        $null = Assert-FileSha256 -FilePath $stagedHelperTarget -ExpectedSha256 $ActualHelperHash -Label "FinalHelper"

        # Copy verified native launcher into build staging (when included; always required for embed-ZIP mode)
        if ($includeLauncher) {
            $stagedLauncherTarget = Join-Path $workStage "mytunnel_launcher.exe"
            if (Test-Path -LiteralPath $stagedLauncherTarget) {
                throw "Staged launcher destination already exists unexpectedly: '$stagedLauncherTarget'."
            }
            Assert-NoReparsePoint -PathToCheck $stagedLauncherTarget -AllowMissing
            Copy-Item -LiteralPath $SafeStagedLauncher -Destination $stagedLauncherTarget -ErrorAction Stop
            Assert-Pe64Binary -BinaryPath $stagedLauncherTarget
            $null = Assert-FileSha256 -FilePath $stagedLauncherTarget -ExpectedSha256 $actualLauncherHash -Label "FinalLauncher"
        }

        # Ensure workStage top-level matches the exact allowed layout (no LICENSE.txt or temp files).
        $topEntries = Get-ChildItem -LiteralPath $workStage -Force
        foreach ($te in $topEntries) {
            Assert-NoReparsePoint -PathToCheck $te.FullName
            $allowedTop = ($te.PSIsContainer -and $te.Name -ceq "runtime_py") -or
                          (-not $te.PSIsContainer -and $te.Name -ceq "mytunnel_helper.py") -or
                          ($includeLauncher -and -not $te.PSIsContainer -and $te.Name -ceq "mytunnel_launcher.exe")
            if (-not $allowedTop) {
                throw "Unexpected top-level entry '$($te.Name)' in helper staging directory."
            }
        }

        # Generate protected install_manifest.json covering EVERY file inside workStage
        $manifestFiles = @{}
        Get-ChildItem -LiteralPath $workStage -Recurse -File | Sort-Object FullName | ForEach-Object {
            $rel = $_.FullName.Substring($workStage.Length + 1).Replace("\", "/")
            $manifestFiles[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $manifestObj = @{
            schema_version = 1
            installed_utc  = [DateTime]::UtcNow.ToString("o")
            helper_sha256  = $ActualHelperHash
            files          = $manifestFiles
        }
        Write-ManifestJsonNoBom -ManifestPath (Join-Path $workStage "install_manifest.json") -ManifestObject $manifestObj

        # Staged replacement with backup & rollback (published LICENSE.txt is untouched until this succeeds).
        Install-StagedDirectoryWithRollback `
            -WorkStageDir $workStage `
            -TargetInstallDir $SafeInstallRoot `
            -StagingRootDir $SafeStagingRoot `
            -ExpectedHelperSha256 $ActualHelperHash `
            -ExpectedLauncherSha256 $actualLauncherHash
        $installSucceeded = $true

        # Post-install policy: NEVER roll back an already-successful helper installation
        # merely because publishing the separate Python license sidecar fails.
        # Report both states and any exact recovery path clearly.
        if ($UseEmbedZip) {
            try {
                Publish-StagedLicenseFile `
                    -TempLicensePath $tempLicensePath `
                    -PublishedLicensePath $publishedLicensePath `
                    -ExpectedSha256 $stagedLicenseSha256 `
                    -StagingRootDir $SafeStagingRoot
            } catch {
                $licPubErr = $_.Exception.Message
                throw "Helper installation SUCCEEDED at '$SafeInstallRoot' (NOT rolled back), but separate Python license publication failed: $licPubErr"
            }
        }
    } catch {
        $primaryError = $_
    } finally {
        if (-not [string]::IsNullOrWhiteSpace($rawExtractDir)) {
            try {
                Remove-SecureTempDirectory -DirectoryPath $rawExtractDir -Label "raw-extract"
            } catch {
                [void]$cleanupErrors.Add($_.Exception.Message)
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($tempLicenseDir)) {
            try {
                Remove-SecureTempDirectory -DirectoryPath $tempLicenseDir -Label "temporary-license"
            } catch {
                [void]$cleanupErrors.Add($_.Exception.Message)
            }
        }
        if (Test-Path -LiteralPath $workStage) {
            try {
                Remove-SecureTempDirectory -DirectoryPath $workStage -Label "work-stage"
            } catch {
                [void]$cleanupErrors.Add($_.Exception.Message)
            }
        }
    }

    if ($null -ne $primaryError) {
        if ($cleanupErrors.Count -gt 0) {
            if ($installSucceeded) {
                throw "$($primaryError.Exception.Message) Temporary staging cleanup also failed: $($cleanupErrors -join ' | ')"
            }
            throw "Installation failed ($($primaryError.Exception.Message)). Temporary staging cleanup also failed: $($cleanupErrors -join ' | ')"
        }
        throw $primaryError
    }
    if ($cleanupErrors.Count -gt 0) {
        throw "Installation completed, but temporary staging cleanup failed: $($cleanupErrors -join ' | ')"
    }
}

function Invoke-ProtectedInstall {
    $programFilesRoot = [Environment]::GetFolderPath("ProgramFiles")
    if ([string]::IsNullOrWhiteSpace($programFilesRoot) -or $programFilesRoot.StartsWith("\\") -or -not [System.IO.Path]::IsPathRooted($programFilesRoot)) {
        throw "Unable to resolve authoritative Windows Program Files directory."
    }
    Assert-NoReparsePoint -PathToCheck $programFilesRoot

    # 1. Fail closed if any required independent hash or path is missing/malformed
    if ([string]::IsNullOrWhiteSpace($StagedHelperPath)) {
        throw "StagedHelperPath is required."
    }
    $expectedInstaller = Assert-Sha256Hex -Value $ExpectedInstallerSha256 -Label "ExpectedInstallerSha256"
    $expectedHelper = Assert-Sha256Hex -Value $ExpectedHelperSha256 -Label "ExpectedHelperSha256"

    $useEmbedZip = -not [string]::IsNullOrWhiteSpace($PythonEmbedZipPath)
    $useSourceDir = -not [string]::IsNullOrWhiteSpace($SourcePythonDir)
    if (-not $useEmbedZip -and -not $useSourceDir) {
        throw "Must supply either -PythonEmbedZipPath + -ExpectedPythonZipSha256 or -SourcePythonDir + -ExpectedStdlibSha256."
    }
    if ($useEmbedZip) {
        $expectedZip = Assert-Sha256Hex -Value $ExpectedPythonZipSha256 -Label "ExpectedPythonZipSha256"
        if ([string]::IsNullOrWhiteSpace($StagedLauncherPath)) {
            throw "StagedLauncherPath is required for embeddable ZIP installation."
        }
        $expectedLauncher = Assert-Sha256Hex -Value $ExpectedLauncherSha256 -Label "ExpectedLauncherSha256"
    } else {
        $expectedStdlib = Assert-Sha256Hex -Value $ExpectedStdlibSha256 -Label "ExpectedStdlibSha256"
        if ((-not [string]::IsNullOrWhiteSpace($StagedLauncherPath)) -or (-not [string]::IsNullOrWhiteSpace($ExpectedLauncherSha256))) {
            if ([string]::IsNullOrWhiteSpace($StagedLauncherPath)) {
                throw "StagedLauncherPath is required when ExpectedLauncherSha256 is supplied."
            }
            $expectedLauncher = Assert-Sha256Hex -Value $ExpectedLauncherSha256 -Label "ExpectedLauncherSha256"
        }
    }

    # 2. Enforce staging, installer script, and install paths strictly inside Program Files
    $safeInstallRoot = Assert-ProtectedPathPrefix -CandidatePath $InstallRoot -RequiredParentRoot $programFilesRoot -Label "InstallRoot"
    $safeStagingRoot = Assert-ProtectedPathPrefix -CandidatePath $StagingRoot -RequiredParentRoot $programFilesRoot -Label "StagingRoot"
    if ($safeInstallRoot.Equals($safeStagingRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "InstallRoot and StagingRoot must be distinct directories."
    }
    $safeInstallerScript = Assert-ProtectedPathPrefix -CandidatePath $PSCommandPath -RequiredParentRoot $safeStagingRoot -Label "InstallerScriptPath"
    $safeStagedHelper = Assert-ProtectedPathPrefix -CandidatePath $StagedHelperPath -RequiredParentRoot $safeStagingRoot -Label "StagedHelperPath"
    $safeStagedLauncher = ""
    if (-not [string]::IsNullOrWhiteSpace($StagedLauncherPath)) {
        $safeStagedLauncher = Assert-ProtectedPathPrefix -CandidatePath $StagedLauncherPath -RequiredParentRoot $safeStagingRoot -Label "StagedLauncherPath"
    }

    # 3. Require Administrator privileges
    if (-not (Test-IsAdministrator)) {
        throw "Administrator privileges are required to install into '$safeInstallRoot'."
    }

    # 4. Verify staging & pre-existing install ACLs BEFORE reading or staging any content
    # (Post-launch hash check only; pre-launch trust depends on external admin verification.)
    Assert-SafeDirectoryAcl -DirectoryPath $safeStagingRoot
    if (Test-Path -LiteralPath $safeInstallRoot) {
        Assert-SafeDirectoryAcl -DirectoryPath $safeInstallRoot
    } else {
        Assert-NoReparsePoint -PathToCheck $safeInstallRoot -AllowMissing
    }
    $safeZipPath = ""
    $safeSourcePythonDir = ""
    if ($useEmbedZip) {
        $safeZipPath = Assert-ProtectedPathPrefix -CandidatePath $PythonEmbedZipPath -RequiredParentRoot $safeStagingRoot -Label "PythonEmbedZipPath"
    } else {
        $safeSourcePythonDir = Assert-ProtectedPathPrefix -CandidatePath $SourcePythonDir -RequiredParentRoot $safeStagingRoot -Label "SourcePythonDir"
        Assert-SafeDirectoryAcl -DirectoryPath $safeSourcePythonDir
        $sourceDllDir = Join-Path $safeSourcePythonDir "DLLs"
        if (Test-Path -LiteralPath $sourceDllDir -PathType Container) {
            Assert-SafeDirectoryAcl -DirectoryPath $sourceDllDir
        }
    }
    $null = Assert-FileSha256 -FilePath $safeInstallerScript -ExpectedSha256 $expectedInstaller -Label "InstallerScript"
    $actualHelperHash = Assert-FileSha256 -FilePath $safeStagedHelper -ExpectedSha256 $expectedHelper -Label "StagedHelper"
    $actualLauncherHash = ""
    if (-not [string]::IsNullOrWhiteSpace($safeStagedLauncher)) {
        $actualLauncherHash = Assert-ValidatedLauncherExecutable -LauncherPath $safeStagedLauncher -ExpectedSha256 $expectedLauncher
    }

    Invoke-ValidatedInstallTransaction `
        -SafeInstallRoot $safeInstallRoot `
        -SafeStagingRoot $safeStagingRoot `
        -SafeStagedHelper $safeStagedHelper `
        -ActualHelperHash $actualHelperHash `
        -UseEmbedZip $useEmbedZip `
        -SafeZipPath $safeZipPath `
        -ExpectedZipSha256 $(if ($useEmbedZip) { $expectedZip } else { "" }) `
        -SafeStagedLauncher $safeStagedLauncher `
        -ExpectedLauncherSha256 $actualLauncherHash `
        -SafeSourcePythonDir $safeSourcePythonDir `
        -ExpectedStdlibSha256 $(if ($useSourceDir) { $expectedStdlib } else { "" })

    Write-Output "Installed protected MyTunnel helper cleanly to '$safeInstallRoot'."
}

# Execute main installation only when run directly (allows safe dot-sourcing in unit tests)
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-ProtectedInstall
}
