[CmdletBinding()]
param(
    [string]$OutputDirectory = "dist-windows",
    [string]$Python = "python",
    [ValidateSet("development-unsigned", "authenticode-release")]
    [string]$TrustProfile = "development-unsigned",
    [string]$SigningCertificateThumbprint = "",
    [string]$PublisherCertificateSha256 = "",
    [string]$PublisherSubject = "",
    [string]$TimestampAuthorityCertificateSha256 = "",
    [string]$TimestampAuthoritySubject = "",
    [string]$TimestampServer = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$OutputRoot = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
} else {
    [IO.Path]::GetFullPath((Join-Path $Root $OutputDirectory))
}
$BuildRoot = Join-Path $Root "build\windows-portable"
$PyInstallerRoot = Join-Path $BuildRoot "pyinstaller"
$PyInstallerDist = Join-Path $PyInstallerRoot "dist"

$VersionMatch = Select-String -LiteralPath (Join-Path $Root "pyproject.toml") -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $VersionMatch) { throw "Could not read the TWILIGHT version." }
$Version = $VersionMatch.Matches[0].Groups[1].Value
$PackageName = "Twilight-windows-x64-$Version"
$PackageRoot = Join-Path $OutputRoot $PackageName
$ZipPath = Join-Path $OutputRoot "$PackageName.zip"
$SourceArchivePath = Join-Path $OutputRoot "Twilight-source-$Version.zip"
$PolicyDigestPath = "$ZipPath.trust-policy.sha256"
$ReleaseBuild = $TrustProfile -eq "authenticode-release"
$SigningCertificate = $null
$SignTool = $null
$ApplicationIdentityJson = & $Python -c 'import json, sys; from twilight.application_identity import load_application_identity; print(json.dumps(load_application_identity(sys.argv[1]), ensure_ascii=False))' $Root
if ($LASTEXITCODE -ne 0) {
    throw "Application icon identity validation failed."
}
$ApplicationIdentity = $ApplicationIdentityJson | ConvertFrom-Json
$AssetsRoot = Join-Path $Root "assets"
$IconIco = $ApplicationIdentity.windows_path

if ($Version -notmatch "^(\d+)\.(\d+)\.(\d+)(?:(a|b|rc)(\d+))?$") {
    throw "TWILIGHT version cannot be represented as Windows file metadata."
}
$StageOffset = switch ($Matches[4]) {
    "a" { 0 }
    "b" { 20000 }
    "rc" { 40000 }
    default { 60000 }
}
$StageNumber = if ($Matches[5]) { [int]$Matches[5] } else { 0 }
$WindowsBuildNumber = $StageOffset + $StageNumber
if ($WindowsBuildNumber -gt 65535) {
    throw "TWILIGHT prerelease number cannot be represented as Windows file metadata."
}
$WindowsVersionTuple = @(
    [int]$Matches[1],
    [int]$Matches[2],
    [int]$Matches[3],
    $WindowsBuildNumber
)

function Write-WindowsVersionInfo {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Description,
        [Parameter(Mandatory = $true)]
        [string]$OriginalFilename
    )
    $Tuple = $WindowsVersionTuple -join ", "
    $Payload = @"
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=($Tuple),
    prodvers=($Tuple),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [
          StringStruct('CompanyName', '$($ApplicationIdentity.product.company_name)'),
          StringStruct('FileDescription', '$Description'),
          StringStruct('FileVersion', '$Version'),
          StringStruct('InternalName', '$([IO.Path]::GetFileNameWithoutExtension($OriginalFilename))'),
          StringStruct('OriginalFilename', '$OriginalFilename'),
          StringStruct('ProductName', '$($ApplicationIdentity.product.product_name)'),
          StringStruct('ProductVersion', '$Version')
        ]
      )
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@
    [IO.File]::WriteAllText(
        $Path,
        $Payload,
        [Text.UTF8Encoding]::new($false)
    )
}

if ($OutputRoot -eq [IO.Path]::GetFullPath($Root)) {
    throw "OutputDirectory must not be the repository root."
}
if ($ReleaseBuild) {
    if ($SigningCertificateThumbprint -notmatch "^[0-9A-Fa-f]{40}$") {
        throw "Release signing requires one SHA-1 certificate-store thumbprint."
    }
    if ($PublisherCertificateSha256 -notmatch "^[0-9a-f]{64}$") {
        throw "Release signing requires the lowercase leaf certificate SHA-256 pin."
    }
    if (
        [string]::IsNullOrWhiteSpace($PublisherSubject) -or
        $PublisherSubject -ne $PublisherSubject.Trim() -or
        $PublisherSubject.Length -gt 2048 -or
        $PublisherSubject -match "[\x00-\x1f]"
    ) {
        throw "Release signing requires the exact bounded publisher X.500 subject."
    }
    if ($TimestampAuthorityCertificateSha256 -notmatch "^[0-9a-f]{64}$") {
        throw "Release signing requires the lowercase timestamp authority leaf certificate SHA-256 pin."
    }
    if (
        [string]::IsNullOrWhiteSpace($TimestampAuthoritySubject) -or
        $TimestampAuthoritySubject -ne $TimestampAuthoritySubject.Trim() -or
        $TimestampAuthoritySubject.Length -gt 2048 -or
        $TimestampAuthoritySubject -match "[\x00-\x1f]"
    ) {
        throw "Release signing requires the exact bounded timestamp authority X.500 subject."
    }
    try {
        $TimestampUri = [Uri]::new($TimestampServer)
    } catch {
        throw "Release signing requires an absolute HTTPS RFC 3161 timestamp server."
    }
    if (-not $TimestampUri.IsAbsoluteUri -or $TimestampUri.Scheme -ne "https") {
        throw "Release signing requires an absolute HTTPS RFC 3161 timestamp server."
    }
    $MatchingCertificates = @(
        Get-ChildItem -LiteralPath "Cert:\CurrentUser\My" |
            Where-Object {
                $_.Thumbprint -eq $SigningCertificateThumbprint.ToUpperInvariant()
            }
    )
    if ($MatchingCertificates.Count -ne 1) {
        throw "Release signing certificate thumbprint must resolve exactly once in CurrentUser\My."
    }
    $SigningCertificate = $MatchingCertificates[0]
    if (
        -not $SigningCertificate.HasPrivateKey -or
        $SigningCertificate.NotBefore -gt (Get-Date) -or
        $SigningCertificate.NotAfter -le (Get-Date)
    ) {
        throw "Release signing certificate must have an available private key and be time-valid."
    }
    $CertificateHasher = [Security.Cryptography.SHA256]::Create()
    try {
        $ActualPublisherCertificateSha256 = (
            $CertificateHasher.ComputeHash($SigningCertificate.RawData) |
                ForEach-Object { $_.ToString("x2") }
        ) -join ""
    } finally {
        $CertificateHasher.Dispose()
    }
    if (
        $ActualPublisherCertificateSha256 -ne $PublisherCertificateSha256 -or
        $SigningCertificate.Subject -ne $PublisherSubject
    ) {
        throw "Release signing certificate does not match the pinned SHA-256 and exact subject."
    }
    $SignToolCommand = Get-Command "signtool.exe" -ErrorAction Stop
    $SignTool = $SignToolCommand.Source
} elseif (
    $SigningCertificateThumbprint -or
    $PublisherCertificateSha256 -or
    $PublisherSubject -or
    $TimestampServer
) {
    throw "Signing inputs are accepted only with TrustProfile=authenticode-release."
}

New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
foreach ($Path in @(
    $BuildRoot,
    $PackageRoot,
    $ZipPath,
    "$ZipPath.sha256",
    $PolicyDigestPath,
    $SourceArchivePath,
    "$SourceArchivePath.sha256"
)) {
    if (Test-Path -LiteralPath $Path) {
        Remove-Item -LiteralPath $Path -Recurse -Force
    }
}
New-Item -ItemType Directory -Force -Path $BuildRoot, $PyInstallerRoot | Out-Null
$GuiVersionInfo = Join-Path $BuildRoot "twilight-gui-version.txt"
$CliVersionInfo = Join-Path $BuildRoot "twilight-cli-version.txt"
Write-WindowsVersionInfo `
    -Path $GuiVersionInfo `
    -Description $ApplicationIdentity.product.gui_description `
    -OriginalFilename "Twilight.exe"
Write-WindowsVersionInfo `
    -Path $CliVersionInfo `
    -Description $ApplicationIdentity.product.cli_description `
    -OriginalFilename "TwilightCLI.exe"

Write-Host "[1/7] Verifying dependency locks and deterministic source archive"
$LockReportPath = Join-Path $BuildRoot "source-build-lock.json"
$SourceArchiveReportPath = Join-Path $BuildRoot "source-archive.json"
& $Python -m twilight source-build lock-check $Root --profile windows-build --installed --json-report $LockReportPath
if ($LASTEXITCODE -ne 0) { throw "Windows-build dependency lock verification failed." }
$LockEvidence = Get-Content -LiteralPath $LockReportPath -Raw | ConvertFrom-Json
if (-not $LockEvidence.healthy) { throw "Windows-build dependency lock is not healthy." }

& $Python -m twilight source-build archive $Root $SourceArchivePath --json-report $SourceArchiveReportPath
if ($LASTEXITCODE -ne 0) { throw "Deterministic source archive creation failed." }
& $Python -m twilight source-build verify $SourceArchivePath --source-root $Root
if ($LASTEXITCODE -ne 0) { throw "Deterministic source archive verification failed." }
$SourceArchiveHash = (Get-FileHash -LiteralPath $SourceArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
"$SourceArchiveHash  $(Split-Path -Leaf $SourceArchivePath)" | Set-Content -LiteralPath "$SourceArchivePath.sha256" -Encoding ASCII

Write-Host "[2/7] Building and testing the native Release DLL"
& cmake -S $Root -B $BuildRoot -DTW_BUILD_TESTS=ON
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed." }
& cmake --build $BuildRoot --config Release
if ($LASTEXITCODE -ne 0) { throw "Native Release build failed." }
& ctest --test-dir $BuildRoot -C Release --output-on-failure
if ($LASTEXITCODE -ne 0) { throw "Native tests failed." }

$NativeDll = Join-Path $BuildRoot "bin\twilight_native.dll"
if (-not (Test-Path -LiteralPath $NativeDll -PathType Leaf)) {
    throw "Native Release DLL was not produced: $NativeDll"
}

Write-Host "[3/7] Building the GUI onedir bundle"
$GuiWork = Join-Path $PyInstallerRoot "gui-work"
$GuiSpec = Join-Path $PyInstallerRoot "gui-spec"
New-Item -ItemType Directory -Force -Path $GuiWork, $GuiSpec | Out-Null
$GuiArguments = @(
    "--noconfirm", "--clean", "--onedir", "--windowed",
    "--name", "Twilight",
    "--paths", (Join-Path $Root "backend"),
    "--distpath", $PyInstallerDist,
    "--workpath", $GuiWork,
    "--specpath", $GuiSpec,
    "--icon", $IconIco,
    "--version-file", $GuiVersionInfo,
    "--collect-all", "capstone",
    "--collect-all", "lief",
    "--collect-all", "yaml",
    "--collect-all", "yara_x",
    "--collect-all", "z3",
    "--hidden-import", "twilight.ctf_tools",
    "--hidden-import", "twilight.ctf_model",
    "--hidden-import", "twilight.ctf_agent",
    "--hidden-import", "twilight.ctf_solver",
    "--hidden-import", "twilight.ctf_regression",
    "--hidden-import", "twilight.ctf_attempt",
    "--hidden-import", "twilight.gui.ctf_worker",
    "--add-data", "$AssetsRoot;twilight/assets",
    "--add-binary", "$NativeDll;twilight",
    (Join-Path $Root "backend\twilight\gui\app.py")
)
& $Python -m PyInstaller @GuiArguments
if ($LASTEXITCODE -ne 0) { throw "PyInstaller GUI build failed." }

Write-Host "[4/7] Building the CLI/doctor onedir bundle"
$CliWork = Join-Path $PyInstallerRoot "cli-work"
$CliSpec = Join-Path $PyInstallerRoot "cli-spec"
New-Item -ItemType Directory -Force -Path $CliWork, $CliSpec | Out-Null
$CliArguments = @(
    "--noconfirm", "--clean", "--onedir", "--console",
    "--name", "TwilightCLI",
    "--paths", (Join-Path $Root "backend"),
    "--distpath", $PyInstallerDist,
    "--workpath", $CliWork,
    "--specpath", $CliSpec,
    "--icon", $IconIco,
    "--version-file", $CliVersionInfo,
    "--collect-all", "capstone",
    "--collect-all", "lief",
    "--collect-all", "yaml",
    "--collect-all", "yara_x",
    "--collect-all", "z3",
    "--hidden-import", "twilight.ctf_tools",
    "--hidden-import", "twilight.ctf_model",
    "--hidden-import", "twilight.ctf_agent",
    "--hidden-import", "twilight.ctf_solver",
    "--hidden-import", "twilight.ctf_regression",
    "--hidden-import", "twilight.ctf_attempt",
    "--add-binary", "$NativeDll;twilight",
    (Join-Path $Root "backend\twilight\__main__.py")
)
& $Python -m PyInstaller @CliArguments
if ($LASTEXITCODE -ne 0) { throw "PyInstaller CLI build failed." }

Write-Host "[5/7] Assembling the verified portable package"
New-Item -ItemType Directory -Force -Path $PackageRoot | Out-Null
Copy-Item -LiteralPath (Join-Path $PyInstallerDist "Twilight") -Destination $PackageRoot -Recurse
Copy-Item -LiteralPath (Join-Path $PyInstallerDist "TwilightCLI") -Destination $PackageRoot -Recurse
Copy-Item -LiteralPath (Join-Path $Root "plugins") -Destination $PackageRoot -Recurse
Copy-Item -LiteralPath $AssetsRoot -Destination $PackageRoot -Recurse
Copy-Item -LiteralPath (Join-Path $Root "requirements") -Destination $PackageRoot -Recurse
Copy-Item -LiteralPath (Join-Path $Root "schemas") -Destination $PackageRoot -Recurse
Copy-Item -LiteralPath (Join-Path $Root "SOURCE_BUILD_LOCK.json") -Destination $PackageRoot
Copy-Item -LiteralPath (Join-Path $Root "START_TWILIGHT.bat") -Destination $PackageRoot
Copy-Item -LiteralPath (Join-Path $Root "INSTALL_TWILIGHT.bat") -Destination $PackageRoot
Copy-Item -LiteralPath (Join-Path $Root "scripts\install_windows_portable.ps1") -Destination (Join-Path $PackageRoot "Install-Twilight.ps1")
Copy-Item -LiteralPath (Join-Path $Root "TESTING_KO.md") -Destination $PackageRoot
Copy-Item -LiteralPath (Join-Path $Root "THIRD_PARTY_NOTICES.md") -Destination $PackageRoot
Copy-Item -LiteralPath (Join-Path $Root "LICENSE") -Destination $PackageRoot
Copy-Item -LiteralPath (Join-Path $Root "NOTICE") -Destination $PackageRoot
$PythonBasePrefix = & $Python -c 'import sys; print(sys.base_prefix)'
if ($LASTEXITCODE -ne 0 -or -not $PythonBasePrefix) {
    throw "Could not locate the bundled CPython installation."
}
$PythonLicense = Join-Path $PythonBasePrefix "LICENSE.txt"
if (-not (Test-Path -LiteralPath $PythonLicense -PathType Leaf)) {
    throw "The build's CPython installation must supply LICENSE.txt."
}
Copy-Item -LiteralPath $PythonLicense -Destination (Join-Path $PackageRoot "requirements\licenses\cpython.txt")

$PackageId = if ($ReleaseBuild) {
    "Twilight-windows-release"
} else {
    "Twilight-windows-test"
}
$RequiredSignaturePaths = @()
if ($ReleaseBuild) {
    $RequiredSignaturePaths += @(
        "Twilight/Twilight.exe",
        "TwilightCLI/TwilightCLI.exe"
    )
    $NativeSignaturePaths = @(
        Get-ChildItem -LiteralPath $PackageRoot -File -Recurse |
            Where-Object { $_.Name -eq "twilight_native.dll" } |
            ForEach-Object {
                $_.FullName.Substring($PackageRoot.Length + 1).Replace("\", "/")
            }
    )
    if ($NativeSignaturePaths.Count -lt 1) {
        throw "Release signing did not find a packaged native-scanner DLL."
    }
    $RequiredSignaturePaths += $NativeSignaturePaths
    $RequiredSignaturePaths = @(
        $RequiredSignaturePaths |
            Sort-Object -Unique
    )
    foreach ($RelativePath in $RequiredSignaturePaths) {
        $SignTarget = Join-Path $PackageRoot $RelativePath.Replace("/", "\")
        if (-not (Test-Path -LiteralPath $SignTarget -PathType Leaf)) {
            throw "Release signature target is missing: $RelativePath"
        }
        & $SignTool sign `
            /sha1 $SigningCertificate.Thumbprint `
            /fd SHA256 `
            /tr $TimestampServer `
            /td SHA256 `
            /v `
            $SignTarget
        if ($LASTEXITCODE -ne 0) {
            throw "Authenticode signing failed for $RelativePath."
        }
        & $SignTool verify /pa /all /v $SignTarget
        if ($LASTEXITCODE -ne 0) {
            throw "Authenticode verification failed after signing $RelativePath."
        }
    }
}

$FilesWithoutPolicy = Get-ChildItem -LiteralPath $PackageRoot -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{
        path = $_.FullName.Substring($PackageRoot.Length + 1).Replace("\", "/")
        bytes = $_.Length
        sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$SourceCommit = if ($env:GITHUB_SHA) { $env:GITHUB_SHA } else { $null }
$Manifest = [ordered]@{
    document_type = "twilight-package-manifest"
    schema_version = "1.2"
    package_id = $PackageId
    package = $PackageId
    twilight_version = $Version
    source_commit = $SourceCommit
    architecture = "windows-x64"
    native_scanner = $true
    integrity_scope = "manifest-declared-package-files"
    excluded_user_data_directories = @("user-data", "workspaces")
    application_identity = [ordered]@{
        path = "assets/twilight-icon.json"
        sha256 = (Get-FileHash -LiteralPath (Join-Path $PackageRoot "assets\twilight-icon.json") -Algorithm SHA256).Hash.ToLowerInvariant()
        master_sha256 = $ApplicationIdentity.master.sha256
        windows_sha256 = $ApplicationIdentity.windows.sha256
    }
    build_provenance = [ordered]@{
        source_build_lock_digest = $LockEvidence.lock_digest
        dependency_profile = "windows-build"
        dependency_digest = $LockEvidence.dependency_digest
        source_archive_reproducibility = "deterministic-source-only"
        binary_reproducibility_proven = $false
        artifact_hashes_locked = $false
    }
    files = @($FilesWithoutPolicy)
}
$TrustPolicyPath = Join-Path $PackageRoot "PACKAGE_TRUST_POLICY.json"
if ($ReleaseBuild) {
    $DraftManifestPath = Join-Path $BuildRoot "release-manifest-inventory.json"
    [IO.File]::WriteAllText(
        $DraftManifestPath,
        ($Manifest | ConvertTo-Json -Depth 5),
        [Text.UTF8Encoding]::new($false)
    )
    $ManifestInventorySha256 = (
        & $Python -c 'import json, sys; from pathlib import Path; from twilight.package_trust import package_manifest_inventory_digest; document=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")); print(package_manifest_inventory_digest(document))' $DraftManifestPath
    ).Trim()
    if (
        $LASTEXITCODE -ne 0 -or
        $ManifestInventorySha256 -notmatch "^[0-9a-f]{64}$"
    ) {
        throw "Release Manifest inventory digest creation failed."
    }
    $TrustPolicyJson = & $Python -c 'import json, sys; from twilight.package_trust import build_release_trust_policy; policy=build_release_trust_policy(package_id=sys.argv[1], manifest_inventory_sha256=sys.argv[2], publisher_subject=sys.argv[3], publisher_certificate_sha256=sys.argv[4], timestamp_authority_subject=sys.argv[5], timestamp_authority_certificate_sha256=sys.argv[6], required_paths=sys.argv[7:], timestamp_required=True); print(json.dumps(policy, ensure_ascii=False, indent=2))' $PackageId $ManifestInventorySha256 $PublisherSubject $PublisherCertificateSha256 $TimestampAuthoritySubject $TimestampAuthorityCertificateSha256 @RequiredSignaturePaths
    if ($LASTEXITCODE -ne 0) {
        throw "Release package trust policy creation failed."
    }
} else {
    $TrustPolicyJson = & $Python -c 'import json, sys; from twilight.package_trust import build_development_trust_policy; print(json.dumps(build_development_trust_policy(package_id=sys.argv[1]), ensure_ascii=False, indent=2))' $PackageId
    if ($LASTEXITCODE -ne 0) {
        throw "Development package trust policy creation failed."
    }
}
[IO.File]::WriteAllText(
    $TrustPolicyPath,
    ($TrustPolicyJson -join [Environment]::NewLine) + [Environment]::NewLine,
    [Text.UTF8Encoding]::new($false)
)
$TrustPolicyFileHash = (Get-FileHash -LiteralPath $TrustPolicyPath -Algorithm SHA256).Hash.ToLowerInvariant()
$TrustPolicy = Get-Content -LiteralPath $TrustPolicyPath -Raw | ConvertFrom-Json
$Files = Get-ChildItem -LiteralPath $PackageRoot -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{
        path = $_.FullName.Substring($PackageRoot.Length + 1).Replace("\", "/")
        bytes = $_.Length
        sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$Manifest["trust_policy"] = [ordered]@{
    path = "PACKAGE_TRUST_POLICY.json"
    profile = $TrustPolicy.profile
    sha256 = $TrustPolicyFileHash
}
$Manifest["files"] = @($Files)
$Manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PackageRoot "PACKAGE_MANIFEST.json") -Encoding UTF8
if ($ReleaseBuild) {
    "$($TrustPolicy.policy_digest)  PACKAGE_TRUST_POLICY.json" |
        Set-Content -LiteralPath $PolicyDigestPath -Encoding ASCII
}

Write-Host "[6/7] Verifying the assembled package with the bundled CLI"
$PackagedCli = Join-Path $PackageRoot "TwilightCLI\TwilightCLI.exe"
if ($ReleaseBuild) {
    & $PackagedCli package-verify `
        $PackageRoot `
        --verify-package-signatures `
        --approve-package-trust `
        --expected-trust-policy-sha256 $TrustPolicy.policy_digest
} else {
    & $PackagedCli package-verify $PackageRoot
}
if ($LASTEXITCODE -ne 0) { throw "Assembled package failed its own Manifest verification." }

Write-Host "[7/7] Creating versioned ZIP and checksum"
Compress-Archive -Path (Join-Path $PackageRoot "*") -DestinationPath $ZipPath -CompressionLevel Optimal
$ZipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
"$ZipHash  $(Split-Path -Leaf $ZipPath)" | Set-Content -LiteralPath "$ZipPath.sha256" -Encoding ASCII

Write-Host "TWILIGHT Windows package: $ZipPath"
Write-Host "SHA-256: $ZipHash"
if ($ReleaseBuild) {
    Write-Host "Independent trust-policy digest artifact: $PolicyDigestPath"
    Write-Host "Trust Policy SHA-256: $($TrustPolicy.policy_digest)"
}
Write-Host "TWILIGHT deterministic source archive: $SourceArchivePath"
Write-Host "Source SHA-256: $SourceArchiveHash"
