[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "Programs\Twilight"),
    [switch]$AllowSameVersion,
    [switch]$AllowDowngrade,
    [switch]$VerifyPackageSignatures,
    [switch]$ApprovePackageTrust,
    [switch]$ApprovePackageRevocationNetwork,
    [string]$ExpectedTrustPolicySha256,
    [switch]$NoDesktopShortcut
)

$ErrorActionPreference = "Stop"
$PackageRoot = [IO.Path]::GetFullPath($PSScriptRoot)
$Destination = [IO.Path]::GetFullPath($InstallRoot)
$ManifestPath = Join-Path $PackageRoot "PACKAGE_MANIFEST.json"
$CliRelativePath = "TwilightCLI/TwilightCLI.exe"
$CliPath = Join-Path $PackageRoot ($CliRelativePath.Replace("/", "\"))

if (-not $env:LOCALAPPDATA) {
    throw "LOCALAPPDATA is unavailable. Pass -InstallRoot explicitly."
}
if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    throw "PACKAGE_MANIFEST.json is missing from the extracted package."
}
if (-not (Test-Path -LiteralPath $CliPath -PathType Leaf)) {
    throw "The packaged TwilightCLI.exe is missing."
}
if ($PackageRoot -eq $Destination) {
    throw "The extracted source package and InstallRoot must be different directories."
}

$Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($Manifest.schema_version -notin @("1.0", "1.1", "1.2")) {
    throw "Unsupported package Manifest schema: $($Manifest.schema_version)"
}
if ($Manifest.schema_version -eq "1.2") {
    $Identity = $Manifest.application_identity
    if (
        $null -eq $Identity -or
        $Identity.path -cne "assets/twilight-icon.json"
    ) {
        throw "Manifest schema 1.2 requires the measured Application Identity descriptor."
    }
    $IdentityFiles = [ordered]@{
        "assets/twilight-icon.json" = [string]$Identity.sha256
        "assets/twilight-icon.png" = [string]$Identity.master_sha256
        "assets/twilight.ico" = [string]$Identity.windows_sha256
    }
    foreach ($IdentityRelativePath in $IdentityFiles.Keys) {
        $ExpectedIdentityHash = $IdentityFiles[$IdentityRelativePath]
        if ($ExpectedIdentityHash -cnotmatch "^[0-9a-f]{64}$") {
            throw "Application Identity descriptor contains an invalid SHA-256."
        }
        $IdentityRows = @(
            $Manifest.files | Where-Object {
                [string]::Equals(
                    [string]$_.path,
                    $IdentityRelativePath,
                    [StringComparison]::OrdinalIgnoreCase
                )
            }
        )
        if (
            $IdentityRows.Count -ne 1 -or
            [string]$IdentityRows[0].sha256 -cne $ExpectedIdentityHash
        ) {
            throw "Application Identity descriptor does not match its Manifest row."
        }
        $IdentityPath = Join-Path $PackageRoot (
            $IdentityRelativePath.Replace("/", "\")
        )
        if (-not (Test-Path -LiteralPath $IdentityPath -PathType Leaf)) {
            throw "A measured Application Identity file is missing."
        }
        $IdentityItem = Get-Item -LiteralPath $IdentityPath -Force
        if ($IdentityItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Measured Application Identity files must not be reparse points."
        }
        if ($IdentityItem.Length -ne [Int64]$IdentityRows[0].bytes) {
            throw "A measured Application Identity size does not match the Manifest."
        }
        $ActualIdentityHash = (
            Get-FileHash -LiteralPath $IdentityPath -Algorithm SHA256
        ).Hash.ToLowerInvariant()
        if ($ActualIdentityHash -cne $ExpectedIdentityHash) {
            throw "A measured Application Identity SHA-256 does not match the Manifest."
        }
    }
}
$CliRows = @(
    $Manifest.files | Where-Object {
        [string]::Equals(
            [string]$_.path,
            $CliRelativePath,
            [StringComparison]::OrdinalIgnoreCase
        )
    }
)
if ($CliRows.Count -ne 1) {
    throw "The package Manifest must contain exactly one TwilightCLI executable."
}
$CliRow = $CliRows[0]
$CliItem = Get-Item -LiteralPath $CliPath -Force
if ($CliItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "The packaged TwilightCLI executable must not be a reparse point."
}
if ($CliItem.Length -ne [Int64]$CliRow.bytes) {
    throw "The packaged TwilightCLI size does not match the Manifest."
}
$CliHash = (Get-FileHash -LiteralPath $CliPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($CliHash -ne ([string]$CliRow.sha256).ToLowerInvariant()) {
    throw "The packaged TwilightCLI SHA-256 does not match the Manifest."
}

$TrustArguments = @()
if ($VerifyPackageSignatures -and -not $ApprovePackageTrust) {
    throw "-VerifyPackageSignatures requires fresh -ApprovePackageTrust."
}
if ($ApprovePackageTrust -and -not $VerifyPackageSignatures) {
    throw "-ApprovePackageTrust requires -VerifyPackageSignatures."
}
if ($ApprovePackageRevocationNetwork -and -not $VerifyPackageSignatures) {
    throw "-ApprovePackageRevocationNetwork requires -VerifyPackageSignatures."
}
if ($VerifyPackageSignatures -and -not $ApprovePackageRevocationNetwork) {
    throw "-VerifyPackageSignatures requires fresh -ApprovePackageRevocationNetwork."
}
if ($ExpectedTrustPolicySha256 -and -not $VerifyPackageSignatures) {
    throw "-ExpectedTrustPolicySha256 requires -VerifyPackageSignatures."
}
if ($VerifyPackageSignatures) {
    $TrustArguments += @(
        "--verify-package-signatures",
        "--approve-package-trust",
        "--approve-package-revocation-network"
    )
}
if ($ExpectedTrustPolicySha256) {
    $TrustArguments += @("--expected-trust-policy-sha256", $ExpectedTrustPolicySha256)
}

Write-Host "[1/3] Verifying every package file"
& $CliPath package-verify $PackageRoot @TrustArguments
if ($LASTEXITCODE -ne 0) {
    throw "Package verification failed. The installation was not changed."
}

Write-Host "[2/3] Installing verified files into $Destination"
$InstallArguments = @("package-install", $PackageRoot, $Destination)
if ($AllowSameVersion) { $InstallArguments += "--allow-same-version" }
if ($AllowDowngrade) { $InstallArguments += "--allow-downgrade" }
$InstallArguments += $TrustArguments
& $CliPath @InstallArguments
if ($LASTEXITCODE -ne 0) {
    throw "Verified package installation failed."
}

$InstalledCli = Join-Path $Destination "TwilightCLI\TwilightCLI.exe"
Write-Host "[3/3] Verifying the installed package"
& $InstalledCli package-verify $Destination @TrustArguments
if ($LASTEXITCODE -ne 0) {
    throw "Post-install package verification failed. Review the rollback copy reported above."
}

if (-not $NoDesktopShortcut) {
    $Desktop = [Environment]::GetFolderPath("Desktop")
    $InstalledGui = Join-Path $Destination "Twilight\Twilight.exe"
    if ($Desktop -and (Test-Path -LiteralPath $InstalledGui -PathType Leaf)) {
        $ShortcutPath = Join-Path $Desktop "TWILIGHT.lnk"
        $Shell = New-Object -ComObject WScript.Shell
        $Shortcut = $Shell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath = $InstalledGui
        $Shortcut.WorkingDirectory = $Destination
        $Shortcut.Description = "TWILIGHT security analysis workbench"
        $Shortcut.Save()
        Write-Host "Desktop shortcut: $ShortcutPath"
    } else {
        Write-Warning "A desktop shortcut could not be created in this environment."
    }
}

Write-Host ""
Write-Host "TWILIGHT installation completed without administrator elevation or network access."
Write-Host "Installed path: $Destination"
Write-Host "The installer did not launch TWILIGHT automatically."
