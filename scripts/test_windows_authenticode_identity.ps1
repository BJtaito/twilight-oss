[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [string]$Verifier = "python",
    [switch]$VerifierIsTwilightExecutable
)

$ErrorActionPreference = "Stop"
if (-not $IsWindows -and $PSVersionTable.PSEdition -eq "Core") {
    throw "The Authenticode identity fixture requires Windows."
}
$TargetPath = [IO.Path]::GetFullPath($Target)
if (-not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
    throw "Authenticode fixture target is missing: $TargetPath"
}

$FixtureRoot = Join-Path ([IO.Path]::GetTempPath()) "twilight-authenticode-$([Guid]::NewGuid().ToString('N'))"
$FixturePath = Join-Path $FixtureRoot ([IO.Path]::GetFileName($TargetPath))
$ReportPath = Join-Path $FixtureRoot "verification.json"
$OnlineReportPath = Join-Path $FixtureRoot "verification-online.json"
$Subject = "CN=TWILIGHT CI Authenticode Fixture $([Guid]::NewGuid().ToString('N'))"
$Certificate = $null
$MyStore = $null

try {
    Write-Host "[authenticode-fixture] Creating isolated target copy."
    New-Item -ItemType Directory -Path $FixtureRoot | Out-Null
    Copy-Item -LiteralPath $TargetPath -Destination $FixturePath
    Write-Host "[authenticode-fixture] Creating ephemeral code-signing certificate."
    $Certificate = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotBefore (Get-Date).AddMinutes(-5) `
        -NotAfter (Get-Date).AddHours(2)
    if ($null -eq $Certificate -or -not $Certificate.HasPrivateKey) {
        throw "The ephemeral code-signing certificate was not created."
    }

    Write-Host "[authenticode-fixture] Signing isolated target copy."
    $Signature = Set-AuthenticodeSignature `
        -FilePath $FixturePath `
        -Certificate $Certificate `
        -HashAlgorithm SHA256
    if (
        $null -eq $Signature.SignerCertificate -or
        $Signature.SignerCertificate.Thumbprint -ne $Certificate.Thumbprint -or
        $Signature.Status -in @("NotSigned", "HashMismatch")
    ) {
        throw "Ephemeral Authenticode signature was not written: $($Signature.Status) $($Signature.StatusMessage)"
    }

    $Sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $ExpectedCertificateSha256 = (
            $Sha256.ComputeHash($Certificate.RawData) |
                ForEach-Object { $_.ToString("x2") }
        ) -join ""
    } finally {
        $Sha256.Dispose()
    }

    Write-Host "[authenticode-fixture] Running TWILIGHT offline verification."
    $Arguments = @()
    if (-not $VerifierIsTwilightExecutable) {
        $Arguments += @("-m", "twilight")
    }
    $Arguments += @(
        "authenticode",
        "verify",
        $FixturePath,
        "--approve-offline-trust",
        "--json-report",
        $ReportPath,
        "--json"
    )
    & $Verifier @Arguments
    $VerifierExitCode = $LASTEXITCODE
    if ($VerifierExitCode -notin @(0, 2)) {
        throw "TWILIGHT could not inspect the ephemeral Authenticode fixture."
    }
    $Evidence = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
    if (
        $Evidence.document_type -ne "twilight-authenticode-verification" -or
        $Evidence.schema_version -ne "1.6" -or
        -not $Evidence.adapter.available -or
        $Evidence.verdict.status -ne "untrusted" -or
        $Evidence.verdict.trusted -or
        -not $Evidence.verdict.publisher_identity_extracted
    ) {
        throw "Authenticode fixture did not produce current fail-closed signer evidence."
    }
    if (
        $Evidence.signer.leaf_certificate_sha256 -ne $ExpectedCertificateSha256 -or
        $Evidence.signer.leaf_certificate_bytes -ne $Certificate.RawData.Length -or
        $Evidence.signer.subject -ne $Certificate.Subject -or
        $Evidence.signer.identity_source -ne "windows-winverifytrust" -or
        $Evidence.signer.timestamp_present -ne $false -or
        $Evidence.signer.timestamp_signer_count -ne 0 -or
        $Evidence.signer.timestamp_leaf_certificate_sha256 -ne $null -or
        $Evidence.signature.source -ne "embedded" -or
        $Evidence.signature.catalog_lookup_performed -or
        $Evidence.signature.catalog_match_found -or
        -not $Evidence.signature_inventory.supported -or
        $Evidence.signature_inventory.total_count -ne 1 -or
        $Evidence.signature_inventory.secondary_count -ne 0 -or
        -not $Evidence.signature_inventory.all_indices_verified
    ) {
        throw "Authenticode fixture signer identity or no-timestamp evidence did not match the certificate."
    }
    if (
        -not $Evidence.boundary.offline -or
        $Evidence.boundary.catalog_signature_checked -or
        $Evidence.catalog_inventory.supported -or
        $Evidence.boundary.catalog_candidates_enumerated -or
        $Evidence.boundary.network_requested -or
        $Evidence.boundary.target_executed -or
        $Evidence.verdict.revocation_checked
    ) {
        throw "Authenticode fixture crossed its offline, execution, or revocation boundary."
    }
    Write-Host "[authenticode-fixture] Running separately approved online revocation verification."
    $OnlineArguments = @()
    if (-not $VerifierIsTwilightExecutable) {
        $OnlineArguments += @("-m", "twilight")
    }
    $OnlineArguments += @(
        "authenticode",
        "verify",
        $FixturePath,
        "--approve-offline-trust",
        "--check-revocation-online",
        "--approve-revocation-network",
        "--json-report",
        $OnlineReportPath,
        "--json"
    )
    & $Verifier @OnlineArguments
    $OnlineExitCode = $LASTEXITCODE
    if ($OnlineExitCode -notin @(0, 2)) {
        throw "TWILIGHT could not inspect the online-revocation Authenticode fixture."
    }
    $OnlineEvidence = Get-Content -LiteralPath $OnlineReportPath -Raw | ConvertFrom-Json
    if (
        $OnlineEvidence.document_type -ne "twilight-authenticode-verification" -or
        $OnlineEvidence.schema_version -ne "1.6" -or
        $OnlineEvidence.policy.policy_id -ne "windows-online-revocation-authenticode-v1" -or
        $OnlineEvidence.policy.revocation_mode -ne "whole-chain-excluding-root" -or
        -not $OnlineEvidence.adapter.available -or
        -not $OnlineEvidence.verdict.revocation_checked -or
        $OnlineEvidence.boundary.offline -or
        -not $OnlineEvidence.boundary.network_requested -or
        -not $OnlineEvidence.approval.network_required -or
        -not $OnlineEvidence.approval.network_approved_for_this_run -or
        $OnlineEvidence.approval.stored_for_replay -or
        $OnlineEvidence.boundary.target_executed
    ) {
        throw "Online Authenticode fixture did not preserve its revocation and approval boundary."
    }
    if (
        $OnlineEvidence.signer.leaf_certificate_sha256 -ne $ExpectedCertificateSha256 -or
        $OnlineEvidence.signer.subject -ne $Certificate.Subject -or
        $OnlineEvidence.target.sha256 -ne $Evidence.target.sha256
    ) {
        throw "Online Authenticode fixture changed signer or target identity."
    }
    Write-Host "Verified ephemeral signer $ExpectedCertificateSha256 ($($Certificate.Subject))."
} finally {
    Write-Host "[authenticode-fixture] Removing ephemeral certificate and files."
    if ($null -ne $Certificate) {
        $MyStore = [Security.Cryptography.X509Certificates.X509Store]::new(
            [Security.Cryptography.X509Certificates.StoreName]::My,
            [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
        )
        try {
            $MyStore.Open(
                [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
            )
            $MyStore.Remove($Certificate)
        } finally {
            $MyStore.Close()
            $MyStore.Dispose()
        }
        $Certificate.Dispose()
    }
    if (Test-Path -LiteralPath $FixtureRoot) {
        Remove-Item -LiteralPath $FixtureRoot -Recurse -Force
    }
}
exit 0
