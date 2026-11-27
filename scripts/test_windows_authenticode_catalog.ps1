param(
    [Parameter(Mandatory = $true)]
    [string]$Verifier,
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [switch]$VerifierIsTwilightExecutable
)

$ErrorActionPreference = "Stop"
$OutputRoot = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
$Candidates = @(
    (Join-Path $env:WINDIR "System32\cmd.exe"),
    (Join-Path $env:WINDIR "System32\kernel32.dll"),
    (Join-Path $env:WINDIR "System32\ntdll.dll"),
    (Join-Path $env:WINDIR "System32\conhost.exe")
)
$CatalogMember = $null
foreach ($Candidate in $Candidates) {
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        continue
    }
    $Signature = Get-AuthenticodeSignature -LiteralPath $Candidate
    if ($Signature.SignatureType -eq "Catalog" -and $Signature.Status -eq "Valid") {
        $CatalogMember = (Resolve-Path -LiteralPath $Candidate).Path
        break
    }
}
if ($null -eq $CatalogMember) {
    throw "Windows runner did not expose a trusted local catalog-signed fixture."
}

$ReportPath = Join-Path $OutputRoot "catalog-authenticode.json"
$Arguments = @()
if (-not $VerifierIsTwilightExecutable) {
    $Arguments += @("-m", "twilight")
}
$Arguments += @(
    "authenticode",
    "verify",
    $CatalogMember,
    "--approve-offline-trust",
    "--json-report",
    $ReportPath,
    "--json"
)
& $Verifier @Arguments
if ($LASTEXITCODE -ne 0) {
    throw "TWILIGHT did not trust the local catalog-signed Windows fixture."
}
$Evidence = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
$ExpectedHash = (Get-FileHash -LiteralPath $CatalogMember -Algorithm SHA256).Hash.ToLowerInvariant()
if (
    $Evidence.document_type -ne "twilight-authenticode-verification" -or
    $Evidence.schema_version -ne "1.6" -or
    $Evidence.verdict.status -ne "trusted-offline" -or
    -not $Evidence.verdict.trusted -or
    $Evidence.target.sha256 -ne $ExpectedHash -or
    $Evidence.signature.source -ne "catalog" -or
    -not $Evidence.signature.catalog_lookup_performed -or
    -not $Evidence.signature.catalog_match_found -or
    $Evidence.signature.catalog_hash_algorithm -notin @("SHA256", "SHA1") -or
    $Evidence.signature.catalog_member_tag -notmatch "^[0-9a-f]{40}([0-9a-f]{24})?$" -or
    $Evidence.signature_inventory.supported -or
    -not $Evidence.catalog_inventory.supported -or
    $Evidence.catalog_inventory.candidate_count -lt 1 -or
    $Evidence.catalog_inventory.selected_index -lt 0 -or
    $Evidence.catalog_inventory.selected_index -ge $Evidence.catalog_inventory.candidate_count -or
    $Evidence.catalog_inventory.truncated -or
    -not $Evidence.catalog_inventory.all_candidates_verified -or
    -not $Evidence.boundary.catalog_signature_checked -or
    -not $Evidence.boundary.catalog_candidates_enumerated -or
    $Evidence.boundary.network_requested -or
    $Evidence.boundary.target_executed -or
    $Evidence.verdict.revocation_checked
) {
    throw "Catalog fixture did not preserve the a75 source, identity, or offline boundary."
}
Write-Host "Verified local catalog member $($Evidence.target.name) with $($Evidence.signature.catalog_hash_algorithm)."
