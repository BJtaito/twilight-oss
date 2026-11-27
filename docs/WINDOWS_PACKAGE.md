# Windows package lifecycle

TWILIGHT `0.2.0b15` packages the GUI, CLI, native scanner, measured application
identity assets, plugins, schemas, exact
dependency locks, launchers, and testing guide as one versioned Windows x64 ZIP. The
lifecycle is local-first:
TWILIGHT does not contact an update service, elevate privileges, or replace a running
installation automatically.

## Trust and integrity boundary

GitHub Releases provides:

- `Twilight-windows-x64-VERSION.zip`
- `Twilight-windows-x64-VERSION.zip.sha256`
- `Twilight-windows-x64-VERSION.zip.trust-policy.sha256` for signed Release builds
- `Twilight-source-VERSION.zip`
- `Twilight-source-VERSION.zip.sha256`

The Windows ZIP includes `PACKAGE_MANIFEST.json` and `PACKAGE_TRUST_POLICY.json`.
The `main` workflow publishes a version only when its tag resolves to the build
commit. A rerun preserves an existing complete set of release assets. A partially
uploaded release needs repair before it can be retried with that version.
Pull-request builds run the same smoke tests. Ghidra test evidence and Actions
caches follow their configured retention.

The outer checksum detects changes to the downloaded ZIP when it is compared with the
checksum from the trusted release. The inner Manifest records the relative path, byte size,
and SHA-256 of every package file except the Manifest itself.

Schema `1.1` also records the Trust Policy file and its SHA-256. The current
Windows test package declares `development-unsigned`: it can be installed when
its inventory is healthy, but `release_ready` is always false. A future
`authenticode-release` package satisfies an independently obtained Policy
Digest that anchors the complete Manifest inventory, required-file
Authenticode trust, and a pinned publisher certificate before installation.
The built-in adapter extracts the primary leaf certificate DER SHA-256, byte
count, X.500 subject, and provider-recognized timestamp count without retaining
certificate payloads.
See [Windows package trust policy](PACKAGE_TRUST_POLICY.md).

Current Manifest schema `1.2` and Package Health schema `1.5` add the measured
Application Identity and expanded Release trust assessment. Stored Health
`1.0`, `1.1`, `1.2`, `1.3`, and `1.4` documents remain
read-compatible and are not rewritten.

The package Manifest also records bounded `build_provenance`: the
`SOURCE_BUILD_LOCK.json` digest, `windows-build` dependency profile and exact dependency
digest. The deterministic Source ZIP records fixed entry order, timestamp, regular-file
permissions, stored compression and per-file hashes. See
[Source Build reproducibility](SOURCE_BUILD_REPRODUCIBILITY.md).

Neither inventory value is a digital signature. A matching hash does not prove publisher identity,
malware safety, provenance, or that the expected value came from a trusted channel. The
development package is not code-signed. The Source ZIP byte reproducibility contract
does not claim reproducible native DLL, PyInstaller EXE, third-party wheels, compiler
output, or locked dependency artifact hashes.

`workspaces` and `user-data` are reserved user-data directories. They are not listed in
the package Manifest and are not package integrity failures.

## Verification

```powershell
TwilightCLI\TwilightCLI.exe package-verify . `
  --json-report .\workspaces\exports\twilight-package-health.json
```

The verifier:

- accepts legacy Manifest schemas `1.0`/`1.1` and current schema `1.2` Windows x64 packages;
- treats paths case-insensitively to match Windows collision behavior;
- rejects absolute, parent-traversal, reserved-device, trailing-dot, and trailing-space paths;
- rejects linked package files and linked parent paths;
- distinguishes verified, modified, missing, unexpected, and unreadable files;
- reports Inventory healthy, Installable, and Release-ready as separate states;
- validates the current Application Identity PNG/ICO descriptor only after its
  three Manifest rows pass inventory;
- reads files without executing, copying, repairing, or deleting them.

Optional Release assessment requires separate fresh, non-persisted Trust and
Revocation Network approvals:

```powershell
TwilightCLI\TwilightCLI.exe package-verify . `
  --verify-package-signatures `
  --approve-package-trust `
  --approve-package-revocation-network `
  --expected-trust-policy-sha256 POLICY_DIGEST
```

Signer identity extraction does not weaken the gate: incomplete identity,
publisher pin mismatch, missing required timestamp, unsupported nested signer
selection, or a chain without current-revocation evaluation keeps the package non-installable.
Catalog-signed files are visible as `observed_signature_source=catalog`, but do
not satisfy a required `embedded-authenticode` Release signature.
Likewise, matching icons and Windows Product strings are never publisher trust.
See [Windows application identity](APPLICATION_IDENTITY.md).

## Release build mode

The default build remains unsigned development output:

```powershell
.\scripts\build_windows_portable.ps1 -OutputDirectory .\artifacts
```

Production mode requires a CurrentUser certificate-store Thumbprint, an
independently reviewed publisher and timestamp-authority leaf DER SHA-256 values
and exact X.500 subjects, plus an HTTPS RFC 3161 timestamp endpoint:

```powershell
.\scripts\build_windows_portable.ps1 `
  -OutputDirectory .\artifacts `
  -TrustProfile authenticode-release `
  -SigningCertificateThumbprint CERT_STORE_SHA1 `
  -PublisherCertificateSha256 LOWERCASE_LEAF_DER_SHA256 `
  -PublisherSubject "CN=TWILIGHT Release Publisher, O=Example" `
  -TimestampAuthorityCertificateSha256 LOWERCASE_TSA_LEAF_DER_SHA256 `
  -TimestampAuthoritySubject "CN=Example RFC3161 TSA, O=Example" `
  -TimestampServer "https://tsa.example.test/rfc3161"
```

Release input validation occurs before output directories or compilation. The
script never accepts or writes a PFX password. It uses `signtool` against the
certificate store, signs and verifies the packaged GUI, CLI and native-scanner
DLLs, generates the anchored Release Policy, and re-runs Package Health with
fresh Trust and Revocation Network approvals. The sibling `.zip.trust-policy.sha256` file must still be
published through authenticated release metadata; co-location with the ZIP is
not independent authentication.

The explicit Trusted Update client consumes only a signed production package
published with that exact sibling filename as GitHub Release assets. It checks
both GitHub asset digests, the independent Policy Digest, complete Package
Health, and current-revocation Authenticode before leaving a new staging directory. It
does not install or launch the package. See [Trusted Update](TRUSTED_UPDATES.md).

## Safe ZIP staging

```powershell
TwilightCLI\TwilightCLI.exe package-stage `
  .\Twilight-windows-x64-VERSION.zip `
  .\staged\Twilight-VERSION
```

Staging requires a destination that does not exist. It validates all ZIP members before
extraction, rejects encrypted entries, path escape, case-insensitive duplicates, links,
special files, excessive member counts, excessive expanded size, and extreme compression
ratios. It extracts into a private sibling temporary directory, verifies the complete
Manifest, and renames the verified directory to the requested destination. A failure
removes only that private incomplete staging directory.

Staging does not execute the package or modify the current installation.

## Per-user installation and update

`INSTALL_TWILIGHT.bat` invokes `Install-Twilight.ps1`. The script independently verifies
the packaged CLI's Manifest size and SHA-256 before invoking it. The complete source
package is then verified again.

The default destination is:

```text
%LOCALAPPDATA%\Programs\Twilight
```

The installer copies only Manifest-declared files into a private sibling staging
directory and verifies that copy. For an update it then:

1. blocks a downgrade or same-version replacement unless the matching explicit option is
   provided;
2. requires the existing installation to be healthy;
3. renames the existing installation to a unique `Twilight.previous-*` rollback path;
4. renames the verified stage into the installation path;
5. moves `workspaces` and `user-data` from the previous installation into the new one;
6. verifies the installed package again.

If the swap or user-data move fails, the new directory is retained as `Twilight.failed-*`
when necessary and the previous installation is moved back. Rollback copies are not
deleted automatically.

The installer does not request administrator elevation, download files, enable Windows
features, execute analysis targets, or launch TWILIGHT after installation.

## Manual options

The PowerShell installer supports:

```powershell
.\Install-Twilight.ps1 `
  -InstallRoot "D:\Tools\Twilight" `
  -NoDesktopShortcut
```

`-AllowSameVersion` and `-AllowDowngrade` exist for explicit recovery work. They do not
bypass package integrity checks.

`-VerifyPackageSignatures`, `-ApprovePackageTrust`, and
`-ExpectedTrustPolicySha256` pass the same fail-closed Release assessment
through pre-install, copied-stage, and post-install verification. The approval
is command-local and is never stored.
