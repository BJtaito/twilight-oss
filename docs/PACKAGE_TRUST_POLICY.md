# Windows package trust policy

TWILIGHT `0.2.0b15` separates package inventory integrity from publisher trust
and release readiness. A file matching `PACKAGE_MANIFEST.json` is not, by
itself, evidence that the Manifest or file came from TWILIGHT.

## Documents

A schema `1.2` package contains the Trust document and a separately measured
Application Identity descriptor:

| Document | Purpose | Authentication boundary |
|---|---|---|
| `PACKAGE_MANIFEST.json` | Relative path, size, and SHA-256 for every package file | Unsigned inventory declaration |
| `PACKAGE_TRUST_POLICY.json` | Signing profile, required signed paths, publisher pin, and release requirements | Embedded policy; not self-authenticating |
| `assets/twilight-icon.json` | Measured PNG, ICO, and Windows product labels | Replicable visual identity; not publisher authentication |

The Manifest lists the Trust Policy as a normal package file and repeats its
file SHA-256 in `trust_policy.sha256`. This detects an inconsistent or changed
Policy, but an attacker able to replace both files can create a new
self-consistent pair. A release policy therefore requires its canonical
`policy_digest` to arrive independently.

The canonical Policy Digest is SHA-256 over UTF-8 JSON with sorted keys and
compact separators after removing `policy_digest`. It is different from the
SHA-256 of the formatted Policy file recorded by the Manifest.

## Profiles

| Profile | Inventory install | Release-ready | Intended use |
|---|---:|---:|---|
| `legacy-unsigned` | Yes, when schema `1.0` inventory is healthy | Never | Read/install compatibility |
| `development-unsigned` | Yes, when inventory is healthy | Never | Current CI and test packages |
| `authenticode-release` | Only after every release requirement passes | Conditional | Future signed distribution |

`development-unsigned` explicitly has no publisher identity, no required
signature, and no release claim. The Windows test package uses this profile.

An `authenticode-release` policy must declare:

- an independently distributed Policy Digest;
- a canonical Manifest inventory SHA-256 covering package identity, version,
  provenance, and every non-Policy file row;
- one or more Manifest-owned `.exe` or `.dll` paths with embedded Authenticode;
- a pinned leaf signing-certificate SHA-256 and publisher subject;
- current-revocation Authenticode trust for every required path;
- whether an embedded timestamp must be observed;
- a pinned timestamp-authority leaf certificate SHA-256 and exact X.500 subject;
- complete indexed signature inventory with zero secondary signatures;
- `online_revocation_required=true` and `fresh_revocation_required=true`.

The required file snapshot SHA-256 must also match the Manifest row. Signature
trust and publisher pinning cannot substitute for inventory integrity.

## Fail-closed behavior

Release policy verification requires `--verify-package-signatures`, fresh
`--approve-package-trust`, and the separate
`--approve-package-revocation-network`. Neither approval is written to Policy,
Health, history, or replay state. A Release package is
not installable when any of these is absent or mismatched:

1. healthy Manifest inventory;
2. valid embedded Trust Policy and matching Manifest descriptor;
3. independently supplied canonical Policy Digest and matching complete
   Manifest inventory digest;
4. `trusted-current` embedded Authenticode for every required file;
5. extracted leaf certificate SHA-256 and subject matching the pinned publisher;
6. exactly one timestamp countersigner matching the pinned authority;
7. a complete primary-plus-secondary inventory with zero secondary signatures;
8. current-revocation evaluation with a separate network approval for every file.

The a76 verifier may independently report a trusted local Windows Catalog
member, but `signature_type=embedded-authenticode` is exact: Catalog trust is
recorded in Health and rejected as `embedded-signature-required` for Release.

The built-in WinVerifyTrust adapter now hashes the bounded DER of the primary
leaf certificate selected by Windows, emits its byte count and normalized
X.500 subject, extracts the bounded timestamp-authority leaf identity, and
verifies every bounded signature index through `WINTRUST_SIGNATURE_SETTINGS`.
Missing, partial, oversized, mismatched, or ambiguous signer state fails closed.
It does not retain certificate payloads or claim direct OCSP/CRL server contact.

## Production signing gate

The portable build defaults to `development-unsigned`. Release mode must be
selected explicitly and accepts only a certificate already available through
`CurrentUser\My`; it does not accept a PFX path or password:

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

All seven Release inputs are mandatory. The build rejects a missing, duplicate,
expired, not-yet-valid, private-key-less, or pin-mismatched certificate and a
non-HTTPS Timestamp URL before compiling. After assembly it signs the GUI, CLI,
and packaged native-scanner DLLs with `signtool /fd SHA256 /tr ... /td SHA256`,
verifies each signature, creates the complete Manifest inventory anchor and
Release Policy, then asks the bundled CLI to reverify every Release requirement.

The build emits
`Twilight-windows-x64-VERSION.zip.trust-policy.sha256`. Shipping that file beside
the ZIP is useful release metadata but is not, by itself, an independent
authenticated channel. A release process must publish the Policy Digest through
protected release metadata or another authenticated channel. The repository and
CI contain no production certificate, private key, PFX password, or TSA secret.

## CLI

Development and legacy inventory:

```powershell
TwilightCLI\TwilightCLI.exe package-verify . `
  --json-report .\workspaces\exports\package-health.json
```

Release-policy assessment:

```powershell
TwilightCLI\TwilightCLI.exe package-verify . `
  --verify-package-signatures `
  --approve-package-trust `
  --approve-package-revocation-network `
  --expected-trust-policy-sha256 POLICY_DIGEST `
  --json-report .\workspaces\exports\package-trust-health.json
```

The same four trust options are accepted by `package-stage`,
`package-install`, and `Install-Twilight.ps1`. Staging may preserve a
non-installable Release package for inspection, but installation rejects it.
Development packages remain installable and report `release_ready=false`.

## Evidence and GUI

`twilight-package-trust-policy` schema `1.2`,
`twilight-package-manifest` schema `1.2`, and
`twilight-package-health-report` schema `1.5` are registered Evidence
Compatibility contracts. Trust Policy `1.0/1.1`, Manifest `1.0/1.1`, and Health
`1.0/1.1/1.2/1.3/1.4` remain
read-compatible without being rewritten. Application icons are
inventory-bound but are not publisher authentication. Per-file Authenticode
verification uses schema `1.6`, with `1.0/1.1/1.2/1.3/1.4/1.5` read compatibility.

GUI `Package Health` presents Inventory state, Trust status, Installable, and
Release-ready separately. Its Authenticode option requires separate one-run
Trust and Revocation Network approvals and accepts the independently obtained
Policy Digest. Both approval checkboxes are cleared after each attempt.

## Explicit non-claims

Neither a healthy inventory nor `release-ready` under this policy
proves:

- direct OCSP/CRL server contact or response capture, because Windows may reuse valid cache state;
- timestamp authority freshness, current operation, or current non-revocation;
- approval of additional or nested signatures (release policy rejects them);
- that the ZIP transport or external Policy Digest came from a trusted source;
- catalog-signature membership;
- reproducible EXE/DLL bytes;
- that signed files are safe or non-malicious;
- that unlisted `workspaces` or `user-data` content is trusted.

`twilight update` now provides an explicit, separately approved GitHub Release
check and verified staging path. It accepts only a release-ready signed package
after the independent Policy Digest and all Authenticode publisher requirements
pass. It never checks in the background, installs, elevates, restarts, or
launches TWILIGHT. See [Trusted Update](TRUSTED_UPDATES.md).
