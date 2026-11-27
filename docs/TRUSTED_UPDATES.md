# Trusted Update

TWILIGHT `0.1.0a73` adds an explicit, fail-closed update check and verified
staging path. It does not add background checking, automatic download,
installation, restart, elevation, or launch.

## Fixed release contract

The client contacts only the fixed repository `BJtaito/twilight-oss`. Metadata is
read from the bounded GitHub Releases API over HTTPS, at most 20 release rows
and 1 MiB. Redirects and final asset responses are restricted to GitHub's
explicit API, release, object, and release-asset hosts on the default HTTPS
port. Because the repository is private, an approved request requires a
repository-read token in the current process environment as
`TWILIGHT_GITHUB_TOKEN`. The token is sent only to GitHub API metadata and
Release Asset API requests, is removed before a redirect crosses to GitHub's
signed asset CDN, and is never written to Evidence, disk, policy, or replayable
approval state. Cookies and interactive login are not used.

A release eligible for verified staging must have:

- tag `vVERSION`, with the GitHub prerelease flag matching the version suffix;
- exactly one `Twilight-windows-x64-VERSION.zip` asset;
- exactly one
  `Twilight-windows-x64-VERSION.zip.trust-policy.sha256` asset;
- the exact repository/tag/filename GitHub browser-download paths;
- bounded non-zero byte counts and GitHub `sha256:` asset digests.

Stable installations ignore prereleases. A prerelease installation follows the
prerelease channel unless the user selects `--stable-only`. Drafts and releases
that are not newer than the running version are never staged.

Since b50, Check can report a newer prerelease as `manual-download` when the
exact Windows ZIP and its `.sha256` file are published with valid GitHub asset
metadata, and the Trust Policy digest asset is absent. An invalid or duplicate
Trust Policy digest asset is still an error. This result contains the fixed
GitHub release page and filenames, without a staging candidate or continuity
pin. Stage still requires the full signed release contract above.

Use **공식 릴리스 열기** in the Update Center to open the official page in a
browser. Even if Check cannot authenticate, that button opens the repository's
release list. Sign in to GitHub with a repository account to download manually.
The SHA-256 file checks ZIP integrity; it does not establish publisher identity.

## Fresh approvals

No request is made without fresh `--approve-network`. Verified staging also
requires fresh `--approve-download`, `--approve-package-trust`, and the separate
`--approve-package-revocation-network`. The four
approvals are operation inputs only:

- they are never written into a policy or restored as authority;
- Evidence records whether they were present for that one operation and always
  records `stored_for_replay=false`;
- the GUI clears every approval checkbox after success or failure.

CLI examples:

```powershell
TwilightCLI\TwilightCLI.exe update check `
  --approve-network `
  --json-report .\workspaces\exports\twilight-update-check.json

TwilightCLI\TwilightCLI.exe update stage `
  .\staged\Twilight-update `
  --approve-network `
  --approve-download `
  --approve-package-trust `
  --approve-package-revocation-network `
  --expected-trust-policy-sha256 $TrustedPolicySha256 `
  --expected-release-metadata-sha256 $ReviewedReleaseMetadataSha256 `
  --json-report .\workspaces\exports\twilight-update-stage.json
```

Running either command without all required approvals returns blocked Evidence
and exit code `3`. The blocked path does not contact GitHub or create the stage
destination.

## Verification sequence

Staging uses this fixed sequence:

1. validate bounded GitHub release metadata and exact asset names;
2. download the small Trust Policy digest asset through its authenticated
   GitHub Asset API URL and verify its GitHub digest;
3. require its one canonical ASCII line to be
   `POLICY_SHA256  PACKAGE_TRUST_POLICY.json`;
4. canonicalize the selected Release ID, Tag, Version, publication time and both
   exact Asset identities into `release_metadata_sha256`, then require Stage to
   match the value copied from a separately reviewed Check document;
5. require the Trust Policy digest to match a lowercase 64-character value supplied
   from a channel independent of the GitHub Release before downloading the ZIP;
6. stream the ZIP to a private temporary file under the existing 4 GiB package
   limit while checking exact size and GitHub SHA-256;
7. validate every ZIP member and extract into the Package Lifecycle's private
   sibling stage;
8. require the independently supplied Policy Digest to match the embedded
   Release Policy and complete Manifest inventory anchor;
9. run current-revocation Authenticode verification for every required signed file and
   require its pinned leaf certificate SHA-256, X.500 subject, Manifest hash,
   and timestamp condition;
10. require current Package Health to be healthy, installable,
   `release_ready=true`, and exactly the release metadata version.

Only then is the verified package left in the user-selected new directory.
Temporary downloads and an owned incomplete stage are removed after failure.
A destination that already exists, is a symbolic link, or has a symbolic-link
path component is rejected.

GitHub's asset digest authenticates bytes only relative to the returned GitHub
metadata. It is not the publisher signature. The sibling Policy Digest is also
not sufficient alone. Release readiness requires the complete Package Trust
and Authenticode chain above.

## Evidence

`twilight-update-check` schema `1.2` and `twilight-update-stage` schema `1.2` are
registered Evidence Compatibility contracts; stored Check `1.0/1.1` and Stage
`1.0/1.1` remain read-compatible. They preserve:

- running version, selected channel, fixed repository, authenticated-feed state,
  and release;
- exact asset names, URLs, byte counts, and GitHub SHA-256 values;
- one-run approval state without replay authority;
- staged ZIP SHA-256, observed and independently expected Policy Digests,
  destination, and nested Package Health;
- explicit false boundaries for background check, automatic install,
  privilege elevation, application launch, target execution, and credential
  storage.

Evidence validation rejects persisted approvals, inconsistent network/download
claims, missing Release evidence, invalid digests, a non-release-ready staged
package, or any automatic-action claim.

## Release publishing requirement

Trusted staging accepts only `authenticode-release` packages. The default CI
package remains `development-unsigned` and is intentionally ineligible. A
production release process must publish the exact versioned ZIP and sibling
`.zip.trust-policy.sha256` as GitHub Release assets after the protected signing
gate succeeds. GitHub must expose SHA-256 digests for both assets.

Production certificate custody, protected GitHub Release publication, tag
protection, and release approval remain operational trust boundaries outside
the repository.

At a73 the repository is private. Live discovery therefore fails closed before
network access when the current process lacks `TWILIGHT_GITHUB_TOKEN`. Token
provisioning and rotation remain deployment responsibilities; the application
does not prompt for, persist, refresh, or recover credentials.

## Non-claims

Trusted Update does not prove:

- fresh revocation state, because Authenticode verification is cache-only;
- timestamp authority freshness, current operation, or current non-revocation;
- approval of extra or nested signatures; a74 release policy rejects them;
- reproducible EXE/DLL bytes;
- that GitHub, the repository, account, tag, or release workflow is
  uncompromised;
- that a correctly signed package is safe or non-malicious.

Staging is deliberately separate from `package-install`. The user must inspect
the Evidence and explicitly choose any later installation operation.
