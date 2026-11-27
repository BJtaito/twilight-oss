# Analysis Policy and reproducible run configuration

TWILIGHT separates reusable analysis configuration from per-run
authorization.

## Built-in policies

| Selector | Target | Requested capability |
|---|---|---|
| `safe-static` | Any | Built-in quick triage only |
| `deep-static` | File | Recommended read-only plugins and Ghidra |
| `web-mapping` | URL | Bounded same-origin mapping |
| `offline-pcap` | File | Offline capture triage and recommended readers |
| `sandbox-observe` | File | Network-disabled Windows Sandbox request |

A policy contains option values, limits, target applicability, and optional
plugin IDs. It cannot contain authorization values.

## Two digests

`policy_digest` identifies the canonical policy name, description, targets, and
policy options. `run_configuration_digest` additionally covers the effective
options after explicit user adjustments and the authorization state observed
for that one run. Changing a per-run approval therefore changes only the Run
Configuration Digest.

Both digests are SHA-256 identifiers of canonical JSON. They establish which
configuration was recorded; they do not prove that a target is safe, analysis
is complete, external tools are deterministic, or the operator was authorized.

## Approval boundary

These values are excluded from policy documents:

- Network access
- Private or local web target access
- Active or otherwise risky plugin execution
- WSL2, Docker, or VM plugin executor launch
- Offline Authenticode trust-store query
- Windows Sandbox execution
- VM Agent ETW execution and Profile path
- Dynamic Anti-Debug Guest Observer execution
- Sysmon EULA acceptance

Applying any built-in or local policy clears those approvals. Reusing a policy
or consulting an earlier run requires fresh confirmation for every applicable
approval. TWILIGHT does not provide an automatic replay button that restores
them.

## CLI

```powershell
twilight policy list
twilight policy show deep-static
twilight policy export safe-static .\policies\safe-static.json
twilight policy validate .\policies\safe-static.json
twilight analyze .\sample.exe --policy deep-static --json
```

An explicit CLI option may adjust the effective configuration after a policy is
loaded. Authorization flags remain separate and apply to that process only.

Local policy loading accepts one regular UTF-8 JSON file up to 1 MiB. Symbolic
links, unsupported schema versions, unknown options, invalid bounds, stored
approval fields, and digest mismatches are rejected. Validation does not follow
external references, execute targets or plugins, or use the network.
