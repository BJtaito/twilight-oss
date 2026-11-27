# TWILIGHT Evidence contracts

`evidence-contracts.json` is the external compatibility manifest for persisted
TWILIGHT JSON documents. The runtime copy lives in
`twilight.evidence_schema.schema_manifest()` and the test suite requires both
representations to remain byte-semantically equivalent.

Compatibility is deliberately conservative:

- unknown document types and unknown future versions are rejected;
- supported older Integrated Analysis versions remain read-only compatible;
- unknown fields are preserved by callers;
- no automatic migration or source rewrite is performed;
- structural compatibility does not prove authenticity, safety, provenance,
  malware status, or chain of custody.

The contract also recognizes the Windows Package Manifest and Package Health
Report. Structural compatibility for those JSON files does not replace the
dedicated package inventory verifier or provide code-signing authenticity.

The Analysis Policy contract stores bounded requested capabilities and limits.
It rejects persisted risk approvals; a policy or prior run can never authorize
network access, private targets, active plugins, dynamic execution, or the
Sysmon EULA for a later run. WSL2, Docker, and VM executor approval is also
fresh per run and is never restored from a policy.

Workspace Retention Plan and Result contracts preserve a bounded cleanup
preview, its digest, per-candidate race guards, and the apply outcome. Schema
compatibility does not authorize cleanup: every apply operation still requires
fresh approval and revalidates candidates against the selected workspace.

Workspace SQLite Index Status and List contracts describe a derived catalog
and bounded metadata query. They do not make SQLite authoritative Evidence,
repair a changed source, or prove source authenticity. JSON, logs, captures,
case files, reports, and exports remain the authoritative artifacts.

Fuzzing Job, Corpus Entry, Crash, Integrity Verification, and Record List
contracts preserve execution-neutral facts and stored-byte identities. A
reported status or Crash does not prove that TWILIGHT executed a target,
reproduced a Crash, or confirmed a vulnerability. Execution approvals are never
stored in these documents.

VM Agent Profile, Request, Adapter Attestation, Session Manifest, and ETW Result
contracts preserve measured configuration, immutable-request identity, and the
raw-event digest boundary. Structural compatibility does not prove the
hypervisor, snapshot, adapter, Guest Agent, or observed target behavior.

Dynamic Anti-Debug Request, Observer Attestation, and Result contracts preserve
the separately approved guest-observer scope, bounded raw JSONL identity, and
same-family static/runtime correlation. They do not prove debugger detection,
evasion success, malicious intent, or an unperturbed execution.

Use `twilight schema-check FILE.json --json` to inspect a document.
