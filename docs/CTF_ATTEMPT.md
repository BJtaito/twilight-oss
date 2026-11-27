# CTF Agent Attempt records

TWILIGHT `0.2.0b15` can explicitly export one completed local Copilot attempt.
Nothing is saved during normal Copilot use. The user must press **Agent Attempt
기록 저장** and choose a destination.

## Stored data

An Attempt contains:

- the SHA-256 and character count of the effective question, not its text;
- Agent status, answer, answer SHA-256, model identity and cited addresses;
- at most 16 digest-only Tool Trace entries;
- the reviewable Solver Draft when one was proposed;
- the bounded Solver execution result when the user separately approved it;
- an optional comparison to one user-selected b6 baseline;
- one SHA-256 over the complete Attempt document.

Each Trace entry contains only turn, tool name, status, request/result SHA-256
and normalized read-only flags. Raw tool arguments and raw tool result Evidence
are not duplicated into the record.

## Offline verification

```powershell
TwilightCLI.exe ctf-attempt verify .\twilight-ctf-agent-attempt.json --json
```

Verification recalculates the Attempt and answer/output digests, checks Trace
count and read-only flags, and recomputes an optional regression comparison.
It does not contact Ollama or llama.cpp, call a Twilight analysis tool, rerun a
Solver, execute a target or use network access.

## Regression comparison

The export dialog can label an Attempt as one of the three built-in b6 cases.
`matched_known_baseline` requires a completed Agent answer, a safe Trace, at
least one analysis tool, a proposed Solver Draft, citation of the known case
Evidence, a digest-bound completed Solver result and the exact expected stdout.

The user-selected label is not target attestation. Even a match records
`target_identity_proven=false`, `general_ctf_success_proven=false` and
`candidate_validated_against_target=false`. It is a reproducible known-baseline
measurement, not proof that an arbitrary challenge was solved.

The document SHA-256 detects accidental or unacknowledged modification relative
to the exported bytes; it is not a signature and does not prove who created the
record. A locally fabricated record can calculate its own valid digest.
