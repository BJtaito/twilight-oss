# CTF crackme regression and reproducibility records

TWILIGHT `0.2.0b15` includes three transparent, safe crackme baselines for
checking the complete Solver path:

- a repeating-key XOR comparison;
- an add-then-XOR byte transform;
- printable Z3 BitVector constraints.

Each case binds its C source, bounded static Evidence, reviewable Solver Draft
and expected stdout to SHA-256. The suite digest binds all three cases. These
fixtures measure whether the known baseline remains reproducible; they do not
measure arbitrary-CTF success or model quality.

## Review and run

Describe the full suite without executing anything:

```powershell
TwilightCLI.exe ctf-regression describe --json
```

Review the sources, Evidence, Solver code and returned `suite_digest`, then
approve that exact digest for one run:

```powershell
TwilightCLI.exe ctf-regression run `
  --approve-suite-digest <exact-suite-sha256> `
  --record .\ctf-regression-record.json `
  --json
```

A mismatched digest fails before any Solver process starts and does not create
a record. Existing records are not overwritten unless `--overwrite` is
explicitly supplied. Approval is not saved in the record as reusable authority.

The known Solver Drafts run through the same separate temporary-directory,
allowlisted-import, no-network, no-file, no-shell boundary as a reviewed b5
Draft. The regression command never starts a challenge binary. Expected output
is compared to the transparent source baseline only, so the record does not
claim that a candidate was dynamically accepted by a target.

## Verify a record

```powershell
TwilightCLI.exe ctf-regression verify .\ctf-regression-record.json --json
```

Verification is record-only. It recalculates the whole-record digest and every
case result digest, then checks Source, Evidence, Draft, expected output and
actual output against the current built-in suite. It never reruns a Solver or
target. A source or suite change intentionally invalidates an older baseline
record instead of silently treating it as the current result.

## Non-claims

Passing the suite proves only that these three deterministic transformations
still produce their locked outputs through the restricted runner. It does not
prove a local model discovered the solution, that an unknown crackme is safe,
or that a candidate flag was executed and accepted by a target program.

b7 can compare an explicitly exported Agent Attempt to one selected baseline.
That comparison checks the read-only trace, Evidence citation, Solver binding
and expected output, but intentionally leaves `target_identity_proven=false`.
