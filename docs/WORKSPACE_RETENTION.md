# Workspace Retention and safe cleanup

TWILIGHT `0.1.0a56` adds bounded retention planning for analysis workspaces.
Its purpose is to prevent temporary files, terminal history, plugin outputs,
and disposable dynamic sessions from growing forever without turning cleanup
into an automatic or implicit destructive action.

## Two-document contract

The workflow deliberately separates preview from mutation.

1. A `twilight-workspace-retention-plan` is generated read-only.
2. The investigator reviews or exports that exact plan.
3. Applying the plan requires fresh `--approve-cleanup` or GUI confirmation.
4. Every candidate is re-scanned immediately before removal.
5. A `twilight-workspace-retention-result` records removed, changed, missing,
   and blocked candidates.

The Plan Digest covers the complete preview except its own digest field. The
Workspace Fingerprint binds a plan to the normalized local workspace path
without publishing that path in the portable JSON.

## Default candidate policy

The built-in GUI policy and CLI defaults consider:

- incomplete `.tmp`, `.partial`, or `.incomplete` History files older than
  24 hours;
- failed or cancelled History JSON older than 30 days;
- top-level Plugin run directories older than 30 days;
- top-level Dynamic session directories older than 30 days.

Age uses the newest observed modification time for a candidate directory.
Directory traversal is capped at 10,000 entries per candidate and 100,000
entries per plan. A plan contains at most 1,000 candidates by default and
never more than 5,000.

## Protected data

The planner never proposes the following:

- `fuzzing`, `cases`, `reports`, or `exports`;
- completed, invalid, or unrecognized History;
- `workspace.json`;
- `workspace.sqlite3` and its root-level atomic rebuild temporary files;
- paths outside `history`, `runs`, or `dynamic`;
- nested paths that do not match the known workspace layout;
- symbolic links, Windows Reparse points, sockets, devices, or other special
  files;
- paths that exceed the inspection limits.

Neither preview nor validation executes a target, Plugin, log, or JSON external
reference. They do not use the network or widen analysis approvals.

## Change protection

Regular file candidates use SHA-256 plus size, modification time, and type.
Directory candidates use a deterministic inventory of relative names, entry
types, sizes, and modification times. Before deletion TWILIGHT recalculates the
same snapshot. A missing candidate is recorded as `missing`; a different
snapshot is recorded as `changed`; a linked, special, or unreadable candidate
is `blocked`. None of those states is removed.

Directory inventory digests avoid reading potentially very large plugin and
telemetry outputs solely to prepare cleanup. They are race guards, not
cryptographic content-integrity, authenticity, evidence-disposition authority,
or chain-of-custody proof.

## CLI

```powershell
twilight workspace-retention plan .\workspaces `
  --json-report .\workspaces\exports\twilight-workspace-retention-plan.json

twilight workspace-retention apply .\workspaces `
  .\workspaces\exports\twilight-workspace-retention-plan.json `
  --approve-cleanup `
  --json-report .\workspaces\exports\twilight-workspace-retention-result.json
```

The age thresholds and candidate cap can be reduced or increased within
bounded ranges:

```powershell
twilight workspace-retention plan .\workspaces `
  --temporary-hours 48 --terminal-days 60 `
  --run-days 45 --dynamic-days 45 --max-candidates 500
```

Without `--approve-cleanup`, `apply` returns the blocked exit code and does not
load the approval from the Plan. A Plan never stores reusable deletion
authority.

## GUI

Open `실행 상태 → Workspace Retention` and select `정리 후보 미리보기`.
The table shows category, relative path, age, bytes, entry count, Snapshot
Digest, and reason. Exporting the Plan does not enable future cleanup by
itself. `검토한 후보 정리` presents a new confirmation for the current run,
then writes a protected Result JSON under `exports`.
