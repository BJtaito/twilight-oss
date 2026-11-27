# Workspace SQLite Catalog

TWILIGHT `0.1.0a63` introduced `workspace.sqlite3` as a local, rebuildable
catalog. `0.1.0a64` upgrades the catalog to schema 2 for Fuzzing Job, Corpus,
and Crash metadata.

## Authority boundary

SQLite is not the Evidence store. The authoritative artifacts remain:

- `history/*.json`;
- `runs/*/run.json`, stdout, stderr, parser outputs and generated artifacts;
- `dynamic/*/session.json` and collected Sandbox output;
- `fuzzing/*/job.json`, Corpus entry JSON, Crash JSON and their stored bytes;
- `cases/*.json`;
- files under `reports/` and `exports/`.

The catalog stores only a record kind, relative source path, bounded display
metadata, source byte count, source modification time and source SHA-256. It
does not copy analysis Evidence, capture payloads, log bodies, report bodies,
credentials or approval values into SQLite. Deleting or rebuilding the catalog
does not delete or rewrite any authoritative artifact.

The database improves navigation and bounded metadata queries. A healthy or
fresh catalog does not prove that a source is safe, authentic, malicious, or
continuously preserved.

## Database contract

The current database uses:

- file name `workspace.sqlite3`;
- SQLite `application_id=0x54574c54`;
- `user_version=2`;
- `PRAGMA quick_check`;
- one `records` table and one internal `metadata` table;
- relative POSIX-style paths, so a complete workspace can be moved;
- a canonical SHA-256 over all catalog rows;
- `DELETE` journaling and `FULL` synchronous writes;
- mode `0600` on POSIX when the filesystem permits it.

The schema indexes `history`, `run`, `dynamic`, `fuzz-job`, `fuzz-corpus`,
`fuzz-crash`, `case`, `report`, and `export` records. Invalid bounded JSON is
represented as an `invalid` record so the UI does not silently hide it.

Schema 1 remains readable. It is reported healthy but stale with an explicit
upgrade message. A normal atomic rebuild upgrades that known TWILIGHT catalog
to schema 2; this is not treated as replacing an unrelated or damaged database.

## Atomic rebuild

`workspace-index rebuild` scans regular, non-symbolic-link source files with a
default limit of 10,000 records. It builds a new database under an unpredictable
temporary name, commits and closes it, then atomically replaces the previous
catalog. If scanning, hashing, schema creation or the record limit fails, the
previous database remains in place and temporary files are removed.

Automatic rebuild refuses to replace an existing `workspace.sqlite3` whose
application identity, schema, or integrity check is invalid. Move that file
aside for inspection, or explicitly approve replacement with
`--replace-invalid-index`. The Windows GUI shows a separate confirmation dialog;
background rebuilds never approve this replacement.

The scanner does not execute a source file, follow an artifact symbolic link,
open a URL, or import external content. JSON metadata is limited to 64 MiB per
record and each copied display field is limited to 2,048 characters. Report and
export files are streamed only to calculate SHA-256. Inspection also rejects a
catalog above 100,000 rows or 512 MiB rather than loading it as trusted state.

```powershell
twilight workspace-index rebuild .\workspaces
twilight workspace-index list .\workspaces --kind history --kind case
```

## Freshness and verification

A normal status check validates the SQLite identity, schema, `quick_check`,
row count, catalog digest, source existence, source byte count and modification
time. It does not rehash unchanged sources.

`--verify-sources` additionally streams every indexed source and compares its
current SHA-256. A changed or missing source marks the catalog stale but does
not alter either the source or the database.

```powershell
twilight workspace-index status .\workspaces --verify-sources --json
```

Rebuild only after reviewing changed or missing source records. Rebuild records
the current state; it is not an Evidence repair or integrity restoration action.

## Windows GUI

`Workspace Home` shows:

- filesystem counts for analysis history, plugin runs, dynamic sessions, cases
  Fuzz Jobs, cases and reports;
- database health, record count and last rebuild time;
- a unified record table with kind, time, status, title, target, relative path
  and source SHA-256;
- explicit rebuild and full source-verification actions.

Double-clicking a catalog row opens the referenced local artifact. Relative
paths are resolved inside the selected workspace before opening. Analysis
completion, terminal history recording, case updates, and report/export writes
performed by the GUI trigger a catalog rebuild. Fuzz Job, Corpus, Crash, and
lifecycle writes do the same. A catalog failure is reported but does not turn a
successfully written authoritative artifact into a failed operation.

## Limits

- SQLite row metadata is not a replacement for the original JSON schema.
- Source SHA-256 comparison is point-in-time verification, not custody proof.
- File modification time is used only for the quick freshness check.
- The catalog does not index arbitrary files outside the seven workspace areas.
- Symbolic links, reparse-point guarantees outside Python's visible file model,
  concurrent external rewrites and filesystem failures remain external
  boundaries.
