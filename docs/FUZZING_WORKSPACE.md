# Fuzzing Job, Corpus, and Crash Workspace

TWILIGHT `0.1.0a64` adds an execution-neutral data model for fuzzing work. It
preserves a Job target snapshot, deduplicated Corpus inputs, externally reported
Crash occurrences, optional engine reports, lifecycle facts, and point-in-time
integrity results.

Creating a Job,
adding Corpus, recording a Crash, changing reported status, listing records, or
verifying files never starts a fuzzer or executes the target. A future or
external executor must use its own explicit execution approval and isolation
boundary.

## Built-in policy input tests

Since `0.2.0b31`, **Fuzzing Workspace → 내장 입력 테스트** runs generated inputs
through Twilight's own Analysis Policy JSON parser. The engine combines boundary
values and type substitutions with generated malformed JSON. Each test compares
the parser's result with the intended behavior. Accepted inputs also check that
exporting the configuration to JSON and reading it back preserves the result.

Run the same checks with `twilight fuzz self-test` (`0` for pass, `2` for a
failed check). The checks are repeatable within a build and take no target,
seed file, or Job. They operate on generated documents in memory and do not
apply analysis options or change workspace records. Executable and remote
targets are outside this engine's scope.

## JSON and CSV sample input tests

In `0.2.0b32`, the same tab accepts local UTF-8 JSON and comma-delimited CSV
samples up to 64 KiB, or runs with a built-in example. JSON whitespace,
indentation and the optional UTF-8 BOM must preserve decoded values. CSV line
ending and BOM changes must preserve the rows and fields, including quoted
commas and newlines. Generated malformed variants must be rejected. An invalid
original is reported separately before the variants are checked.

The JSON profile requires unique keys, finite numbers and at most 32 levels of
nesting. The CSV profile expects consistent column counts. Samples are read only;
the checks use Twilight's built-in document readers and do not run a command or
change a file or Job. Run `twilight fuzz sample-test json [sample.json]` or
`twilight fuzz sample-test csv [sample.csv]` for the same checks in the CLI.

Since `0.2.0b33`, JSON round trips use [simplejson](https://github.com/simplejson/simplejson)
with exact decimal values. A separate reference check detects rounding before the
formatting comparisons. The portable package includes the library's license at
`requirements/licenses/simplejson.txt`.

[Hypothesis](https://github.com/HypothesisWorks/hypothesis) is used in development
and CI to generate decimal values and rectangular CSV tables. The checks compare
the values to an independent reference and exercise Unicode, quoted separators
and embedded newlines. Install `requirements/input-tests.lock` and run
`python -m unittest discover -s tests/input_checks -v` to run these checks locally.

`0.2.0b34` also provides **SecLists 예제**, derived from nine table element
names in the pinned [SecLists HTML tag list](https://github.com/danielmiessler/SecLists/blob/64e7d0b910015fa4e8dffa9fed7aba7d73e4673d/Miscellaneous/Web/html-tags.txt).
The names are plain string values in a JSON array or a one-column CSV table.
Use `twilight fuzz sample-test json --example seclists-html-table` or choose
`csv`. The example is available offline and does not create or change a Job.
The original license is included at `requirements/licenses/seclists.txt`.

`0.2.0b35` adds two sample types. `jsonl` reads one JSON value per physical line
and checks that record order is preserved across line ending changes. Blank or
invalid records are reported with their line number. `tsv` uses tabs as field
separators and checks that quotes, embedded tabs and newlines are preserved.
Both support the same SecLists example and 64 KiB UTF-8 sample limit. Use
`twilight fuzz sample-test jsonl [sample.jsonl]` or `twilight fuzz sample-test tsv [sample.tsv]`.

## PE files and Twilight's PE reader

`0.2.0b36` adds `PE 헤더 (내장 샘플)` to the input tests. Run
`twilight fuzz pe-self-test` to check the same data-only PE32 and PE32+
headers and truncated inputs. These fixed samples are created in memory.

To inspect an existing EXE or DLL in read-only mode, open `리버싱 → PE 구조 검사`
or run `twilight pe-check <file> --json`. The readers compare COFF, optional
header and section fields from one local snapshot (up to 64 MiB). The report
contains its SHA-256, each parser's result, and both values for every field
read. Agreement returns exit code `0`; an incomplete comparison, a difference,
or a rejected input returns `2`. This comparison does not execute the file or
determine whether it is safe or loadable.

## Workspace layout

Each Job is an independently movable directory under `fuzzing/<job-id>/`:

- `job.json` stores Job configuration and reported lifecycle;
- `target/source.<suffix>` stores the verified target snapshot;
- `corpus/entries/<input-sha256>.json` stores Corpus metadata;
- `corpus/objects/<input-sha256>.bin` stores deduplicated Corpus bytes;
- `crashes/<crash-id>/crash.json` stores one reported occurrence;
- `crashes/<crash-id>/input.bin` stores that occurrence's input;
- `crashes/<crash-id>/engine-report.bin` optionally stores opaque engine output.

All JSON references use paths relative to the Workspace. Source absolute paths,
execution approvals, environment variables, credentials, and shell commands are
not copied into the documents.

`job.json` and the per-entry/per-crash JSON are authoritative metadata. Stored
target, Corpus, Crash input, and engine-report bytes are authoritative for that
Job snapshot. `workspace.sqlite3` remains only a rebuildable search catalog.

## Job model

Job creation:

- requires a regular, non-symbolic-link local target;
- streams and hashes the target into a new temporary Job directory;
- compares the opened file identity, size, and modification time before and
  after the copy;
- atomically publishes the complete Job directory;
- stores engine and harness-profile identifiers, bounded limits, target
  identity, and the initial `configured` lifecycle event;
- stores no approval and starts no process.

Supported reported lifecycle transitions are:

| Current state | Allowed next states |
| --- | --- |
| `configured` | `running`, `cancelled` |
| `running` | `paused`, `completed`, `failed`, `cancelled` |
| `paused` | `running`, `completed`, `failed`, `cancelled` |
| `completed`, `failed`, `cancelled` | none |

These are facts supplied by an operator or external adapter. A `running` status
does not prove that TWILIGHT launched or observed a process. Terminal Jobs cannot
be restarted by editing the lifecycle through the supported API.

## Corpus model

Corpus inputs are streamed into `corpus/objects` and named by SHA-256. Adding the
same bytes again returns the existing entry rather than creating a second
object. Entry JSON preserves the original file name, origin label, byte count,
SHA-256, relative object path, and creation time.

The default per-input limit is 16 MiB and the Job limit is at most 10,000 Corpus
entries. A Job may choose bounds within the hard 64 MiB-per-input and
10,000-entry limits. Inputs are untrusted and are never parsed or executed by
the Corpus operation.

## Crash model

Every external Crash report receives a distinct UUID and preserves its own exact
input bytes. An optional engine report is copied as opaque, untrusted bytes with
a 16 MiB limit.

TWILIGHT calculates a bucket ID from canonical JSON containing:

- the declared engine;
- reported Crash type;
- reported signature;
- optional fault address;
- optional stack hash.

The bucket groups matching reported facts for navigation. It is not identity
proof, exploitability analysis, Crash reproduction, root-cause confirmation, or
vulnerability confirmation. Occurrence numbers are Workspace navigation hints,
not a globally ordered event sequence.

## Classify existing reports

Since `0.2.0b39`, `Fuzzing Workspace → 리포트 분류` can read existing
AddressSanitizer, UndefinedBehaviorSanitizer, LeakSanitizer and libFuzzer text
reports without a Job. Select up to 32 local files of at most 1 MiB each.
Use one report per file. UTF-16 with a byte order mark is decoded strictly;
other reports are read as UTF-8 with replacement for undecodable bytes, so
paths recorded in a local code page do not reject the entire report. Text
containing NUL is rejected. Unreadable or unrecognized files remain visible.

The groups use the reported type and the first three user stack frames after
skipping sanitizer, fuzzer, and abort runtime functions. Source filenames and
line numbers are used when present, without absolute paths. Access direction
is used when present. Without user symbols, only identical decoded text groups
together. The GUI and CLI show each group's representative file and its frames.
A suggested CWE and a shared group are clues for review.
The CLI's `report-triage` command returns `2` if any file cannot be classified
and keeps the results for the files it could read.

Under `파일별 결과`, select a recognized report and a Job, then choose
`선택 리포트를 Job에 기록…` and select the existing input file for that
record. The stored report is the same byte snapshot used for classification.
On the CLI, for an existing `crash-record` input path, `--report` can fill
either omitted classification field. Explicit `--crash-type` and `--signature`
still take precedence and let you attach opaque reports up to 16 MiB.

## CLI

```powershell
# Configure a Job and snapshot the target without executing it
twilight fuzz job-create .\workspaces .\parser.exe `
  --engine libfuzzer --harness-profile parser-v1 --json

# Add and SHA-256-deduplicate one seed
twilight fuzz corpus-add .\workspaces <job-id> .\seed.bin --origin regression

# Record facts and input emitted by an external approved executor
twilight fuzz crash-record .\workspaces <job-id> .\crash.bin `
  --crash-type heap-buffer-overflow `
  --signature parser.cc:42 `
  --stack-hash <lowercase-hex> `
  --report .\asan.log --json

# Classify existing reports, or use a report to fill the metadata of a record
twilight fuzz report-triage .\first.log .\second.log --json
twilight fuzz crash-record .\workspaces <job-id> .\recorded-input.bin --report .\first.log --json

# Record external lifecycle state; no process is started
twilight fuzz job-transition .\workspaces <job-id> running `
  --reason "isolated adapter reported start"

twilight fuzz job-list .\workspaces --json
twilight fuzz corpus-list .\workspaces <job-id> --json
twilight fuzz crash-list .\workspaces <job-id> --json

# Rehash every stored target, Corpus, Crash input, and engine report
twilight fuzz verify .\workspaces <job-id> `
  --json-report .\workspaces\exports\fuzz-verification.json --json
```

Verification is read-only. `healthy=true` means the referenced bytes match their
recorded size and SHA-256 at that moment. It does not establish origin,
authenticity, continuous custody, process behavior, safety, or vulnerability.

## Windows GUI

`Fuzzing Workspace` provides:

- an eight-column Job list with status, engine, target, Corpus and Crash counts;
- separate Corpus and externally reported Crash tables;
- Job creation from the current local target;
- Corpus addition and Crash recording;
- external lifecycle transition recording;
- point-in-time integrity verification.

External Job records do not restore an execution approval, launch a target,
reproduce a Crash, or mark a Crash as a confirmed vulnerability.

## Bounds and external trust

- Job metadata: 4 MiB per JSON document.
- Target snapshot: 512 MiB.
- Corpus input: 16 MiB by default, 64 MiB hard maximum.
- Engine report: 16 MiB.
- Corpus entries and Crash records: 10,000 each per Job.
- Job lifecycle: 1,000 events.
- List and verification scans: bounded record counts.
- Symbolic links are rejected or reported invalid.

An external engine, harness, adapter, sanitizer report, signature, fault address,
stack trace, and status remain external trust boundaries. A malicious process
can fabricate all of them. TWILIGHT preserves the declared facts and hashes but
does not elevate them into confirmed security conclusions.
