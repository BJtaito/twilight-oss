# Ghidra Headless E2E compatibility gate

TWILIGHT `0.2.0b26` expands the real compatibility gate for the schema 2.0 Ghidra
exporter. Unit tests still check command construction and bounded parsing, while
this gate also compiles and executes the Java exporter inside an installed
Ghidra Headless runtime.

## Reviewed baseline

- Release: `Ghidra_12.0.4_build`
- Archive: `ghidra_12.0.4_PUBLIC_20260303.zip`
- SHA-256: `c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120`
- Java runtime: Temurin 21

The workflow downloads only the fixed official release URL and verifies the
archive digest on every run, including cache hits. Updating the version, URL or
digest is an explicit reviewed source change.

## Safe fixture flow

The three C sources under `tests/fixtures/ctf` are the same transparent sources
used by the digest-bound Solver regression suite. CI compiles each source twice:
GCC produces an ELF x86-64 target and MinGW-w64 produces a Windows PE32+ x86-64
target. Both builds keep symbols and frame information, then invoke
`analyzeHeadless` through TWILIGHT's normal `run_ghidra_decompilation` path.

The target binaries are never launched. Ghidra imports and statically parses
them in disposable projects. The validation requires both `main` and `check` to
decompile and checks:

- instruction addresses, sizes and exact byte-string lengths;
- references plus a `main` to `check` call edge;
- P-code operations and address-mapped decompiler tokens;
- function-local SSA value identities, defining operations and value widths;
- unambiguous def-use edges and typed branch constraints in the required functions;
- bounded constant/unknown value records with exact integer encodings;
- parameters, locals and stack-frame metadata;
- the Loader's executable format, language ID, compiler-spec ID, Image Base and
  program address range;
- per-function and total exporter budgets;
- the expected exporter schema and Ghidra version.

An unrelated helper or external thunk may fail to decompile without hiding a
passing required-function check. Truncation of the function set or either
required function's rich evidence fails the gate.

## Records and boundaries

`scripts/run_ghidra_e2e.py run` writes one suite record containing six case
records: three ELF and three Windows PE targets. Each case binds the source
SHA-256, compiled-target SHA-256, official
Ghidra archive SHA-256 and a digest of the observed static evidence. Records do
not embed target bytes or decompiler code.

Record schema `1.3` adds a bounded literal-only constant/unknown summary and
checks its counts, value encodings and no-memory boundary. A constant result
does not establish path feasibility. Schema `1.2` records remain readable
without claiming the new constant-evidence checks.

Schema `1.2` added `data_flow` counts for the required functions, including
SSA values, def-use edges, typed branches and reused storage locations. Missing
SSA identities, mismatched defining operations or ambiguous definitions fail the
gate. Schema `1.1` records from b23 remain readable without claiming SSA evidence
verification. No record version proves equivalence to the original source.

Each PE case also creates a deterministic VM Agent contract replay. The replay
uses the real PE Image Base and the real `main`/`check` RVAs exported by Ghidra,
rebases them onto a fixed ASLR runtime module base, and verifies that Runtime
Overlay returns to the matching static functions. The telemetry is explicitly
marked `capture_mode=replay`: it validates address translation but contributes
zero to `executed_function_count`, does not claim a live VM collection, and does
not launch the PE target.

`scripts/run_ghidra_e2e.py verify` checks the saved digests and built-in case
definitions without starting Ghidra, a compiler, a Solver or a target. These
records provide tamper-evident reproducibility inside the reviewed test channel;
they are not digital signatures and do not prove source-level semantic recovery.
