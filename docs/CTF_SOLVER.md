# CTF Solver Draft and approved execution

TWILIGHT `0.2.0b25` lets the local CTF Copilot propose one evidence-backed
Python or Z3 Solver Draft. A model response never executes code by itself.

## Draft boundary

`propose_solver_draft` accepts one Python draft, an explanation, at least one
hexadecimal Evidence address and an explicit Z3 dependency flag. TWILIGHT:

- parses the code as Python before accepting it;
- permits only a small standard-library allowlist and the bundled `z3` module;
- rejects file, network, process, dynamic-code and private-introspection APIs;
- binds the full normalized draft to a SHA-256 digest;
- stores no more than one proposal per Copilot question;
- returns the proposal as review-only and does not modify analysis Evidence.

The CTF Workspace displays the entire immutable code draft, explanation,
Evidence addresses and digest. Opening a new analysis or asking a new question
discards the prior draft and any approval.

## One-time approval

The Run button remains disabled until the user checks that the displayed code
and SHA-256 were reviewed for this run. The approval is consumed immediately
when execution starts and is never stored or restored.

The equivalent CLI flow is:

```powershell
TwilightCLI.exe ctf-solver inspect solver-draft.json --json
TwilightCLI.exe ctf-solver execute solver-draft.json `
  --approve-digest <exact-draft-sha256> --timeout 10 --json
```

A digest mismatch fails before a process is started. The child also rebuilds the
normalized draft and verifies its content digest immediately before execution;
a caller cannot approve an old digest and replace the in-memory code.

## Restricted runner

Approved code runs in a separate `TwilightCLI` process with:

- a new temporary working directory;
- stdin disabled and no shell;
- an allowlisted environment without proxy variables;
- restricted builtins and allowlisted root-module imports;
- read-only module proxies that reject private names, module walks and blocked APIs;
- no string Formatter/format-map object traversal or low-level Z3/file-loader APIs;
- no exposed filesystem, network or process API;
- 128 KiB stdout/stderr limits;
- a 10-second GUI wall-clock limit, configurable from 1–30 seconds in CLI;
- a 512 MiB process-memory target and CPU limit where the OS permits it.

The parent terminates a timed-out runner. The result records which OS resource
limits were enforced; the static API boundary remains active even when a host
job or resource limit cannot be installed.

## Non-claims

These Python checks are defense in depth, not a kernel-enforced security
sandbox. The subprocess and resource limits do not remove the user's OS file or
network permissions, and the tool does not claim containment of every Python or
native-extension exploit. Never run unreviewed hostile code on that basis.
The separate Windows Sandbox/VM analysis modes remain the boundary for executing
untrusted binaries.

The restricted Python surface is intended for arithmetic, decoding and Z3
constraint solving. It is not a general Python environment, does not execute
the challenge binary, does not read arbitrary files, does not prove that a
candidate flag is correct and does not replace manual review.

The b6 built-in regression suite uses this same runner and approval boundary.
Its reproducibility record is documented in `CTF_REGRESSION.md`.
