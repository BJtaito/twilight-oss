# CTF Workspace

TWILIGHT `0.2.0b30` carries forward the beta line's address-oriented reverse
workspace.  The workspace is a presentation and navigation layer over bounded
static evidence; it does not invent missing instructions, XREFs or function
boundaries.

## Unified explorer

The workspace keeps Functions/Strings/Imports on the left. The default
pseudocode view uses the right pane. Choose split view to show Assembly and the
other context tabs underneath, or choose Assembly / tools to give those tabs the
right pane. F5 returns to pseudocode without starting an analysis.
Function columns with lower
immediate value are hidden by default so Function, Address and Score remain
readable on ordinary laptop displays. The explorer no longer has a 370px
maximum width. The user may resize every divider or restore the recommended
ratio, but the code pane is never allowed to collapse to zero width. The non-focus
sidebar widths are stored as normalized ratios rather than windowed-mode pixels and
are reapplied after maximize, restore and tool-page navigation settles in the Qt event
loop.

The left explorer keeps Functions, Strings/Exports and Imports together under
one search field.  A double-click enters the same location resolver from every
surface:

1. direct code addresses select the containing function;
2. strings with a mapped XREF select the highest-priority referencing function,
   including references inside the string. The strings list and its search stay
   visible, and the selected string appears above the referenced line. Use the
   XREF and raw bytes buttons to open the corresponding context tabs;
   when there is no mapped XREF, the workspace opens the file byte location;
3. all incoming references remain visible when a symbol has multiple XREFs.
   Double-click a string XREF to open that function's exact reference, with
   the string selection and filter intact;
4. the selected instruction is highlighted in orange in function Assembly and
   the address-ordered `전체 코드 / Bytes` table. Pseudocode highlights the line
   only if the rendered statement is bound to the address;
5. Ghidra C, or the explicitly labelled static approximation, remains visible
   beside Assembly;
6. `Alt+Left` and `Alt+Right` replay navigation history, including the selected
   string's reference. `Esc` goes back from pseudocode. Returning from a string
   that opened only in Hex/Data restores the previous code view.

In Strings / Exports and Symbols, select rows with Ctrl or Shift, then use
`Ctrl+C` to copy the Name / Value column one value per line. Filtered-out rows
stay out of the clipboard. Underlined direct calls in pseudocode open the known
callee; Back returns to the call site and restores the originating string's
context when available. Indirect, unmatched and ambiguous calls do not receive
links.

The linear table preserves the bounded decoder's global address order across
function boundaries and exposes each instruction's original Bytes. It is a
presentation index capped at 15,000 rows and does not decode additional bytes
or change function evidence.

The priority order uses existing Review Queue evidence and is deterministic. It
is an investigation order, not a correctness or exploitability verdict.

## Multi-hop call paths

b25 adds a target-address field and a bounded shortest-path search below the
direct Caller/Callee table. It preserves representative call sites, labels
indirect or address-less links, distinguishes incomplete negatives and lets each
hop navigate through the existing address resolver. Details and status contracts
are in [CALL_PATHS.md](CALL_PATHS.md). Static call paths do not prove execution or
argument/return data flow.

## Rich static context

b21 joins Ghidra schema 2.0 evidence to the same function model. A Ghidra-only
function can supply its bounded instruction bytes and flows even when Capstone
did not cover that range. Caller/Callee edges retain available call sites;
parameters, locals and the stack frame remain labelled as decompiler-derived.
P-code def/use slices and branch expressions are bounded review candidates, not
proofs of values, path feasibility or runtime reachability. Selecting a mapped C
line or Assembly instruction synchronizes the other view and refreshes Data Flow
and Hex context for that address. C line navigation checks the displayed source
against the exported markup and prefers matching token addresses over line-wide
endpoints. If no line matches, the UI keeps the function open and identifies the
missing line evidence. Use Ghidra C settings and enable actual decompilation on
the next analysis if only the instruction-derived approximation is available.

The Hex/Data view reads the original file without executing it and maps PE VA,
RVA and file offsets through validated section bounds. Prefixes `va:`, `rva:`,
and `file:` select the address kind explicitly. File-backed strings open at
their recorded file offset. Stack / Variables describes the decompiler's
frame layout and does not contain live stack bytes. Runtime Overlay only maps
an event when the Guest result contains a matching API name/Import XREF or an
actual address inside a static function; an API-name correlation alone does not
prove that call site ran. Binary Diff compares bounded normalized function
fingerprints and structure between a selected prior analysis JSON and the current
result. Obfuscation, inlining and function splitting can still produce false
Added/Removed or changed matches.

## Real Ghidra compatibility gate

b22 compiles the three transparent built-in crackme sources and imports the
resulting ELF files into the reviewed Ghidra 12.0.4 Headless distribution. The
workflow verifies the official archive SHA-256 before extraction, then requires
schema 2.0 instruction bytes, P-code, address-mapped C tokens, parameters, stack
frames and the `main` to `check` call edge. The fixtures are never executed.

Each run emits a small digest-bound suite record. It binds the exact source,
compiled binary, Ghidra archive and exported evidence while excluding target
bytes and decompiler code. A saved record can be integrity-checked without
launching Ghidra or rerunning a target. This is a compatibility and regression
gate, not proof that Ghidra recovered the original source semantics.

## Function aliases and highlighter markers

F2 or the Function context menu assigns a presentation-only alias. The alias is
shown in the Function explorer, pseudocode presentation, Assembly call targets,
XREF symbols and the shared location label; the original analyzer name remains
available in the tooltip and immutable Evidence is not rewritten.

The Function, pseudocode and Assembly context menus offer yellow, green, cyan
and pink highlighter markers. Aliases and markers are keyed by the analyzed
file's existing SHA-256 and stored atomically under
`annotations/<file-sha256>.json` inside the selected Workspace. The annotation
document contains no target path or target bytes, has bounded validated fields,
and is never supplied as analyzer or Copilot Evidence.

## Export and string XREF precision

In b9 an XREF to an unambiguous byte inside an extracted ASCII or UTF-16LE
string retains the original symbol address, byte offset and encoding. UTF-16LE
interior references must be aligned to a two-byte code unit. Overlapping string
ranges and misaligned addresses remain unresolved instead of selecting a
plausible-looking symbol. Export XREF rows preserve the exported address and a
bounded forwarder name when present.

The flat XREF index shows the offset beside the symbol and keeps the base and
encoding in its tooltip. Target navigation still uses the observed referenced
address and resolves back to the referencing instruction. These fields describe
static evidence only; they do not prove that the reference executes at runtime.

## Review Queue 2.0

b10 correlates each meaningful string insight with the XREF's preserved symbol
base rather than requiring the observed target to equal the first string byte.
Each row keeps Source, observed Target, symbol base, byte offset, encoding,
Function and Basic Block. Explicit function ends and half-open Block ranges
prevent an address in a decoded gap from being assigned to the preceding
function.

The GUI Reference column presents the observed target and base/offset/encoding.
Double-clicking Source-oriented columns opens the referencing instruction;
double-clicking Reference resolves the target back through incoming XREFs. A
summary shows visible/loaded rows and visible high/medium/low counts after text,
risk and category filters. Score remains an investigation-order hint, not a
maliciousness, exploitability, CVSS or runtime-reachability verdict.

## Interactive CFG handoff

The `Code Flow → Graph` view joins the selected function's bounded CFG with the
same static Function, String, Import and Export XREF index used here. Each block
shows its incoming/outgoing count and XREF kinds. Double-clicking a block, or
choosing an XREF Source/Target in the side panel, enters this workspace through
the same `CtfNavigationIndex` resolver.

Navigation is bidirectional. Opening a location from Strings/Exports, the flat
XREF index, Assembly, Review Queue or a Copilot citation selects the matching
function and instruction-backed block in the CFG. The graph accepts only the
internal `twilight://cfg/address/...` scheme; all other navigation is rejected.
This synchronizes presentation state and does not change stored CFG/XREF
Evidence or prove runtime reachability.

## Decompiler boundary

The header always shows whether actual Ghidra output exists.  If no Ghidra
function was produced, the workspace labels the text as a TWILIGHT static
approximation.  Ghidra output can also recover incorrect types, variables or
control flow, so Assembly remains visible for verification in both modes.

## Copilot handoff

`CtfNavigationIndex` is the first local CTF Copilot boundary. It resolves an
evidence address to a function, instruction and incoming-reference set without
depending on Qt. `b2` exposes that contract through bounded read-only tools and
`b3` lets a loopback-only model call them. The `b4` panel runs each question in
a background Qt worker and routes answer citations back through this same
resolver. In b5, Copilot may separately propose a review-only Solver Draft.
The navigation resolver remains read-only, and the draft cannot run without an
exact digest-bound one-time approval.
