# P-code data flow and branch expressions

## Literal-only integer values in b26

The Data Flow table adds **Constant** and status columns. A known value shows
its exact bit pattern and width; the tooltip contains signed and unsigned
decimal strings. Unknown values keep an explicit reason. The calculation uses
validated function-local definitions and literal-only integer expressions.

Supported operations include fixed-width arithmetic and comparisons, logical
and arithmetic shifts, sign/zero extension, byte concatenation/extraction,
carry/signed-overflow flags, canonical booleans, population count and leading-zero
count. Width/arity mismatches, divide-by-zero and signed division overflow remain
unknown. Values are bounded to 512 bits, 64 expression visits and depth 8.

Function inputs, memory reads, calls, pointer effects, phi values and cycles are
not guessed. Expansion limits propagate as truncation; unknown is never zero.
No solver or target is launched, and no memory bytes are read by the evaluator.

The branch table adds a local constant-condition result for valid 8-bit
CBRANCH conditions. This is a calculation of the condition if evaluated, not
proof that a branch is reachable or executed. The same fields are exposed by
the read-only Copilot tools. Existing analysis documents remain readable.

Operation sizes and integer semantics follow the official
[Ghidra P-Code Operation Reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html).
Regression checks also compare arithmetic, shifts, comparisons and overflow
flags against an independent Z3 bit-vector oracle.

## Definition and expression evidence

TWILIGHT b24 preserves Ghidra's function-local `VarnodeAST.getUniqueId()` value
identity as `ssa:<id>`, alongside the old storage description, address space,
offset, byte size and defining P-code operation. A storage location can hold
several values; register/stack offsets and high-level variable names are not SSA
identities. IDs are local to one decompilation and must not be compared across
functions or analysis runs.

The Data Flow tab provides three slices around the selected instruction:

| Direction | Traversal |
|---|---|
| Backward | Operations defining the selected operation's input values |
| Forward | Operations consuming the selected operation's output values |
| Both | Both def-use directions |

The view reports `ssa` or `legacy` identity and the number of ambiguous values.
Legacy records remain readable, but a value with multiple definitions is never
resolved by choosing the last write. Duplicate operation IDs, inconsistent value
metadata and mismatched defining-operation references also suppress those edges.
Constants and function inputs do not acquire fabricated producers.

Branch expressions retain operand widths, signed/unsigned comparisons,
sign/zero extension, casts and fixed-width arithmetic. `0xff:8` is an 8-bit
constant; `s32(...)` and `u32(...)` select signed and unsigned interpretation;
`bv8(...)` marks an 8-bit arithmetic result. CBRANCH takes its destination when
the condition is nonzero. The tooltips show the condition width and both outcomes.
These expressions are review aids, not executable Python/Z3 or proven constraints.

Phi (`MULTIEQUAL`) inputs depend on the predecessor block. Cyclic values, missing
definitions and operations whose semantics are not expanded (including indirect
memory effects) appear as incomplete with explicit review reasons. Function-local
def-use edges do not establish pointer aliases, interprocedural effects or path
feasibility. No solver is launched by selecting a slice or a branch.

Each slice contains at most 512 nodes. At most 128 branches are presented; each
expression expands at most 64 nodes to depth 8 and 2048 characters. Expansion
limits and exporter truncation remain visible. Revisited operations do not
consume another node or trigger the slice limit.

The summary and Copilot `anchor_status` distinguish an exact instruction address
(`address-match`) from a function overview (`function-default`). If the requested
address has no operation, `address-unmapped` labels the function overview as a
fallback. The P-code branch table covers the function. With no P-code, the
assembly fallback shows a window of instruction order and comparison/branch
heuristics.

The fixed Ghidra 12.0.4 ELF/PE six-case gate validates SSA identities, definition
references, widths and branch/def-use evidence on real exports. Its targets are
only imported as static data. The separate Runtime Overlay replay boundary is
unchanged and contributes no live execution claims.
