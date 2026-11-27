# Review Queue 2.0

TWILIGHT `0.2.0b15` keeps Review Queue as a bounded, read-only prioritization
view over existing string, XREF and Control Flow Evidence.

## Correlation contract

Only XREF rows whose kind is `string` and whose symbol base has a classified
string insight can enter the queue. For b9 interior references,
`symbol_address` selects the insight while `target` remains the address observed
in the instruction. Each item preserves:

- Source and observed Target;
- original Symbol address, byte Offset and Encoding;
- containing Function and Basic Block when bounded evidence supports them;
- Category, Risk, Value, rationale and uncertainty.

Basic Blocks use half-open `[start, end)` ranges. Function candidates use an
explicit End where present, otherwise the next candidate start, so a decoded
gap is not silently assigned to the preceding explicit function. Lookup uses
sorted address indexes rather than scanning every Block for every XREF.

## Ordering and limits

The score is unchanged and transparent:

| Evidence | Points |
|---|---:|
| high / medium / low classified Risk | 30 / 20 / 10 |
| bounded containing Function | +2 |
| bounded containing Basic Block | +1 |

Items are sorted by descending Score and then Source/Target address,
deduplicated by Source, Target and Symbol base, and capped at 5,000 by default
(hard maximum 50,000). Model `2.0` records total and rendered item counts plus a
truncation flag. The score is an investigation-order suggestion, not
maliciousness, exploitability, CVSS or proof of execution.

## GUI workflow

The Review Queue table shows a Reference value such as
`0x3004 → 0x3000 +0x4 · ascii`. Text, Risk and Category filters affect only row
visibility. The summary reports visible/loaded rows and visible
high/medium/low counts; a truncation boundary also reports the original total.

Clicking a row highlights its evidence-backed CFG Block. Double-clicking the
Reference column resolves the observed Target through incoming XREFs, while
other columns open the Source instruction. Symbols XREF counts use the preserved
Symbol base, so interior references are not lost.

## Safety and compatibility

The queue never executes the target, changes Evidence, renames a function or
claims reachability. Old history without b9 metadata falls back to Target as the
Symbol address and computes missing total counts from the loaded rows.
