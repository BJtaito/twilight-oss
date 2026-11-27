# Runtime Overlay address evidence

TWILIGHT separates three different observations when dynamic telemetry is shown
next to static functions:

1. An API name can correlate a runtime event with a static Import XREF. This is
   navigation evidence only and never proves that the call site executed.
2. A runtime address can map to a static function. For an ASLR-loaded PE, the
   mapping is `static_image_base + (runtime_address - runtime_module_base)`.
3. A mapped function is counted as execution-confirmed only for `capture_mode`
   `live`, with matching static/dynamic target SHA-256, an allowed telemetry
   source, and a matching module SHA-256, base and size.

Events outside the declared module range, events from an unrecognized source,
and target or module digest mismatches are rejected from address evidence.
Direct absolute-address mapping remains bounded to known static function ranges.

## VM Agent contract

VM Agent ETW results can preserve `module_loaded`, `instruction_sample` and
`function_entered` events. Address events carry bounded unsigned 64-bit
`instruction_pointer`, `module_base` and `module_size` values plus the lowercase
module SHA-256. The normalized result exposes module rows in `image_loads`, trace
rows in `trace_events`, and marks completed adapter collection as
`capture_mode=live`.

The adapter attestation remains an external trust boundary rather than hardware
remote attestation. A matching hash strengthens evidence binding but does not
make Guest telemetry immune to evasion or tampering.

## Replay boundary

`build_runtime_overlay_replay_record` produces a digest-bound record for
deterministic address-translation tests. A replay can increase
`address_matched_function_count` but must keep `executed_function_count` at zero.
Its verifier checks only the saved record and never starts a VM, Ghidra, a
compiler or the target binary.

The Ghidra E2E workflow uses this path for the transparent Windows PE crackmes:
it takes real static PE function RVAs from Ghidra and replays synthetic VM Agent
addresses at a fixed ASLR base. This proves the mapping contract, not a live
execution capture.
