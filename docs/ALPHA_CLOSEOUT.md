# Alpha contract closeout

TWILIGHT `0.1.0a80` closes the alpha sequence with a machine-readable contract
freeze at `schemas/alpha-contract-freeze.json`. The freeze does not make the
interfaces stable forever; it makes the exact alpha handoff reviewable and
testable before later schemas or policies change.

## Frozen trust contracts

| Family | Current | Read-compatible |
|---|---:|---|
| Authenticode Verification | `1.6` | `1.0`–`1.6` |
| Package Trust Policy | `1.2` | `1.0`–`1.2` |
| Package Health | `1.5` | `1.0`–`1.5` |
| Trusted Update Check | `1.1` | `1.0`–`1.1` |
| Trusted Update Stage | `1.2` | `1.0`–`1.2` |

The freeze also pins the offline and current-revocation Authenticode Policy IDs,
the Package Release Policy ID, the four non-replayable Update approvals, and the
source/Windows-package verification gates used at alpha closeout.

## Verification

CI loads the freeze as a registered Evidence contract and compares every pinned
version, supported-version list, Policy ID, workflow range, and false approval
boundary with the runtime constants. The Windows portable package runs the same
schema check against the bundled freeze document after packaging.

## Non-claims

Alpha completion is not a stable-API promise, production security certification,
proof of direct OCSP/CRL server contact, or a malware-safety verdict. A later
change to a frozen contract must intentionally update its schema, compatibility
policy, tests, documentation, and freeze successor rather than silently changing
the alpha record.
