import copy
import unittest

from twilight.reverse_workspace import build_reverse_workspace
from twilight.runtime_overlay import (
    build_runtime_overlay,
    build_runtime_overlay_replay_record,
    verify_runtime_overlay_replay_record,
)


TARGET_SHA256 = "a" * 64
STATIC_IMAGE_BASE = 0x140000000
RUNTIME_IMAGE_BASE = 0x7FF600000000


class RuntimeOverlayTests(unittest.TestCase):
    def test_live_vm_agent_module_rva_maps_aslr_address_and_confirms_execution(self):
        primary = _primary(
            capture_mode="live",
            events=[
                _module_event(),
                _trace_event(RUNTIME_IMAGE_BASE + 0x1004),
            ],
        )
        workspace = build_reverse_workspace(primary)

        overlay = build_runtime_overlay(primary, workspace)

        self.assertEqual(overlay.target_binding, "matched")
        self.assertEqual(overlay.address_matched_function_count, 1)
        self.assertEqual(overlay.executed_function_count, 1)
        self.assertEqual(overlay.rebased_address_count, 1)
        hit = next(hit for hit in overlay.hits if hit.runtime_address is not None)
        self.assertEqual(hit.static_address, STATIC_IMAGE_BASE + 0x1004)
        self.assertEqual(hit.module_rva, 0x1004)
        self.assertTrue(hit.execution_confirmed)
        self.assertEqual(hit.reason, "runtime-module-rva-in-static-function")

    def test_replay_maps_addresses_but_never_claims_live_execution(self):
        primary = _primary(
            capture_mode="replay",
            events=[
                _module_event(),
                _trace_event(RUNTIME_IMAGE_BASE + 0x1004),
            ],
        )
        workspace = build_reverse_workspace(primary)

        overlay = build_runtime_overlay(primary, workspace)
        record = build_runtime_overlay_replay_record(primary, workspace)
        verification = verify_runtime_overlay_replay_record(record)

        self.assertEqual(overlay.address_matched_function_count, 1)
        self.assertEqual(overlay.executed_function_count, 0)
        self.assertTrue(verification["healthy"])
        self.assertFalse(record["boundary"]["target_binary_executed"])
        self.assertTrue(all(not hit.execution_confirmed for hit in overlay.hits))

    def test_target_or_module_digest_mismatch_rejects_address_evidence(self):
        primary = _primary(
            capture_mode="live",
            dynamic_sha256="b" * 64,
            events=[_trace_event(RUNTIME_IMAGE_BASE + 0x1004)],
        )
        workspace = build_reverse_workspace(primary)

        overlay = build_runtime_overlay(primary, workspace)

        self.assertEqual(overlay.target_binding, "mismatch")
        self.assertEqual(overlay.address_matched_function_count, 0)
        self.assertEqual(overlay.executed_function_count, 0)
        self.assertEqual(overlay.rejected_address_count, 1)

    def test_out_of_module_range_and_untrusted_source_are_rejected(self):
        outside = _trace_event(RUNTIME_IMAGE_BASE + 0x30000)
        untrusted = _trace_event(RUNTIME_IMAGE_BASE + 0x1004)
        untrusted["source"] = "arbitrary-json"
        primary = _primary(
            capture_mode="live",
            events=[_module_event(), outside, untrusted],
        )
        workspace = build_reverse_workspace(primary)

        overlay = build_runtime_overlay(primary, workspace)

        self.assertEqual(overlay.address_matched_function_count, 0)
        self.assertEqual(overlay.executed_function_count, 0)
        self.assertEqual(overlay.rejected_address_count, 2)

    def test_api_name_correlation_alone_is_not_counted_as_execution(self):
        primary = _primary(
            capture_mode="live",
            events=[
                {
                    "timestamp": "t1",
                    "action": "api",
                    "api": "CreateFileW",
                    "source": "vm-agent-etw",
                }
            ],
        )
        workspace = build_reverse_workspace(primary)

        overlay = build_runtime_overlay(primary, workspace)

        self.assertEqual(overlay.correlated_function_count, 1)
        self.assertEqual(overlay.address_matched_function_count, 0)
        self.assertEqual(overlay.executed_function_count, 0)
        self.assertFalse(overlay.hits[0].execution_confirmed)

    def test_replay_record_tampering_is_detected_without_rerun(self):
        primary = _primary(
            capture_mode="replay",
            events=[_module_event(), _trace_event(RUNTIME_IMAGE_BASE + 0x1004)],
        )
        record = build_runtime_overlay_replay_record(
            primary,
            build_reverse_workspace(primary),
        )
        tampered = copy.deepcopy(record)
        tampered["overlay"]["executed_function_count"] = 1

        verification = verify_runtime_overlay_replay_record(tampered)

        self.assertFalse(verification["healthy"])
        self.assertFalse(verification["boundary"]["target_binary_executed"])

    def test_missing_dynamic_analysis_is_not_claimed_as_execution(self):
        workspace = build_reverse_workspace({})
        overlay = build_runtime_overlay({}, workspace)
        self.assertEqual(overlay.status, "not_requested")
        self.assertEqual(overlay.capture_mode, "none")
        self.assertEqual(overlay.executed_function_count, 0)


def _primary(
    *,
    capture_mode: str,
    events: list[dict[str, object]],
    dynamic_sha256: str = TARGET_SHA256,
) -> dict[str, object]:
    return {
        "target_sha256": TARGET_SHA256,
        "disassembly": {
            "image_base": STATIC_IMAGE_BASE,
            "entry_point": STATIC_IMAGE_BASE + 0x1000,
            "instructions": [
                {
                    "address": STATIC_IMAGE_BASE + 0x1000,
                    "size": 5,
                    "mnemonic": "call",
                    "operands": "qword ptr [CreateFileW]",
                }
            ],
        },
        "control_flow": {
            "function_candidates": [
                {
                    "address": STATIC_IMAGE_BASE + 0x1000,
                    "end": STATIC_IMAGE_BASE + 0x1010,
                    "name": "entry",
                }
            ]
        },
        "cross_references": {
            "records": [
                {
                    "source": STATIC_IMAGE_BASE + 0x1000,
                    "target": STATIC_IMAGE_BASE + 0x5000,
                    "kind": "import",
                    "symbol": "KERNEL32!CreateFileW",
                }
            ]
        },
        "dynamic_analysis": {
            "backend": "vm-agent-etw",
            "capture_mode": capture_mode,
            "status": "completed",
            "target_sha256": dynamic_sha256,
            "events": events,
        },
    }


def _module_event() -> dict[str, object]:
    return {
        "timestamp": "t0",
        "category": "module",
        "action": "module_loaded",
        "source": "vm-agent-etw",
        "module_base": RUNTIME_IMAGE_BASE,
        "module_size": 0x20000,
        "module_sha256": TARGET_SHA256,
        "fields": {},
    }


def _trace_event(instruction_pointer: int) -> dict[str, object]:
    return {
        "timestamp": "t1",
        "category": "trace",
        "action": "instruction_sample",
        "source": "vm-agent-etw",
        "instruction_pointer": instruction_pointer,
        "module_base": RUNTIME_IMAGE_BASE,
        "module_size": 0x20000,
        "module_sha256": TARGET_SHA256,
        "fields": {},
    }


if __name__ == "__main__":
    unittest.main()
