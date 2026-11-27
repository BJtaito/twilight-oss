import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from twilight.analysis_policy import (
    APPROVAL_FIELDS,
    AnalysisPolicyError,
    builtin_policies,
    clear_approval_values,
    load_policy,
    policy_from_document,
    snapshot_for_request,
    validate_request_snapshot,
    write_policy,
)
from twilight.application import AnalysisRequest


class AnalysisPolicyTests(unittest.TestCase):
    def test_five_builtins_are_bounded_and_never_store_approvals(self):
        policies = builtin_policies()
        self.assertEqual(len(policies), 5)
        self.assertEqual(
            {item.source for item in policies},
            {
                "builtin:safe-static",
                "builtin:deep-static",
                "builtin:web-mapping",
                "builtin:offline-pcap",
                "builtin:sandbox-observe",
            },
        )
        for policy in policies:
            document = policy.to_document()
            self.assertFalse(document["approval_policy"]["stored_approvals"])
            self.assertTrue(
                document["approval_policy"]["fresh_per_run_confirmation"]
            )
            self.assertFalse(set(document["options"]) & APPROVAL_FIELDS)

    def test_canonical_export_round_trips_without_absolute_source_path(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "nested" / "safe-static"
            saved = write_policy(load_policy("safe-static"), destination)
            loaded = load_policy(saved)
        self.assertEqual(loaded.digest, load_policy("safe-static").digest)
        self.assertEqual(loaded.source, f"file:{saved.name}")
        self.assertNotIn(str(saved.parent), loaded.source)

    def test_policy_rejects_stored_approval_and_unknown_option(self):
        document = load_policy("safe-static").to_document()
        document.pop("policy_digest")
        document["options"]["approve_network"] = True
        with self.assertRaisesRegex(AnalysisPolicyError, "unknown|approval"):
            policy_from_document(document)
        document["options"].pop("approve_network")
        document["approve_isolated_execution"] = True
        with self.assertRaisesRegex(AnalysisPolicyError, "approval"):
            policy_from_document(document)

        document = load_policy("safe-static").to_document()
        document.pop("policy_digest")
        document["approval_policy"]["stored_approvals"] = True
        with self.assertRaisesRegex(AnalysisPolicyError, "approval boundary"):
            policy_from_document(document)

    def test_policy_rejects_tampered_digest(self):
        document = load_policy("safe-static").to_document()
        document["description"] = "tampered"
        with self.assertRaisesRegex(AnalysisPolicyError, "digest"):
            policy_from_document(document)

    def test_policy_dynamic_backends_are_mutually_exclusive(self):
        document = load_policy("safe-static").to_document()
        document.pop("policy_digest")
        document["options"]["dynamic_sandbox"] = True
        document["options"]["dynamic_vm_agent"] = True
        with self.assertRaisesRegex(AnalysisPolicyError, "cannot be enabled together"):
            policy_from_document(document)

        document = load_policy("safe-static").to_document()
        document.pop("policy_digest")
        document["options"]["check_authenticode_revocation_online"] = True
        with self.assertRaisesRegex(
            AnalysisPolicyError,
            "requires verify_authenticode_offline",
        ):
            policy_from_document(document)

        document = load_policy("safe-static").to_document()
        document.pop("policy_digest")
        document["options"]["dynamic_anti_debug_observation"] = True
        with self.assertRaisesRegex(
            AnalysisPolicyError,
            "requires dynamic_vm_agent",
        ):
            policy_from_document(document)

    def test_policy_file_size_and_symbolic_link_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            empty = root / "empty.json"
            empty.write_bytes(b"")
            with self.assertRaisesRegex(AnalysisPolicyError, "1 byte"):
                load_policy(empty)
            if hasattr(os, "symlink"):
                link = root / "link.json"
                try:
                    link.symlink_to(empty)
                except OSError:
                    return
                with self.assertRaisesRegex(AnalysisPolicyError, "symbolic"):
                    load_policy(link)

    def test_policy_and_run_digests_have_distinct_stable_meaning(self):
        policy = load_policy("safe-static")
        base = AnalysisRequest("sample.bin")
        approved = replace(base, approve_risk=True)
        base_snapshot = snapshot_for_request(base, policy)
        approved_snapshot = snapshot_for_request(approved, policy)
        self.assertEqual(base_snapshot["policy_digest"], policy.digest)
        self.assertEqual(approved_snapshot["policy_digest"], policy.digest)
        self.assertNotEqual(
            base_snapshot["run_configuration_digest"],
            approved_snapshot["run_configuration_digest"],
        )
        self.assertFalse(base_snapshot["run_authorizations"]["approve_risk"])
        self.assertTrue(
            approved_snapshot["run_authorizations"]["approve_risk"]
        )

    def test_effective_override_changes_only_run_configuration_digest(self):
        policy = load_policy("safe-static")
        request = AnalysisRequest("sample.bin", require_native=True)
        snapshot = snapshot_for_request(request, policy)
        self.assertFalse(snapshot["policy_options"]["require_native"])
        self.assertTrue(snapshot["options"]["require_native"])
        self.assertEqual(snapshot["policy_digest"], policy.digest)
        validate_request_snapshot(snapshot, request)

    def test_snapshot_target_and_content_tampering_are_rejected(self):
        file_request = AnalysisRequest("sample.bin")
        snapshot = snapshot_for_request(
            file_request, load_policy("web-mapping")
        )
        with self.assertRaisesRegex(AnalysisPolicyError, "selected file"):
            validate_request_snapshot(snapshot, file_request)
        snapshot = snapshot_for_request(
            file_request, load_policy("safe-static")
        )
        snapshot["options"]["max_redirects"] = 4
        with self.assertRaisesRegex(AnalysisPolicyError, "do not match"):
            validate_request_snapshot(snapshot, file_request)

    def test_replay_clear_values_cover_every_approval(self):
        cleared = clear_approval_values()
        self.assertEqual(set(cleared), set(APPROVAL_FIELDS))
        self.assertFalse(any(cleared.values()))

    def test_saved_document_is_schema_checkable_json(self):
        document = load_policy("sandbox-observe").to_document()
        encoded = json.dumps(document, ensure_ascii=False)
        decoded = json.loads(encoded)
        restored = policy_from_document(decoded)
        self.assertEqual(restored.digest, document["policy_digest"])


if __name__ == "__main__":
    unittest.main()
