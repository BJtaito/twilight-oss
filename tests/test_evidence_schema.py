import copy
import json
import tempfile
import unittest
from pathlib import Path
import zipfile

from twilight.evidence_schema import (
    COMPATIBILITY_REPORT_DOCUMENT_TYPE,
    inspect_evidence_document,
    inspect_evidence_file,
    require_compatible_document,
    schema_manifest,
    write_compatibility_json,
)
from twilight.workspace import WorkspaceLayout
from twilight.workspace_retention import (
    apply_retention_plan,
    build_retention_plan,
)
from twilight.source_build import (
    build_source_archive,
    inspect_source_build_lock,
)


FIXTURES = Path(__file__).parent / "fixtures" / "evidence"


def _fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class EvidenceSchemaTests(unittest.TestCase):
    def test_runtime_manifest_matches_versioned_repository_contract(self):
        expected = json.loads(
            (Path(__file__).parents[1] / "schemas" / "evidence-contracts.json")
            .read_text(encoding="utf-8")
        )
        self.assertEqual(schema_manifest(), expected)
        self.assertEqual(len(expected["contracts"]), 38)

    def test_vm_agent_result_1_0_remains_read_compatible(self):
        legacy = {
            "schema_version": "1.0",
            "document_type": "twilight-vm-agent-result",
            "backend": "vm-agent-etw",
            "status": "completed",
            "message": "legacy a68 result",
            "network_enabled": False,
            "events": [],
            "processes": [],
            "file_changes": [],
            "file_io": [],
            "thread_events": [],
            "handle_events": [],
            "limitations": [],
        }
        report = inspect_evidence_document(legacy, generated_at="fixed")
        self.assertEqual(report["detected"]["family"], "vm-agent-result")
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(
            report["compatibility"]["status"],
            "backward_compatible",
        )

    def test_vm_agent_result_1_1_validates_nested_anti_debug_contract(self):
        current = {
            "schema_version": "1.1",
            "document_type": "twilight-vm-agent-result",
            "backend": "vm-agent-etw",
            "status": "completed",
            "message": "current a69 result",
            "network_enabled": False,
            "events": [],
            "processes": [],
            "file_changes": [],
            "file_io": [],
            "thread_events": [],
            "handle_events": [],
            "limitations": [],
            "dynamic_anti_debugging": {
                "document_type": "twilight-dynamic-anti-debug-result",
                "schema_version": "1.0",
                "status": "not_requested",
                "message": "not requested",
                "assessment": "not_observed",
                "observation_count": 0,
                "rejected_observation_count": 0,
                "observations": [],
                "findings": [],
                "limitations": [],
            },
        }
        valid = inspect_evidence_document(current, generated_at="fixed")
        self.assertTrue(valid["compatibility"]["compatible"])

        current["dynamic_anti_debugging"] = {}
        invalid = inspect_evidence_document(current, generated_at="fixed")
        self.assertFalse(invalid["compatibility"]["compatible"])
        self.assertIn(
            "vm_agent_dynamic_anti_debug_field_missing",
            {item["code"] for item in invalid["checks"]},
        )

    def test_source_build_documents_are_current_contracts(self):
        root = Path(__file__).parents[1]
        lock = json.loads(
            (root / "SOURCE_BUILD_LOCK.json").read_text(encoding="utf-8")
        )
        lock_report = inspect_evidence_document(lock, generated_at="fixed")
        self.assertEqual(
            lock_report["detected"]["family"],
            "source-build-lock",
        )
        self.assertTrue(lock_report["compatibility"]["compatible"])

        report = inspect_source_build_lock(root)
        report_compatibility = inspect_evidence_document(
            report,
            generated_at="fixed",
        )
        self.assertEqual(
            report_compatibility["detected"]["family"],
            "source-build-report",
        )
        self.assertTrue(
            report_compatibility["compatibility"]["compatible"]
        )

        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "source.zip"
            build_source_archive(root, archive)
            with zipfile.ZipFile(archive) as source:
                manifest = json.loads(
                    source.read("SOURCE_ARCHIVE_MANIFEST.json")
                )
        manifest_report = inspect_evidence_document(
            manifest,
            generated_at="fixed",
        )
        self.assertEqual(
            manifest_report["detected"]["family"],
            "source-archive-manifest",
        )
        self.assertTrue(manifest_report["compatibility"]["compatible"])

    def test_package_manifest_health_and_trust_policy_contracts(self):
        manifest = {
            "schema_version": "1.0",
            "document_type": "twilight-package-manifest",
            "package_id": "Twilight-windows-test",
            "twilight_version": "0.1.0a54",
            "architecture": "windows-x64",
            "files": [],
        }
        manifest_report = inspect_evidence_document(
            manifest, generated_at="fixed"
        )
        self.assertEqual(
            manifest_report["detected"]["family"], "package-manifest"
        )
        self.assertTrue(manifest_report["compatibility"]["compatible"])
        self.assertEqual(
            manifest_report["compatibility"]["status"],
            "backward_compatible",
        )

        health = {
            "schema_version": "1.0",
            "document_type": "twilight-package-health-report",
            "package": {},
            "root": {},
            "healthy": True,
            "counts": {},
            "files": [],
            "boundary": "unsigned manifest scope",
        }
        health_report = inspect_evidence_document(
            health, generated_at="fixed"
        )
        self.assertEqual(
            health_report["detected"]["family"],
            "package-health-report",
        )
        self.assertTrue(health_report["compatibility"]["compatible"])
        self.assertEqual(
            health_report["compatibility"]["status"],
            "backward_compatible",
        )

        from twilight.package_trust import build_development_trust_policy

        policy = build_development_trust_policy(
            package_id="Twilight-windows-test"
        )
        policy_report = inspect_evidence_document(
            policy,
            generated_at="fixed",
        )
        self.assertEqual(
            policy_report["detected"]["family"],
            "package-trust-policy",
        )
        self.assertTrue(policy_report["compatibility"]["compatible"])

    def test_analysis_policy_contract_rejects_persisted_approval(self):
        from twilight.analysis_policy import load_policy

        policy = load_policy("safe-static").to_document()
        current = inspect_evidence_document(policy, generated_at="fixed")
        self.assertEqual(current["detected"]["family"], "analysis-policy")
        self.assertTrue(current["compatibility"]["compatible"])
        policy["options"]["approve_network"] = True
        invalid = inspect_evidence_document(policy, generated_at="fixed")
        self.assertFalse(invalid["compatibility"]["compatible"])
        self.assertIn(
            "analysis_policy_invalid",
            {item["code"] for item in invalid["checks"]},
        )

    def test_package_health_contract_rejects_unsigned_release_claim(self):
        from twilight.package_trust import build_development_trust_policy

        policy = build_development_trust_policy(
            package_id="Twilight-windows-test"
        )
        health = {
            "schema_version": "1.2",
            "document_type": "twilight-package-health-report",
            "package": {
                "manifest_schema_version": "1.1",
                "application_identity": {
                    "required": False,
                    "valid": False,
                    "status": "legacy-unmeasured",
                },
            },
            "root": {},
            "healthy": True,
            "installable": True,
            "release_ready": True,
            "counts": {},
            "files": [],
            "trust": {
                "status": "development-unsigned",
                "inventory_healthy": True,
                "installable": True,
                "release_ready": True,
                "message": "tampered claim",
                "policy": {
                    "path": "PACKAGE_TRUST_POLICY.json",
                    "profile": "development-unsigned",
                    "policy_id": policy["policy_id"],
                    "policy_digest": policy["policy_digest"],
                    "file_sha256": "a" * 64,
                    "external_expected_sha256": None,
                    "external_digest_match": False,
                    "self_authenticating": False,
                },
                "publisher": policy["publisher"],
                "inventory": {
                    "expected_manifest_inventory_sha256": None,
                    "actual_manifest_inventory_sha256": None,
                    "manifest_inventory_match": False,
                    "external_anchor_required": False,
                },
                "signature_verification": {
                    "requested": False,
                    "fresh_approval_required": False,
                    "approved_for_this_run": False,
                    "stored_for_replay": False,
                    "files": [],
                },
                "release_requirements": policy["release_requirements"],
                "boundary": {
                    "inventory_hashes_are_publisher_authentication": False,
                    "embedded_policy_is_trusted_without_external_anchor": False,
                    "offline_trust_proves_not_revoked": False,
                    "archive_transport_authenticated": False,
                    "file_safety_claimed": False,
                    "package_files_executed": False,
                },
            },
            "boundary": "separate inventory and trust",
        }
        report = inspect_evidence_document(health, generated_at="fixed")
        self.assertFalse(report["compatibility"]["compatible"])
        self.assertIn(
            "unsigned_package_release_claim",
            {item["code"] for item in report["checks"]},
        )

    def test_workspace_retention_plan_and_result_are_current_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            WorkspaceLayout(root).initialize()
            plan = build_retention_plan(root)
            result = apply_retention_plan(
                root, plan, approve_cleanup=True
            )

        plan_report = inspect_evidence_document(plan, generated_at="fixed")
        result_report = inspect_evidence_document(result, generated_at="fixed")
        self.assertEqual(
            plan_report["detected"]["family"],
            "workspace-retention-plan",
        )
        self.assertTrue(plan_report["compatibility"]["compatible"])
        self.assertEqual(
            result_report["detected"]["family"],
            "workspace-retention-result",
        )
        self.assertTrue(result_report["compatibility"]["compatible"])

        plan["approval"]["cleanup_approved"] = True
        tampered = inspect_evidence_document(plan, generated_at="fixed")
        self.assertFalse(tampered["compatibility"]["compatible"])
        self.assertIn(
            "workspace_retention_plan_invalid",
            {item["code"] for item in tampered["checks"]},
        )

    def test_current_primary_fixture_is_compatible(self):
        report = inspect_evidence_document(
            _fixture("primary-1.0.json"), generated_at="fixed"
        )
        self.assertEqual(report["detected"]["family"], "primary-analysis")
        self.assertEqual(report["compatibility"]["status"], "current")
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(report["counts"]["errors"], 0)

    def test_legacy_integrated_fixture_is_read_only_compatible(self):
        source = _fixture("integrated-1.4.json")
        before = copy.deepcopy(source)
        report = inspect_evidence_document(source, generated_at="fixed")
        self.assertEqual(report["detected"]["family"], "integrated-analysis")
        self.assertEqual(
            report["compatibility"]["status"], "backward_compatible"
        )
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertFalse(report["compatibility"]["automatic_migration"])
        self.assertFalse(report["compatibility"]["source_modified"])
        self.assertEqual(source, before)

    def test_future_schema_is_rejected_without_guessing_conversion(self):
        source = _fixture("future-integrated-2.0.json")
        before = copy.deepcopy(source)
        report = inspect_evidence_document(source, generated_at="fixed")
        self.assertEqual(
            report["compatibility"]["status"], "unsupported_newer"
        )
        self.assertFalse(report["compatibility"]["compatible"])
        self.assertIn(
            "schema_version_newer",
            {item["code"] for item in report["checks"]},
        )
        with self.assertRaisesRegex(ValueError, "unsupported"):
            require_compatible_document(
                source, expected_families=("integrated-analysis",)
            )
        self.assertEqual(source, before)

    def test_duplicate_evidence_and_broken_finding_reference_are_errors(self):
        source = _fixture("primary-1.0.json")
        source["evidence"].append(copy.deepcopy(source["evidence"][0]))
        source["findings"][0]["evidence_ids"].append("missing.evidence")
        report = inspect_evidence_document(source, generated_at="fixed")
        codes = {item["code"] for item in report["checks"]}
        self.assertIn("evidence_id_duplicate", codes)
        self.assertIn("finding_evidence_reference_missing", codes)
        self.assertEqual(report["compatibility"]["status"], "invalid")

    def test_case_fixture_accepts_legacy_result_schema_and_rejects_duplicates(self):
        source = _fixture("case-1.0.json")
        compatible = inspect_evidence_document(source, generated_at="fixed")
        self.assertTrue(compatible["compatibility"]["compatible"])
        source["analyses"].append(copy.deepcopy(source["analyses"][0]))
        invalid = inspect_evidence_document(source, generated_at="fixed")
        self.assertIn(
            "case_analysis_id_duplicate",
            {item["code"] for item in invalid["checks"]},
        )

    def test_completed_history_validates_its_nested_analysis(self):
        report = inspect_evidence_document(
            _fixture("history-1.0.json"), generated_at="fixed"
        )
        self.assertEqual(report["detected"]["family"], "history-entry")
        self.assertTrue(report["compatibility"]["compatible"])
        broken = _fixture("history-1.0.json")
        broken["result"]["schema_version"] = "9.0"
        report = inspect_evidence_document(broken, generated_at="fixed")
        self.assertIn(
            "analysis_schema_unsupported",
            {item["code"] for item in report["checks"]},
        )

    def test_file_inspection_hashes_bytes_without_modifying_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "case.json"
            raw = (FIXTURES / "case-1.0.json").read_bytes()
            source.write_bytes(raw)
            before = source.read_bytes()
            report = inspect_evidence_file(source)
            after = source.read_bytes()
        self.assertEqual(before, after)
        self.assertEqual(report["source"]["size_bytes"], len(raw))
        self.assertEqual(len(report["source"]["sha256"]), 64)
        self.assertTrue(report["compatibility"]["compatible"])

    def test_invalid_json_and_bounded_source_are_reported_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "invalid.json"
            source.write_text("{", encoding="utf-8")
            invalid = inspect_evidence_file(source)
            source.write_text("{}", encoding="utf-8")
            too_large = inspect_evidence_file(source, maximum_bytes=1)
        self.assertEqual(invalid["compatibility"]["status"], "invalid")
        self.assertEqual(invalid["checks"][0]["code"], "invalid_json")
        self.assertEqual(too_large["checks"][0]["code"], "source_too_large")

    def test_writer_replaces_destination_atomically(self):
        report = inspect_evidence_document(
            _fixture("primary-1.0.json"), generated_at="fixed"
        )
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "exports" / "compatibility"
            saved = write_compatibility_json(report, destination)
            payload = json.loads(saved.read_text(encoding="utf-8"))
        self.assertEqual(saved.suffix, ".json")
        self.assertEqual(
            payload["document_type"], COMPATIBILITY_REPORT_DOCUMENT_TYPE
        )
        self.assertFalse(saved.with_name(saved.name + ".tmp").exists())

    def test_unrecognized_json_is_not_treated_as_compatible(self):
        report = inspect_evidence_document(
            {"schema_version": "1.0", "unrelated": True},
            generated_at="fixed",
        )
        self.assertEqual(report["compatibility"]["status"], "unrecognized")
        self.assertFalse(report["compatibility"]["safe_to_open"])


if __name__ == "__main__":
    unittest.main()
