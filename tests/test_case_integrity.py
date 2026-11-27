import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from twilight.case_integrity import (
    build_case_integrity,
    capture_analysis_artifacts,
    write_case_integrity_json,
)


class CaseIntegrityTests(unittest.TestCase):
    def test_capture_records_target_and_bounded_plugin_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "capture.pcap"
            target.write_bytes(b"capture")
            run = root / "runs" / "plugin"
            run.mkdir(parents=True)
            stdout = run / "stdout.log"
            stderr = run / "stderr.log"
            output = run / "output.json"
            stdout.write_text("stdout", encoding="utf-8")
            stderr.write_text("stderr", encoding="utf-8")
            output.write_text('{"ok":true}', encoding="utf-8")
            target_sha = hashlib.sha256(target.read_bytes()).hexdigest()
            document = {
                "primary": {
                    "target_path": str(target),
                    "evidence": [
                        {"id": "file.size", "value": target.stat().st_size},
                        {"id": "file.sha256", "value": target_sha},
                    ],
                },
                "plugin_results": [
                    {
                        "plugin_id": "example.plugin",
                        "run_directory": str(run),
                        "stdout_path": str(stdout),
                        "stderr_path": str(stderr),
                    }
                ],
            }

            artifacts = capture_analysis_artifacts(document, recorded_at="fixed")

        self.assertEqual(len(artifacts), 4)
        self.assertEqual(
            [row["kind"] for row in artifacts],
            ["target", "plugin-stdout", "plugin-stderr", "plugin-output"],
        )
        self.assertEqual(artifacts[0]["recorded_sha256"], target_sha)
        self.assertEqual(artifacts[0]["recorded_at"], "fixed")
        self.assertTrue(
            all(len(row["recorded_sha256"]) == 64 for row in artifacts)
        )
        self.assertEqual(
            {row["artifact_id"] for row in artifacts},
            {"artifact-001", "artifact-002", "artifact-003", "artifact-004"},
        )

    def test_verify_distinguishes_verified_changed_missing_and_unverifiable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case_path = root / "incident.json"
            verified = root / "verified.bin"
            changed = root / "changed.bin"
            missing = root / "missing.bin"
            no_baseline = root / "no-baseline.bin"
            verified.write_bytes(b"same")
            changed.write_bytes(b"before")
            no_baseline.write_bytes(b"current")
            expected_verified = hashlib.sha256(b"same").hexdigest()
            expected_changed = hashlib.sha256(b"before").hexdigest()
            document = {
                "schema_version": "1.0",
                "name": "Integrity",
                "analyses": [
                    {
                        "analysis_id": "one",
                        "artifacts": [
                            _artifact("relative", "verified.bin", expected_verified, 4),
                            _artifact("changed", str(changed), expected_changed, 6),
                            _artifact("missing", str(missing), "a" * 64, 1),
                            _artifact("no-baseline", str(no_baseline), None, None),
                            _artifact("network", r"\\server\share\sample.bin", "b" * 64, 1),
                        ],
                    }
                ],
            }
            changed.write_bytes(b"after!")
            before = copy.deepcopy(document)

            report = build_case_integrity(
                document, source_path=case_path, verified_at="fixed"
            )

        statuses = {
            row["artifact_id"]: row["status"] for row in report["artifacts"]
        }
        self.assertEqual(statuses["relative"], "verified")
        self.assertEqual(statuses["changed"], "changed")
        self.assertEqual(statuses["missing"], "missing")
        self.assertEqual(statuses["no-baseline"], "unverifiable")
        self.assertEqual(statuses["network"], "unverifiable")
        self.assertEqual(
            report["counts"],
            {
                "total": 5,
                "verified": 1,
                "changed": 1,
                "missing": 1,
                "unverifiable": 2,
                "analyses": 1,
                "truncated_analyses": 0,
            },
        )
        self.assertEqual(report["status"], "attention")
        self.assertEqual(document, before)

    def test_legacy_case_uses_target_hash_without_writing_case(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "legacy.pcap"
            target.write_bytes(b"legacy")
            case_path = root / "legacy-case.json"
            document = {
                "schema_version": "1.0",
                "name": "Legacy",
                "analyses": [
                    {
                        "analysis_id": "old",
                        "added_at": "then",
                        "target": {
                            "path": "legacy.pcap",
                            "name": "legacy.pcap",
                            "sha256": hashlib.sha256(b"legacy").hexdigest(),
                        },
                    }
                ],
            }
            case_payload = json.dumps(document, indent=2).encode("utf-8")
            case_path.write_bytes(case_payload)

            report = build_case_integrity(document, source_path=case_path)

            self.assertEqual(report["artifacts"][0]["status"], "verified")
            self.assertEqual(
                report["artifacts"][0]["source"], "legacy-case-target"
            )
            self.assertEqual(case_path.read_bytes(), case_payload)

    def test_relative_path_without_source_and_url_are_not_accessed(self):
        document = {
            "schema_version": "1.0",
            "analyses": [
                {
                    "analysis_id": "one",
                    "artifacts": [
                        _artifact("relative", "file.bin", "a" * 64, 1),
                        _artifact("url", "https://example.test/file", "b" * 64, 1),
                    ],
                }
            ],
        }

        report = build_case_integrity(document, verified_at="fixed")

        self.assertEqual(
            [row["status"] for row in report["artifacts"]],
            ["unverifiable", "unverifiable"],
        )
        self.assertIn("no case source", report["artifacts"][0]["reason"])
        self.assertIn("not fetched", report["artifacts"][1]["reason"])

    def test_writer_is_atomic_and_unknown_schema_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            build_case_integrity({"schema_version": "2.0", "analyses": []})

        with tempfile.TemporaryDirectory() as directory:
            report = build_case_integrity(
                {"schema_version": "1.0", "name": "Empty", "analyses": []},
                verified_at="fixed",
            )
            path = write_case_integrity_json(
                report, Path(directory) / "case-integrity"
            )

            self.assertEqual(path.suffix, ".json")
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                payload["document_type"], "twilight-case-integrity-report"
            )
            self.assertFalse(path.with_name(path.name + ".tmp").exists())


def _artifact(artifact_id, path, sha256, size):
    return {
        "artifact_id": artifact_id,
        "kind": "target",
        "source": "test",
        "path": path,
        "name": Path(path.replace("\\", "/")).name,
        "recorded_at": "then",
        "recorded_sha256": sha256,
        "recorded_size_bytes": size,
        "record_state": "recorded",
    }


if __name__ == "__main__":
    unittest.main()
