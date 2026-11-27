import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from twilight.evidence_schema import inspect_evidence_document
from twilight.fuzzing import (
    CORPUS_DOCUMENT_TYPE,
    CRASH_DOCUMENT_TYPE,
    JOB_DOCUMENT_TYPE,
    VERIFICATION_DOCUMENT_TYPE,
    FuzzingError,
    FuzzingWorkspace,
    write_fuzz_verification_json,
)


class FuzzingWorkspaceTests(unittest.TestCase):
    def _create_job(self, root: Path, **overrides):
        target = root.parent / "sample.exe"
        target.write_bytes(b"MZ-fuzz-target")
        values = {
            "engine": "libfuzzer",
            "harness_profile": "parser-harness",
            "name": "Parser fuzzing",
            "max_input_bytes": 64,
            "max_corpus_entries": 4,
            "max_crash_records": 4,
            "timeout_ms": 2500,
        }
        values.update(overrides)
        workspace = FuzzingWorkspace(root)
        return workspace, workspace.create_job(target, **values)

    def test_job_creation_captures_a_portable_target_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace, job = self._create_job(root)
            target = root / job["target"]["relative_path"]
            target_bytes = target.read_bytes()

        self.assertEqual(job["document_type"], JOB_DOCUMENT_TYPE)
        self.assertEqual(job["status"], "configured")
        self.assertEqual(job["revision"], 1)
        self.assertEqual(job["engine"], "libfuzzer")
        self.assertEqual(job["target"]["name"], "sample.exe")
        self.assertEqual(job["target"]["bytes"], len(b"MZ-fuzz-target"))
        self.assertEqual(
            job["target"]["sha256"],
            hashlib.sha256(b"MZ-fuzz-target").hexdigest(),
        )
        self.assertEqual(target_bytes, b"MZ-fuzz-target")
        self.assertNotIn(str(base), json.dumps(job))
        self.assertFalse(job["boundary"]["target_executed_by_twilight"])
        self.assertFalse(job["boundary"]["execution_approval_stored"])

    def test_corpus_is_bounded_deduplicated_and_uses_relative_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace, job = self._create_job(root)
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")
            first = workspace.add_corpus(job["job_id"], seed, origin="seed")
            second = workspace.add_corpus(job["job_id"], seed, origin="rerun")
            entries = workspace.list_corpus(job["job_id"])
            object_path = root / first.document["object"]["relative_path"]
            large = base / "large.bin"
            large.write_bytes(b"x" * 65)
            with self.assertRaisesRegex(FuzzingError, "byte limit"):
                workspace.add_corpus(job["job_id"], large)
            object_bytes = object_path.read_bytes()

        self.assertEqual(first.document["document_type"], CORPUS_DOCUMENT_TYPE)
        self.assertFalse(first.deduplicated)
        self.assertTrue(second.deduplicated)
        self.assertEqual(len(entries), 1)
        self.assertEqual(object_bytes, b"seed")
        self.assertNotIn(str(base), json.dumps(first.document))
        self.assertFalse(
            first.document["boundary"]["input_executed_by_twilight"]
        )

    def test_lifecycle_transitions_record_external_state_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            workspace, job = self._create_job(root)
            running = workspace.transition_job(
                job["job_id"],
                "running",
                reason="external adapter reported start",
            )
            paused = workspace.transition_job(
                job["job_id"],
                "paused",
                reason="operator paused external adapter",
            )
            completed = workspace.transition_job(
                job["job_id"],
                "completed",
                reason="external adapter reported completion",
            )
            with self.assertRaisesRegex(FuzzingError, "invalid"):
                workspace.transition_job(
                    job["job_id"],
                    "running",
                    reason="cannot restart terminal job",
                )

        self.assertEqual(running["revision"], 2)
        self.assertEqual(paused["revision"], 3)
        self.assertEqual(completed["revision"], 4)
        self.assertEqual(completed["status"], "completed")
        self.assertTrue(
            completed["boundary"]["status_is_reported_not_process_observation"]
        )
        self.assertNotIn("approval", completed["lifecycle"][-1])

    def test_crashes_preserve_occurrences_and_group_only_by_reported_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace, job = self._create_job(root)
            crash_input = base / "crash.bin"
            crash_input.write_bytes(b"crash")
            report = base / "asan.log"
            report.write_text("AddressSanitizer report", encoding="utf-8")
            first = workspace.record_crash(
                job["job_id"],
                crash_input,
                crash_type="heap-buffer-overflow",
                signature="parser.cc:42",
                exit_code=1,
                fault_address="0x41414141",
                stack_hash="a" * 64,
                report=report,
            )
            second = workspace.record_crash(
                job["job_id"],
                crash_input,
                crash_type="heap-buffer-overflow",
                signature="parser.cc:42",
                exit_code=1,
                fault_address="0x41414141",
                stack_hash="a" * 64,
            )
            crashes = workspace.list_crashes(job["job_id"])
            stored_input = root / first["input"]["relative_path"]
            stored_report = root / first["engine_report"]["relative_path"]
            stored_input_bytes = stored_input.read_bytes()
            stored_report_text = stored_report.read_text(encoding="utf-8")

        self.assertEqual(first["document_type"], CRASH_DOCUMENT_TYPE)
        self.assertNotEqual(first["crash_id"], second["crash_id"])
        self.assertEqual(
            first["bucket"]["bucket_id"],
            second["bucket"]["bucket_id"],
        )
        self.assertEqual(first["bucket"]["occurrence"], 1)
        self.assertEqual(second["bucket"]["occurrence"], 2)
        self.assertEqual(len(crashes), 2)
        self.assertEqual(stored_input_bytes, b"crash")
        self.assertEqual(stored_report_text, "AddressSanitizer report")
        self.assertFalse(first["triage"]["confirmed_vulnerability"])
        self.assertFalse(first["boundary"]["crash_reproduced_by_twilight"])
        self.assertFalse(first["boundary"]["vulnerability_confirmed"])

    def test_verification_detects_changed_missing_and_symbolic_link_files(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace, job = self._create_job(root)
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")
            corpus = workspace.add_corpus(job["job_id"], seed).document
            crash_input = base / "crash.bin"
            crash_input.write_bytes(b"boom")
            crash = workspace.record_crash(
                job["job_id"],
                crash_input,
                crash_type="access-violation",
                signature="0xc0000005:parser",
            )
            healthy = workspace.verify_job(job["job_id"])
            stored_corpus = root / corpus["object"]["relative_path"]
            if os.name != "nt":
                stored_corpus.chmod(0o600)
            stored_corpus.write_bytes(b"SEED")
            (root / crash["input"]["relative_path"]).unlink()
            link = (
                root
                / "fuzzing"
                / job["job_id"]
                / "corpus"
                / "linked.bin"
            )
            symlink_created = False
            try:
                link.symlink_to(seed)
                symlink_created = True
            except OSError:
                pass
            damaged = workspace.verify_job(job["job_id"])

        self.assertEqual(healthy["document_type"], VERIFICATION_DOCUMENT_TYPE)
        self.assertTrue(healthy["healthy"])
        self.assertFalse(damaged["healthy"])
        self.assertEqual(damaged["counts"]["changed"], 1)
        self.assertEqual(damaged["counts"]["missing"], 1)
        self.assertEqual(
            damaged["counts"]["invalid"],
            1 if symlink_created else 0,
        )
        self.assertTrue(damaged["boundary"]["read_only_verification"])
        self.assertFalse(damaged["boundary"]["files_repaired"])

    def test_workspace_move_keeps_all_references_portable(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            original = base / "original"
            workspace, job = self._create_job(original)
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")
            workspace.add_corpus(job["job_id"], seed)
            moved = base / "moved"
            shutil.move(original, moved)
            moved_workspace = FuzzingWorkspace(moved)
            verification = moved_workspace.verify_job(job["job_id"])
            jobs = moved_workspace.list_jobs()

        self.assertTrue(verification["healthy"])
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["statistics"]["corpus_entries"], 1)

    def test_all_fuzz_documents_match_evidence_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace, job = self._create_job(root)
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")
            corpus = workspace.add_corpus(job["job_id"], seed).document
            crash = workspace.record_crash(
                job["job_id"],
                seed,
                crash_type="timeout",
                signature="parser-timeout",
            )
            verification = workspace.verify_job(job["job_id"])
            listing = {
                "document_type": "twilight-fuzz-list",
                "schema_version": "1.0",
                "record_kind": "job",
                "job_id": "",
                "record_count": 1,
                "records": [job],
                "boundary": {"read_only": True},
            }
            reports = [
                inspect_evidence_document(document)
                for document in (job, corpus, crash, verification, listing)
            ]

        self.assertEqual(
            [report["detected"]["family"] for report in reports],
            [
                "fuzz-job",
                "fuzz-corpus-entry",
                "fuzz-crash",
                "fuzz-verification",
                "fuzz-list",
            ],
        )
        self.assertTrue(
            all(report["compatibility"]["compatible"] for report in reports)
        )

    def test_invalid_ids_symlinks_and_failed_creates_leave_no_job(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace = FuzzingWorkspace(root)
            with self.assertRaisesRegex(FuzzingError, "UUID"):
                workspace.load_job("../escape")
            target = base / "target.bin"
            target.write_bytes(b"x")
            link = base / "target-link.bin"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symbolic links are unavailable")
            with self.assertRaisesRegex(FuzzingError, "symbolic"):
                workspace.create_job(
                    link,
                    engine="custom",
                    harness_profile="test",
                )
            created = list((root / "fuzzing").glob("*"))

        self.assertEqual(created, [])

    def test_tampered_job_metadata_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            workspace, job = self._create_job(root)
            job_path = root / "fuzzing" / job["job_id"] / "job.json"
            original = json.loads(job_path.read_text(encoding="utf-8"))

            tampered = dict(original)
            tampered["engine"] = 123
            job_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaisesRegex(FuzzingError, "engine must be a string"):
                workspace.load_job(job["job_id"])

            tampered = dict(original)
            tampered["target"] = dict(original["target"])
            tampered["target"]["relative_path"] = "../outside.bin"
            job_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaisesRegex(FuzzingError, "identity"):
                workspace.load_job(job["job_id"])

    def test_managed_subdirectories_reject_intermediate_symbolic_links(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            workspace, job = self._create_job(root)
            outside = base / "outside"
            outside.mkdir()
            corpus_path = root / "fuzzing" / job["job_id"] / "corpus"
            try:
                corpus_path.symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest("symbolic links are unavailable")
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")

            with self.assertRaisesRegex(FuzzingError, "escapes|symbolic"):
                workspace.add_corpus(job["job_id"], seed)

            self.assertEqual(list(outside.iterdir()), [])

    def test_verification_writer_only_replaces_verification_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            workspace, job = self._create_job(base / "workspace")
            verification = workspace.verify_job(job["job_id"])
            report_path = base / "verification.json"

            first = write_fuzz_verification_json(verification, report_path)
            second = write_fuzz_verification_json(verification, report_path)
            unrelated = base / "unrelated.json"
            unrelated.write_text('{"purpose": "keep"}', encoding="utf-8")
            with self.assertRaises(FuzzingError):
                write_fuzz_verification_json(verification, unrelated)
            future = dict(verification)
            future["schema_version"] = "2.0"
            future_path = base / "future.json"
            with self.assertRaisesRegex(FuzzingError, "schema"):
                write_fuzz_verification_json(future, future_path)

            self.assertEqual(first, second)
            self.assertEqual(
                json.loads(report_path.read_text(encoding="utf-8"))[
                    "document_type"
                ],
                VERIFICATION_DOCUMENT_TYPE,
            )
            self.assertEqual(
                json.loads(unrelated.read_text(encoding="utf-8")),
                {"purpose": "keep"},
            )
            self.assertFalse(future_path.exists())


if __name__ == "__main__":
    unittest.main()
