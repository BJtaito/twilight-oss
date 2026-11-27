import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from twilight.workspace import WorkspaceLayout
from twilight.evidence_schema import inspect_evidence_document
from twilight.fuzzing import FuzzingWorkspace
from twilight.workspace_database import (
    APPLICATION_ID,
    DATABASE_NAME,
    MAX_FIELD_CHARACTERS,
    WorkspaceDatabase,
    WorkspaceDatabaseError,
)


class WorkspaceDatabaseTests(unittest.TestCase):
    def _workspace(self, root: Path) -> WorkspaceDatabase:
        WorkspaceLayout(root).initialize()
        (root / "history" / "completed.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "id": "history-one",
                    "target": "sample.exe",
                    "status": "completed",
                    "created_at": "2026-07-28T01:02:03+00:00",
                    "summary": "analysis complete",
                }
            ),
            encoding="utf-8",
        )
        (root / "history" / "invalid.json").write_text("{", encoding="utf-8")
        run = root / "runs" / "run-one"
        run.mkdir()
        (run / "run.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.1",
                    "run_id": "run-one",
                    "plugin_id": "test.plugin",
                    "target": "sample.exe",
                    "status": "success",
                    "started_at": "2026-07-28T01:03:00+00:00",
                    "message": "plugin complete",
                }
            ),
            encoding="utf-8",
        )
        dynamic = root / "dynamic" / "session-one"
        dynamic.mkdir()
        (dynamic / "session.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "session_id": "session-one",
                    "target_source": "sample.exe",
                    "status": "recorded",
                }
            ),
            encoding="utf-8",
        )
        (root / "cases" / "incident.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "name": "Incident",
                    "created_at": "2026-07-28T01:00:00+00:00",
                    "updated_at": "2026-07-28T01:04:00+00:00",
                    "analyses": [{"analysis_id": "analysis-one"}],
                }
            ),
            encoding="utf-8",
        )
        (root / "reports" / "handoff.html").write_text(
            "<html>report</html>",
            encoding="utf-8",
        )
        (root / "exports" / "evidence.json").write_text(
            '{"export":true}',
            encoding="utf-8",
        )
        return WorkspaceDatabase(root)

    def test_rebuild_indexes_authoritative_artifacts_with_relative_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            status = database.rebuild()
            records = database.list_records(limit=20)
            history = next(
                record for record in records if record.record_id == "history-one"
            )
            invalid = next(
                record
                for record in records
                if record.relative_path == "history/invalid.json"
            )
            with closing(sqlite3.connect(root / DATABASE_NAME)) as connection:
                application_id = connection.execute(
                    "PRAGMA application_id"
                ).fetchone()[0]
                user_version = connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]

        self.assertTrue(status.healthy)
        self.assertEqual(status.record_count, 7)
        self.assertEqual(
            status.counts,
            {
                "case": 1,
                "dynamic": 1,
                "export": 1,
                "history": 2,
                "report": 1,
                "run": 1,
            },
        )
        self.assertEqual(history.title, "sample.exe")
        self.assertEqual(history.relative_path, "history/completed.json")
        self.assertEqual(len(history.source_sha256), 64)
        self.assertEqual(invalid.status, "invalid")
        self.assertNotIn(str(root), invalid.relative_path)
        self.assertEqual(application_id, APPLICATION_ID)
        self.assertEqual(user_version, 2)

    def test_status_and_list_outputs_match_evidence_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            status = database.rebuild().to_dict()
            records = database.list_records(limit=3)
            listing = {
                "document_type": "twilight-workspace-index-list",
                "schema_version": "1.0",
                "workspace": str(root),
                "catalog_digest": status["catalog_digest"],
                "record_count": len(records),
                "records": [record.to_dict() for record in records],
                "boundary": {"derived_catalog": True},
            }
            status_report = inspect_evidence_document(status)
            list_report = inspect_evidence_document(listing)

        self.assertEqual(
            status_report["detected"]["family"],
            "workspace-index-status",
        )
        self.assertTrue(status_report["compatibility"]["compatible"])
        self.assertEqual(
            list_report["detected"]["family"],
            "workspace-index-list",
        )
        self.assertTrue(list_report["compatibility"]["compatible"])

    def test_vm_agent_root_result_is_preferred_for_dynamic_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            WorkspaceLayout(root).initialize()
            session = root / "dynamic" / "vm-session"
            session.mkdir()
            (session / "session.json").write_text(
                json.dumps(
                    {
                        "document_type": "twilight-vm-agent-session",
                        "schema_version": "1.0",
                        "session_id": "vm-session",
                        "backend": "vm-agent-etw",
                    }
                ),
                encoding="utf-8",
            )
            (session / "result.json").write_text(
                json.dumps(
                    {
                        "document_type": "twilight-vm-agent-result",
                        "schema_version": "1.0",
                        "session_id": "vm-session",
                        "backend": "vm-agent-etw",
                        "status": "completed",
                        "message": "ETW collected",
                        "target_sha256": "a" * 64,
                    }
                ),
                encoding="utf-8",
            )
            database = WorkspaceDatabase(root)
            database.rebuild()
            records = database.list_records(kinds=("dynamic",), limit=10)

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].title, "VM Agent ETW session")
        self.assertEqual(records[0].target, "a" * 64)
        self.assertEqual(
            records[0].relative_path,
            "dynamic/vm-session/result.json",
        )

    def test_source_verification_detects_same_size_change_and_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            database.rebuild()
            source = root / "exports" / "evidence.json"
            original_stat = source.stat()
            source.write_text('{"export":fals}', encoding="utf-8")
            os.utime(
                source,
                ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns),
            )
            (root / "reports" / "handoff.html").unlink()
            status = database.inspect(verify_sources=True)

        self.assertTrue(status.healthy)
        self.assertFalse(status.fresh)
        self.assertEqual(status.changed_count, 1)
        self.assertEqual(status.missing_count, 1)
        self.assertEqual(status.verified_count, 5)

    def test_catalog_metadata_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            database.rebuild()
            with closing(sqlite3.connect(root / DATABASE_NAME)) as connection:
                connection.execute(
                    "UPDATE records SET summary = ? WHERE relative_path = ?",
                    ("changed", "history/completed.json"),
                )
                connection.commit()
            status = database.inspect()

        self.assertFalse(status.healthy)
        self.assertIn("metadata", status.message)

    def test_catalog_fields_are_bounded_and_malformed_rows_close_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            history = root / "history" / "completed.json"
            document = json.loads(history.read_text(encoding="utf-8"))
            document["target"] = "x" * (MAX_FIELD_CHARACTERS + 100)
            history.write_text(json.dumps(document), encoding="utf-8")
            database.rebuild()
            record = next(
                item
                for item in database.list_records(kinds=("history",), limit=10)
                if item.record_id == "history-one"
            )
            with closing(sqlite3.connect(root / DATABASE_NAME)) as connection:
                connection.execute(
                    """
                    UPDATE records SET source_size_bytes = 'not-an-integer'
                    WHERE relative_path = 'history/completed.json'
                    """
                )
                connection.commit()
            status = database.inspect()

        self.assertEqual(len(record.title), MAX_FIELD_CHARACTERS)
        self.assertEqual(len(record.target), MAX_FIELD_CHARACTERS)
        self.assertFalse(status.healthy)
        self.assertIn("invalid record values", status.message)

    def test_every_sqlite_connection_is_explicitly_closed(self):
        original_connect = sqlite3.connect
        created: list[sqlite3.Connection] = []

        class TrackingConnection(sqlite3.Connection):
            explicitly_closed = False

            def close(self):
                self.explicitly_closed = True
                return super().close()

        def connect(*args, **kwargs):
            kwargs["factory"] = TrackingConnection
            connection = original_connect(*args, **kwargs)
            created.append(connection)
            return connection

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            with patch(
                "twilight.workspace_database.sqlite3.connect",
                side_effect=connect,
            ):
                database = self._workspace(root)
                database.rebuild()
                database.inspect(verify_sources=True)
                database.list_records(limit=2)

        self.assertGreater(len(created), 0)
        self.assertTrue(
            all(
                isinstance(connection, TrackingConnection)
                and connection.explicitly_closed
                for connection in created
            )
        )

    def test_failed_bounded_rebuild_keeps_the_previous_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            before = database.inspect()
            with self.assertRaisesRegex(WorkspaceDatabaseError, "record limit"):
                database.rebuild(max_records=1)
            after = database.inspect()
            temporary = list(root.glob(f".{DATABASE_NAME}.*.tmp"))

        self.assertTrue(before.healthy)
        self.assertEqual(before.record_count, 0)
        self.assertTrue(after.healthy)
        self.assertEqual(after.record_count, 0)
        self.assertEqual(temporary, [])

    def test_catalog_survives_workspace_move_because_paths_are_relative(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            original = base / "original"
            database = self._workspace(original)
            database.rebuild()
            moved = base / "moved"
            shutil.move(original, moved)
            moved_database = WorkspaceDatabase(moved)
            status = moved_database.inspect(verify_sources=True)
            records = moved_database.list_records(kinds=("case",))

        self.assertTrue(status.healthy)
        self.assertTrue(status.fresh)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].relative_path, "cases/incident.json")

    def test_fuzzing_records_are_indexed_and_schema_one_rebuilds_to_two(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "workspace"
            database = self._workspace(root)
            target = base / "target.exe"
            target.write_bytes(b"MZ-target")
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")
            fuzzing = FuzzingWorkspace(root)
            job = fuzzing.create_job(
                target,
                engine="libfuzzer",
                harness_profile="parser",
            )
            fuzzing.add_corpus(job["job_id"], seed)
            fuzzing.record_crash(
                job["job_id"],
                seed,
                crash_type="timeout",
                signature="parser-timeout",
            )
            current = database.rebuild()
            records = database.list_records(
                kinds=("fuzz-job", "fuzz-corpus", "fuzz-crash"),
                limit=10,
            )
            with closing(sqlite3.connect(root / DATABASE_NAME)) as connection:
                connection.execute("PRAGMA user_version = 1")
                connection.commit()
            legacy = database.inspect(verify_sources=True)
            upgraded = database.rebuild()

        self.assertEqual(current.database_schema_version, 2)
        self.assertEqual(current.record_count, 10)
        self.assertEqual(
            {record.kind for record in records},
            {"fuzz-job", "fuzz-corpus", "fuzz-crash"},
        )
        self.assertTrue(legacy.healthy)
        self.assertFalse(legacy.fresh)
        self.assertEqual(legacy.database_schema_version, 1)
        self.assertIn("requires a rebuild", legacy.message)
        self.assertTrue(upgraded.fresh)
        self.assertEqual(upgraded.database_schema_version, 2)

    def test_initialize_does_not_claim_an_unrelated_sqlite_database(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            root.mkdir()
            database_path = root / DATABASE_NAME
            with closing(sqlite3.connect(database_path)) as connection:
                connection.execute("CREATE TABLE unrelated (value TEXT)")
                connection.execute("INSERT INTO unrelated VALUES ('preserved')")
                connection.commit()
            with self.assertRaisesRegex(
                WorkspaceDatabaseError,
                "not a supported TWILIGHT catalog",
            ):
                WorkspaceDatabase(root).initialize()
            with self.assertRaisesRegex(
                WorkspaceDatabaseError,
                "explicitly approve",
            ):
                WorkspaceDatabase(root).rebuild()
            with closing(sqlite3.connect(database_path)) as connection:
                value = connection.execute(
                    "SELECT value FROM unrelated"
                ).fetchone()[0]
            replacement = WorkspaceDatabase(root).rebuild(replace_invalid=True)
            with closing(sqlite3.connect(database_path)) as connection:
                unrelated_table = connection.execute(
                    """
                    SELECT COUNT(*) FROM sqlite_master
                    WHERE type = 'table' AND name = 'unrelated'
                    """
                ).fetchone()[0]

        self.assertEqual(value, "preserved")
        self.assertTrue(replacement.healthy)
        self.assertEqual(unrelated_table, 0)

    def test_missing_status_is_read_only_and_unknown_filters_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = WorkspaceDatabase(root)
            status = database.inspect()
            self.assertFalse(status.exists)
            self.assertFalse(root.exists())
            WorkspaceLayout(root).initialize()
            with self.assertRaisesRegex(WorkspaceDatabaseError, "unknown"):
                database.list_records(kinds=("secret",))

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_rebuild_skips_symbolic_link_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            database = self._workspace(root)
            outside = Path(directory) / "outside.json"
            outside.write_text('{"outside":true}', encoding="utf-8")
            linked = root / "exports" / "linked.json"
            try:
                linked.symlink_to(outside)
            except OSError as exc:
                self.skipTest(f"symbolic links unavailable: {exc}")
            status = database.rebuild()
            paths = {
                record.relative_path for record in database.list_records(limit=20)
            }

        self.assertEqual(status.record_count, 7)
        self.assertNotIn("exports/linked.json", paths)


if __name__ == "__main__":
    unittest.main()
