import io
import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
import zipfile
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from twilight.authenticode import WinTrustObservation, verify_authenticode
from twilight.cli import main


class ToolCliTests(unittest.TestCase):
    def _write_package(self, root: Path, version: str = "0.1.0a54") -> None:
        payload = b"package cli test"
        target = root / "TwilightCLI" / "TwilightCLI.exe"
        target.parent.mkdir(parents=True)
        target.write_bytes(payload)
        (root / "PACKAGE_MANIFEST.json").write_text(
            json.dumps(
                {
                    "document_type": "twilight-package-manifest",
                    "schema_version": "1.0",
                    "package_id": "Twilight-windows-test",
                    "twilight_version": version,
                    "source_commit": "b" * 40,
                    "architecture": "windows-x64",
                    "files": [
                        {
                            "path": "TwilightCLI/TwilightCLI.exe",
                            "bytes": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    def test_package_verify_and_install_commands_use_verified_local_files(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base / "source"
            source.mkdir()
            self._write_package(source)
            health = base / "health.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "package-verify",
                        str(source),
                        "--json-report",
                        str(health),
                    ]
                )
            self.assertEqual(exit_code, 0)
            self.assertIn("Package Health", stdout.getvalue())
            self.assertTrue(
                json.loads(health.read_text(encoding="utf-8"))["healthy"]
            )

            installation = base / "installed"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                exit_code = main(
                    ["package-install", str(source), str(installation)]
                )
            self.assertEqual(exit_code, 0)
            self.assertTrue(
                (installation / "TwilightCLI" / "TwilightCLI.exe").is_file()
            )

    def test_package_signature_verification_requires_fresh_explicit_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self._write_package(source)
            for arguments, expected in (
                (
                    [
                        "package-verify",
                        str(source),
                        "--verify-package-signatures",
                    ],
                    "--approve-package-trust",
                ),
                (
                    [
                        "package-verify",
                        str(source),
                        "--approve-package-trust",
                    ],
                    "--verify-package-signatures",
                ),
                (
                    [
                        "package-verify",
                        str(source),
                        "--approve-package-revocation-network",
                    ],
                    "--verify-package-signatures",
                ),
            ):
                stderr = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                    exit_code = main(arguments)
                self.assertEqual(exit_code, 2)
                self.assertIn(expected, stderr.getvalue())

    def test_analyze_vm_agent_flags_reach_the_shared_application_service(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.exe"
            target.write_bytes(b"MZ" + b"\0" * 126)
            profile = root / "vm-agent-profile.json"
            profile.write_text("{}", encoding="utf-8")
            dynamic = {
                "document_type": "twilight-vm-agent-result",
                "schema_version": "1.0",
                "backend": "vm-agent-etw",
                "status": "completed",
                "message": "test",
                "network_enabled": False,
                "events": [],
                "processes": [],
                "file_changes": [],
                "file_io": [],
                "thread_events": [],
                "handle_events": [],
                "limitations": [],
            }
            with patch(
                "twilight.application.run_vm_agent_analysis",
                return_value=dynamic,
            ) as run:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    exit_code = main(
                        [
                            "analyze",
                            str(target),
                            "--dynamic-vm-agent",
                            "--vm-agent-profile",
                            str(profile),
                            "--approve-dynamic-execution",
                            "--dynamic-anti-debug",
                            "--approve-dynamic-anti-debug",
                            "--workspace",
                            str(root / "workspace"),
                            "--json",
                        ]
                    )
        self.assertEqual(exit_code, 0)
        self.assertEqual(run.call_args.kwargs["profile_path"], profile)
        self.assertTrue(run.call_args.kwargs["approve_execution"])
        self.assertTrue(run.call_args.kwargs["observe_anti_debug"])
        self.assertTrue(
            run.call_args.kwargs["approve_anti_debug_observation"]
        )

    def test_package_stage_command_rejects_archive_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base / "source"
            source.mkdir()
            self._write_package(source)
            archive = base / "unsafe.zip"
            with zipfile.ZipFile(archive, "w") as output:
                output.write(
                    source / "PACKAGE_MANIFEST.json",
                    "Bundle/PACKAGE_MANIFEST.json",
                )
                output.writestr("Bundle/../escaped.txt", "blocked")
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                exit_code = main(
                    ["package-stage", str(archive), str(base / "stage")]
                )
            self.assertEqual(exit_code, 2)
            self.assertIn("traversal", stderr.getvalue())
            self.assertFalse((base / "escaped.txt").exists())

    def test_update_commands_require_fresh_approvals_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check_report = root / "check.json"
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                check_exit = main(
                    [
                        "update",
                        "check",
                        "--json",
                        "--json-report",
                        str(check_report),
                    ]
                )
            check = json.loads(stdout.getvalue())

            destination = root / "stage"
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                stage_exit = main(
                    [
                        "update",
                        "stage",
                        str(destination),
                        "--approve-network",
                        "--approve-download",
                        "--json",
                    ]
                )
            stage = json.loads(stdout.getvalue())
            destination_existed = destination.exists()
            stored_check = json.loads(check_report.read_text())

        self.assertEqual((check_exit, stage_exit), (3, 3))
        self.assertEqual(check["status"], "blocked")
        self.assertFalse(check["boundary"]["network_requested"])
        self.assertEqual(stage["status"], "blocked")
        self.assertFalse(stage["boundary"]["network_requested"])
        self.assertFalse(destination_existed)
        self.assertEqual(
            stored_check["document_type"],
            "twilight-update-check",
        )

    def test_update_check_prints_official_manual_download_and_assets(self):
        from test_updates import _manual_release, _release_client

        stdout = io.StringIO()
        client = _release_client(_manual_release())
        with (
            patch("twilight.cli.__version__", "0.2.0b49"),
            patch("twilight.updates.GitHubUpdateClient", return_value=client),
            redirect_stdout(stdout),
        ):
            self.assertEqual(main(["update", "check", "--approve-network"]), 0)

        output = stdout.getvalue()
        self.assertIn("manual-download", output)
        self.assertIn("https://github.com/BJtaito/twilight-oss/releases/tag/v0.2.0b50", output)
        self.assertIn("Twilight-windows-x64-0.2.0b50.zip.sha256", output)

    def test_update_check_explains_private_feed_without_printing_credentials(self):
        import urllib.error
        from unittest.mock import Mock

        from twilight.updates import GitHubUpdateClient

        fixture_token = "invalid-fixture-token"
        stderr = io.StringIO()
        opener = Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://api.github.com/", 404, fixture_token, {}, None
        )
        client = GitHubUpdateClient(opener=opener, token=fixture_token)
        with (
            patch("twilight.updates.UPDATE_FEED_REQUIRES_TOKEN", True),
            patch("twilight.updates.GitHubUpdateClient", return_value=client),
            redirect_stderr(stderr),
        ):
            self.assertEqual(main(["update", "check", "--approve-network"]), 2)

        output = stderr.getvalue()
        self.assertIn("HTTP 404", output)
        self.assertIn("TWILIGHT_GITHUB_TOKEN", output)
        self.assertIn("https://github.com/BJtaito/twilight-oss/releases", output)
        self.assertNotIn(fixture_token, output)

    def test_source_build_commands_create_and_verify_deterministic_archive(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "source.zip"
            report = Path(directory) / "source-report.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                lock_exit = main(
                    [
                        "source-build",
                        "lock-check",
                        str(root),
                        "--profile",
                        "runtime",
                    ]
                )
                archive_exit = main(
                    [
                        "source-build",
                        "archive",
                        str(root),
                        str(archive),
                    ]
                )
                verify_exit = main(
                    [
                        "source-build",
                        "verify",
                        str(archive),
                        "--source-root",
                        str(root),
                        "--json-report",
                        str(report),
                    ]
                )

            self.assertEqual((lock_exit, archive_exit, verify_exit), (0, 0, 0))
            document = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(
                document["document_type"],
                "twilight-source-build-report",
            )
            self.assertTrue(document["healthy"])

    def test_failed_analyze_records_structured_recovery_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing = root / "missing.bin"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "analyze",
                        str(missing),
                        "--workspace",
                        str(root),
                    ]
                )

            self.assertEqual(exit_code, 2)
            self.assertIn("target_missing", stderr.getvalue())
            entries = list((root / "history").glob("*.json"))
            self.assertEqual(len(entries), 1)
            payload = json.loads(entries[0].read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "failed")
            self.assertEqual(payload["failure"]["category"], "target_missing")
            self.assertEqual(
                payload["failure"]["stage"], "분석 대상을 확인하는 중"
            )
            self.assertEqual(payload["failure"]["progress_percent"], 5)

    def test_install_without_approval_is_blocked_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "tools",
                        "install",
                        "projectdiscovery.nuclei",
                        "--tool-root",
                        directory,
                    ]
                )
        self.assertEqual(exit_code, 3)
        self.assertIn("blocked", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

    def test_quick_triage_can_write_html_report_without_integrated_plugins(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.txt"
            target.write_text("safe report test", encoding="utf-8")
            report = Path(directory) / "report.html"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(["analyze", str(target), "--html-report", str(report)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(report.exists())
            self.assertIn("HTML investigation report", stderr.getvalue())
            self.assertIn("TWILIGHT Investigation Report", report.read_text(encoding="utf-8"))

    def test_quick_triage_can_write_portable_json_report(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.txt"
            target.write_text("json report test", encoding="utf-8")
            report = Path(directory) / "report.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(["analyze", str(target), "--json-report", str(report)])
            self.assertEqual(exit_code, 0)
            self.assertIn("JSON investigation report", stderr.getvalue())
            self.assertIn(
                '"document_type": "twilight-investigation-report"',
                report.read_text(encoding="utf-8"),
            )

    def test_case_report_command_exports_html_and_json_handoff(self):
        with tempfile.TemporaryDirectory() as directory:
            case_file = Path(directory) / "incident.twilight-case.json"
            case_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "name": "CLI case",
                        "analyses": [],
                    }
                ),
                encoding="utf-8",
            )
            html_report = Path(directory) / "case.html"
            json_report = Path(directory) / "case-handoff.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "case-report",
                        str(case_file),
                        "--html-report",
                        str(html_report),
                        "--json-report",
                        str(json_report),
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertIn("TWILIGHT Case Handoff: CLI case", stdout.getvalue())
            self.assertIn("HTML case handoff report", stderr.getvalue())
            self.assertIn("JSON case handoff report", stderr.getvalue())
            self.assertIn("TWILIGHT Case Handoff", html_report.read_text(encoding="utf-8"))
            payload = json.loads(json_report.read_text(encoding="utf-8"))
            self.assertEqual(payload["document_type"], "twilight-case-handoff-report")
            self.assertEqual(len(payload["source_case"]["sha256"]), 64)

    def test_case_verify_command_rechecks_relative_target_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"verified artifact")
            case_file = root / "incident.twilight-case.json"
            case_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "name": "CLI integrity",
                        "analyses": [
                            {
                                "analysis_id": "one",
                                "target": {
                                    "path": "sample.bin",
                                    "sha256": hashlib.sha256(
                                        target.read_bytes()
                                    ).hexdigest(),
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            json_report = root / "case-integrity.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "case-verify",
                        str(case_file),
                        "--json-report",
                        str(json_report),
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertIn("TWILIGHT Case Integrity", stdout.getvalue())
            self.assertIn("JSON case integrity report", stderr.getvalue())
            payload = json.loads(json_report.read_text(encoding="utf-8"))
            self.assertEqual(
                payload["document_type"], "twilight-case-integrity-report"
            )
            self.assertEqual(payload["counts"]["verified"], 1)

    def test_recovery_report_command_exports_redacted_terminal_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            history = root / "history"
            history.mkdir()
            (history / "failed.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "id": "failed-one",
                        "target": str(root / "missing.bin"),
                        "status": "failed",
                        "created_at": "2026-07-28T00:00:00+00:00",
                        "summary": "cannot find the file",
                    }
                ),
                encoding="utf-8",
            )
            json_report = root / "recovery.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "recovery-report",
                        str(root),
                        "--json-report",
                        str(json_report),
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertIn("TWILIGHT Recovery", stdout.getvalue())
            self.assertIn("JSON recovery report", stderr.getvalue())
            payload = json.loads(json_report.read_text(encoding="utf-8"))
            self.assertEqual(payload["document_type"], "twilight-recovery-report")
            self.assertEqual(payload["counts"]["failed"], 1)
            self.assertIn("%WORKSPACE%", payload["entries"][0]["target"])

    def test_workspace_index_rebuild_list_and_source_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "workspace"
            history = workspace / "history"
            history.mkdir(parents=True)
            source = history / "completed.json"
            source.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "id": "completed-one",
                        "target": "sample.exe",
                        "status": "completed",
                        "created_at": "2026-07-28T00:00:00+00:00",
                        "summary": "complete",
                    }
                ),
                encoding="utf-8",
            )
            rebuild_stdout = io.StringIO()
            with redirect_stdout(rebuild_stdout), redirect_stderr(io.StringIO()):
                rebuilt = main(
                    ["workspace-index", "rebuild", str(workspace), "--json"]
                )
            rebuild_document = json.loads(rebuild_stdout.getvalue())

            list_stdout = io.StringIO()
            with redirect_stdout(list_stdout), redirect_stderr(io.StringIO()):
                listed = main(
                    [
                        "workspace-index",
                        "list",
                        str(workspace),
                        "--kind",
                        "history",
                        "--json",
                    ]
                )
            list_document = json.loads(list_stdout.getvalue())

            source.write_text(
                source.read_text(encoding="utf-8").replace(
                    '"summary": "complete"',
                    '"summary": "modified"',
                ),
                encoding="utf-8",
            )
            status_stdout = io.StringIO()
            with redirect_stdout(status_stdout), redirect_stderr(io.StringIO()):
                checked = main(
                    [
                        "workspace-index",
                        "status",
                        str(workspace),
                        "--verify-sources",
                        "--json",
                    ]
                )
            status_document = json.loads(status_stdout.getvalue())

        self.assertEqual((rebuilt, listed), (0, 0))
        self.assertEqual(
            rebuild_document["document_type"],
            "twilight-workspace-index-status",
        )
        self.assertEqual(rebuild_document["database_schema_version"], 2)
        self.assertEqual(
            list_document["document_type"],
            "twilight-workspace-index-list",
        )
        self.assertEqual(list_document["records"][0]["record_id"], "completed-one")
        self.assertFalse(
            list_document["boundary"]["authoritative_evidence_stored_in_sqlite"]
        )
        self.assertEqual(checked, 2)
        self.assertTrue(status_document["healthy"])
        self.assertFalse(status_document["fresh"])
        self.assertEqual(status_document["changed_count"], 1)

    def test_workspace_index_requires_explicit_invalid_database_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "workspace"
            workspace.mkdir()
            database_path = workspace / "workspace.sqlite3"
            with closing(sqlite3.connect(database_path)) as connection:
                connection.execute("CREATE TABLE unrelated (value TEXT)")
                connection.execute("INSERT INTO unrelated VALUES ('preserved')")
                connection.commit()

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                refused = main(["workspace-index", "rebuild", str(workspace)])
            with closing(sqlite3.connect(database_path)) as connection:
                preserved = connection.execute(
                    "SELECT value FROM unrelated"
                ).fetchone()[0]

            replace_stdout = io.StringIO()
            with redirect_stdout(replace_stdout), redirect_stderr(io.StringIO()):
                replaced = main(
                    [
                        "workspace-index",
                        "rebuild",
                        str(workspace),
                        "--replace-invalid-index",
                        "--json",
                    ]
                )
            replacement = json.loads(replace_stdout.getvalue())

        self.assertEqual(refused, 2)
        self.assertEqual(preserved, "preserved")
        self.assertEqual(replaced, 0)
        self.assertTrue(replacement["healthy"])

    def test_fuzz_job_corpus_crash_transition_and_verification_commands(self):
        def invoke(arguments):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(arguments)
            return exit_code, stdout.getvalue(), stderr.getvalue()

        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            workspace = base / "workspace"
            target = base / "target.exe"
            target.write_bytes(b"MZ-target")
            seed = base / "seed.bin"
            seed.write_bytes(b"seed")
            crash_input = base / "crash.bin"
            crash_input.write_bytes(b"crash")

            created, output, _ = invoke(
                [
                    "fuzz",
                    "job-create",
                    str(workspace),
                    str(target),
                    "--engine",
                    "libfuzzer",
                    "--harness-profile",
                    "parser",
                    "--max-input-bytes",
                    "64",
                    "--json",
                ]
            )
            job = json.loads(output)
            job_id = job["job_id"]
            corpus_added, output, _ = invoke(
                [
                    "fuzz",
                    "corpus-add",
                    str(workspace),
                    job_id,
                    str(seed),
                    "--json",
                ]
            )
            corpus = json.loads(output)
            deduplicated, output, _ = invoke(
                [
                    "fuzz",
                    "corpus-add",
                    str(workspace),
                    job_id,
                    str(seed),
                    "--json",
                ]
            )
            duplicate = json.loads(output)
            crash_recorded, output, _ = invoke(
                [
                    "fuzz",
                    "crash-record",
                    str(workspace),
                    job_id,
                    str(crash_input),
                    "--crash-type",
                    "access-violation",
                    "--signature",
                    "parser:42",
                    "--json",
                ]
            )
            crash = json.loads(output)
            running, _, _ = invoke(
                [
                    "fuzz",
                    "job-transition",
                    str(workspace),
                    job_id,
                    "running",
                    "--reason",
                    "external adapter started",
                ]
            )
            verification_report = workspace / "exports" / "fuzz-verification.json"
            verified, output, _ = invoke(
                [
                    "fuzz",
                    "verify",
                    str(workspace),
                    job_id,
                    "--json-report",
                    str(verification_report),
                    "--json",
                ]
            )
            verification = json.loads(output)
            stored_verification = json.loads(
                verification_report.read_text(encoding="utf-8")
            )
            listed, output, _ = invoke(
                ["fuzz", "job-list", str(workspace), "--json"]
            )
            listing = json.loads(output)
            stored_corpus = workspace / corpus["object"]["relative_path"]
            if os.name != "nt":
                stored_corpus.chmod(0o600)
            stored_corpus.write_bytes(b"SEED")
            changed, output, _ = invoke(
                ["fuzz", "verify", str(workspace), job_id, "--json"]
            )
            changed_verification = json.loads(output)

        self.assertEqual(
            (
                created,
                corpus_added,
                deduplicated,
                crash_recorded,
                running,
                verified,
                listed,
            ),
            (0, 0, 0, 0, 0, 0, 0),
        )
        self.assertEqual(job["document_type"], "twilight-fuzz-job")
        self.assertEqual(corpus["document_type"], "twilight-fuzz-corpus-entry")
        self.assertFalse(corpus["operation"]["deduplicated"])
        self.assertTrue(duplicate["operation"]["deduplicated"])
        self.assertEqual(crash["document_type"], "twilight-fuzz-crash")
        self.assertFalse(crash["boundary"]["vulnerability_confirmed"])
        self.assertTrue(verification["healthy"])
        self.assertEqual(
            stored_verification["document_type"],
            "twilight-fuzz-verification",
        )
        self.assertEqual(listing["record_count"], 1)
        self.assertEqual(changed, 2)
        self.assertFalse(changed_verification["healthy"])

    def test_authenticode_command_requires_approval_and_writes_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            target = base / "sample.exe"
            target.write_bytes(b"MZ-sample")
            report = base / "authenticode.json"
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted",
                ),
            )
            stdout = io.StringIO()
            with patch(
                "twilight.cli.verify_authenticode",
                return_value=document,
            ) as verify:
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    exit_code = main(
                        [
                            "authenticode",
                            "verify",
                            str(target),
                            "--approve-offline-trust",
                            "--json-report",
                            str(report),
                            "--json",
                        ]
                    )
            report_document = json.loads(report.read_text(encoding="utf-8"))

            refused_stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(refused_stderr):
                refused = main(
                    ["authenticode", "verify", str(target)]
                )

        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(stdout.getvalue()), document)
        self.assertEqual(report_document, document)
        verify.assert_called_once_with(
            target,
            approve_trust_verification=True,
            approve_network_access=False,
            policy=None,
        )
        self.assertEqual(refused, 2)
        self.assertIn("fresh approval", refused_stderr.getvalue())

    def test_workspace_retention_requires_preview_and_fresh_cleanup_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            workspace = base / "workspace"
            history = workspace / "history"
            history.mkdir(parents=True)
            for name in ("runs", "dynamic", "cases", "reports", "exports"):
                (workspace / name).mkdir()
            failed = history / "failed.json"
            failed.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "id": "failed",
                        "target": "missing.bin",
                        "status": "failed",
                        "created_at": "2026-01-01T00:00:00+00:00",
                        "summary": "missing",
                    }
                ),
                encoding="utf-8",
            )
            old = time.time() - (10 * 86400)
            os.utime(failed, (old, old))
            plan_path = base / "retention-plan.json"
            result_path = base / "retention-result.json"

            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                exit_code = main(
                    [
                        "workspace-retention",
                        "plan",
                        str(workspace),
                        "--terminal-days",
                        "1",
                        "--json-report",
                        str(plan_path),
                    ]
                )
            self.assertEqual(exit_code, 0)
            self.assertTrue(failed.exists())
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertEqual(
                plan["document_type"], "twilight-workspace-retention-plan"
            )
            self.assertEqual(plan["scan"]["candidate_count"], 1)

            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                blocked = main(
                    [
                        "workspace-retention",
                        "apply",
                        str(workspace),
                        str(plan_path),
                    ]
                )
            self.assertEqual(blocked, 3)
            self.assertTrue(failed.exists())

            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                applied = main(
                    [
                        "workspace-retention",
                        "apply",
                        str(workspace),
                        str(plan_path),
                        "--approve-cleanup",
                        "--json-report",
                        str(result_path),
                    ]
                )
            self.assertEqual(applied, 0)
            self.assertFalse(failed.exists())
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertEqual(
                result["document_type"],
                "twilight-workspace-retention-result",
            )
            self.assertEqual(result["counts"]["removed"], 1)

    def test_schema_check_exports_compatibility_and_rejects_future_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case_file = root / "case.json"
            case_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "name": "CLI compatibility",
                        "analyses": [],
                    }
                ),
                encoding="utf-8",
            )
            report_file = root / "compatibility.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "schema-check",
                        str(case_file),
                        "--json-report",
                        str(report_file),
                    ]
                )
            self.assertEqual(exit_code, 0)
            self.assertIn("Evidence Compatibility", stdout.getvalue())
            self.assertIn(
                "JSON evidence compatibility report", stderr.getvalue()
            )
            report = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(
                report["document_type"],
                "twilight-evidence-compatibility-report",
            )
            self.assertTrue(report["compatibility"]["compatible"])
            before = case_file.read_bytes()
            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                exit_code = main(
                    [
                        "schema-check",
                        str(case_file),
                        "--json-report",
                        str(case_file),
                    ]
                )
            self.assertEqual(exit_code, 2)
            self.assertEqual(case_file.read_bytes(), before)

            case_file.write_text(
                json.dumps(
                    {
                        "schema_version": "2.0",
                        "name": "Future case",
                        "analyses": [],
                    }
                ),
                encoding="utf-8",
            )
            future_before = case_file.read_bytes()
            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                exit_code = main(["schema-check", str(case_file)])
            self.assertEqual(exit_code, 2)
            self.assertEqual(case_file.read_bytes(), future_before)
            self.assertNotEqual(before, future_before)

    def test_policy_commands_list_export_validate_and_schema_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                exit_code = main(["policy", "list", "--json"])
            self.assertEqual(exit_code, 0)
            policies = json.loads(stdout.getvalue())
            self.assertEqual(len(policies), 5)
            self.assertTrue(
                all(
                    not item["approval_policy"]["stored_approvals"]
                    for item in policies
                )
            )

            exported = root / "safe-static.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                self.assertEqual(
                    main(
                        [
                            "policy",
                            "export",
                            "safe-static",
                            str(exported),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(["policy", "validate", str(exported)]),
                    0,
                )
                self.assertEqual(main(["schema-check", str(exported)]), 0)
            document = json.loads(exported.read_text(encoding="utf-8"))
            self.assertEqual(
                document["document_type"], "twilight-analysis-policy"
            )
            self.assertEqual(len(document["policy_digest"]), 64)

    def test_analyze_policy_records_digests_without_restoring_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.txt"
            target.write_text("policy cli test", encoding="utf-8")
            report = root / "report.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(
                io.StringIO()
            ):
                exit_code = main(
                    [
                        "analyze",
                        str(target),
                        "--policy",
                        "safe-static",
                        "--workspace",
                        str(root / "workspace"),
                        "--json-report",
                        str(report),
                    ]
                )
            self.assertEqual(exit_code, 0)
            document = json.loads(report.read_text(encoding="utf-8"))
            snapshot = document["analysis"]["analysis_policy"]
            self.assertEqual(snapshot["name"], "Safe Static")
            self.assertEqual(len(snapshot["policy_digest"]), 64)
            self.assertEqual(len(snapshot["run_configuration_digest"]), 64)
            self.assertFalse(any(snapshot["run_authorizations"].values()))
            self.assertTrue(snapshot["replay_requires_fresh_approval"])

    def test_policy_with_stored_approval_is_rejected_without_target_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / "unsafe.json"
            policy.write_text(
                json.dumps(
                    {
                        "document_type": "twilight-analysis-policy",
                        "schema_version": "1.0",
                        "name": "Unsafe",
                        "description": "",
                        "applicable_targets": ["any"],
                        "options": {"approve_network": True},
                    }
                ),
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "analyze",
                        str(root / "missing.bin"),
                        "--policy",
                        str(policy),
                        "--workspace",
                        str(root / "workspaces"),
                    ]
                )
            self.assertEqual(exit_code, 2)
            self.assertIn("analysis policy failed", stderr.getvalue())
            self.assertFalse((root / "workspaces").exists())


if __name__ == "__main__":
    unittest.main()
