from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from twilight.dynamic_anti_debug import (
    ATTESTATION_DOCUMENT_TYPE as ANTI_DEBUG_ATTESTATION_DOCUMENT_TYPE,
    OBSERVER as ANTI_DEBUG_OBSERVER,
    SCHEMA_VERSION as ANTI_DEBUG_SCHEMA_VERSION,
)
from twilight.evidence_schema import inspect_evidence_file
from twilight.vm_agent import (
    ATTESTATION_DOCUMENT_TYPE,
    PROFILE_DOCUMENT_TYPE,
    SCHEMA_VERSION,
    VmAgentError,
    detect_vm_agent,
    load_vm_agent_profile,
    run_vm_agent_analysis,
)


class VmAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.target = self.root / "sample.exe"
        self.target.write_bytes(b"MZ" + bytes(range(64)))
        self.adapter = self.root / ("adapter.exe" if os.name == "nt" else "adapter")
        self.adapter.write_bytes(b"measured vm adapter")
        if os.name != "nt":
            self.adapter.chmod(0o700)
        self.agent_sha256 = hashlib.sha256(b"guest agent").hexdigest()
        self.profile_path = self.root / "vm-agent-profile.json"
        self._write_profile()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_profile(self, **updates: Any) -> None:
        document = {
            "document_type": PROFILE_DOCUMENT_TYPE,
            "schema_version": SCHEMA_VERSION,
            "name": "malware-lab",
            "adapter": str(self.adapter),
            "adapter_sha256": _sha256(self.adapter),
            "profile": "windows-11-lab",
            "snapshot": "clean-v3",
            "agent_version": "1.0.0",
            "agent_sha256": self.agent_sha256,
        }
        document.update(updates)
        self.profile_path.write_text(json.dumps(document), encoding="utf-8")

    def _events(self) -> list[dict[str, Any]]:
        base = {
            "timestamp": "2026-07-30T12:00:00Z",
            "provider": "Microsoft-Windows-Kernel-Process",
            "process": r"C:\sample.exe",
            "pid": 4242,
            "process_guid": "{sample}",
        }
        return [
            {
                **base,
                "sequence": 1,
                "event_id": 1,
                "category": "process",
                "action": "process_created",
                "parent_pid": 4,
                "target": r"C:\twilight\sample.exe",
                "detail": "sample.exe",
            },
            {
                **base,
                "sequence": 2,
                "provider": "Microsoft-Windows-Kernel-File",
                "event_id": 12,
                "category": "file",
                "action": "file_read",
                "target": r"C:\Windows\System32\kernel32.dll",
                "bytes": 4096,
            },
            {
                **base,
                "sequence": 3,
                "provider": "Microsoft-Windows-Kernel-File",
                "event_id": 14,
                "category": "file",
                "action": "file_written",
                "target": r"C:\Users\Public\drop.bin",
                "bytes": 128,
            },
            {
                **base,
                "sequence": 4,
                "provider": "Microsoft-Windows-Kernel-Thread",
                "event_id": 3,
                "category": "thread",
                "action": "thread_started",
                "tid": 5000,
                "target": "start=0x401000",
            },
            {
                **base,
                "sequence": 5,
                "provider": "Microsoft-Windows-Kernel-Object",
                "event_id": 33,
                "category": "handle",
                "action": "handle_created",
                "handle": "0x88",
                "object_type": "File",
                "target": r"\Device\HarddiskVolume3\temp.bin",
                "access": "0x12019f",
            },
        ]

    def _anti_debug_observations(self) -> list[dict[str, Any]]:
        return [
            {
                "sequence": 1,
                "timestamp": "2026-07-30T12:00:01Z",
                "action": "debugger_presence_queried",
                "process": "sample.exe",
                "pid": 4242,
                "tid": 5000,
                "process_guid": "{sample}",
                "api": "kernel32!IsDebuggerPresent",
                "outcome": "false",
                "status": "success",
            },
            {
                "sequence": 2,
                "timestamp": "2026-07-30T12:00:02Z",
                "action": "thread_hide_requested",
                "process": "sample.exe",
                "pid": 4242,
                "tid": 5000,
                "process_guid": "{sample}",
                "api": "ntdll!NtSetInformationThread",
                "outcome": "ThreadHideFromDebugger",
                "status": "0x00000000",
            },
        ]

    def _runner(
        self,
        *,
        events: list[Any] | None = None,
        anti_debug_observations: list[Any] | None = None,
        anti_debug_attestation_updates: dict[str, Any] | None = None,
        anti_debug_raw_symlink: bool = False,
        mutate_request: bool = False,
        mutate_anti_debug_request: bool = False,
        mutate_staged_target: bool = False,
        mutate_adapter: bool = False,
        attestation_updates: dict[str, Any] | None = None,
        raw_symlink: bool = False,
        reserve_result_path: bool = False,
        reserve_anti_debug_result_path: bool = False,
        status: str = "completed",
        exit_code: int | None = 0,
    ):
        rows = self._events() if events is None else events

        def run(command, cwd, environment, timeout_seconds, cancelled):
            self.assertNotIn(str(self.target), command)
            self.assertEqual(environment["TWILIGHT_VM_AGENT_PROTOCOL"], "1.0")
            request_path = Path(command[command.index("--request") + 1])
            attestation_path = Path(command[command.index("--attestation") + 1])
            request = json.loads(request_path.read_text(encoding="utf-8"))
            output = cwd / "output" / "etw-events.jsonl"
            payload = b"".join(
                json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n"
                for row in rows
            )
            if raw_symlink:
                outside = self.root / "outside.jsonl"
                outside.write_bytes(payload)
                output.symlink_to(outside)
            else:
                output.write_bytes(payload)
            raw_sha = hashlib.sha256(payload).hexdigest()
            attestation = {
                "document_type": ATTESTATION_DOCUMENT_TYPE,
                "schema_version": SCHEMA_VERSION,
                "request_digest": request["request_digest"],
                "status": "completed",
                "target_exit_code": 0,
                "snapshot_restored": True,
                "network_mode": request["network_mode"],
                "original_target_mounted": False,
                "target_sha256": request["target_sha256"],
                "profile": request["profile"],
                "snapshot": request["snapshot"],
                "agent_version": "1.0.0",
                "agent_sha256": self.agent_sha256,
                "collector": "etw",
                "collector_started": True,
                "collector_stopped": True,
                "raw_events": {
                    "path": "output/etw-events.jsonl",
                    "sha256": raw_sha,
                    "size_bytes": len(payload),
                    "event_count": len(rows),
                },
                "message": "clean snapshot restored",
            }
            attestation.update(attestation_updates or {})
            attestation_path.write_text(json.dumps(attestation), encoding="utf-8")
            if "--anti-debug-request" in command:
                anti_request_path = Path(
                    command[command.index("--anti-debug-request") + 1]
                )
                anti_attestation_path = Path(
                    command[command.index("--anti-debug-attestation") + 1]
                )
                anti_request = json.loads(
                    anti_request_path.read_text(encoding="utf-8")
                )
                anti_rows = (
                    self._anti_debug_observations()
                    if anti_debug_observations is None
                    else anti_debug_observations
                )
                anti_payload = b"".join(
                    json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n"
                    for row in anti_rows
                )
                anti_output = (
                    cwd / "output" / "anti-debug-observations.jsonl"
                )
                if anti_debug_raw_symlink:
                    outside = self.root / "outside-anti-debug.jsonl"
                    outside.write_bytes(anti_payload)
                    anti_output.symlink_to(outside)
                else:
                    anti_output.write_bytes(anti_payload)
                anti_attestation = {
                    "document_type": ANTI_DEBUG_ATTESTATION_DOCUMENT_TYPE,
                    "schema_version": ANTI_DEBUG_SCHEMA_VERSION,
                    "request_digest": anti_request["request_digest"],
                    "status": "completed",
                    "target_exit_code": 0,
                    "snapshot_restored": True,
                    "network_mode": anti_request["network_mode"],
                    "original_target_mounted": False,
                    "target_sha256": anti_request["target_sha256"],
                    "profile": anti_request["profile"],
                    "snapshot": anti_request["snapshot"],
                    "agent_version": "1.0.0",
                    "agent_sha256": self.agent_sha256,
                    "observer": ANTI_DEBUG_OBSERVER,
                    "observer_started": True,
                    "observer_stopped": True,
                    "raw_observations": {
                        "path": "output/anti-debug-observations.jsonl",
                        "sha256": hashlib.sha256(anti_payload).hexdigest(),
                        "size_bytes": len(anti_payload),
                        "observation_count": len(anti_rows),
                    },
                    "message": "guest observer completed",
                }
                anti_attestation.update(
                    anti_debug_attestation_updates or {}
                )
                anti_attestation_path.write_text(
                    json.dumps(anti_attestation),
                    encoding="utf-8",
                )
                if mutate_anti_debug_request:
                    anti_request["duration_seconds"] = 299
                    anti_request_path.write_text(
                        json.dumps(anti_request),
                        encoding="utf-8",
                    )
                if reserve_anti_debug_result_path:
                    (cwd / "anti-debug-result.json").write_text(
                        "reserved",
                        encoding="utf-8",
                    )
            if mutate_request:
                request["duration_seconds"] = 299
                request_path.write_text(json.dumps(request), encoding="utf-8")
            if mutate_staged_target:
                staged_target = (
                    Path(request["host_exchange"]["input_directory"])
                    / Path(request["guest_exchange"]["target"]).name
                )
                if os.name != "nt":
                    staged_target.chmod(0o600)
                staged_target.write_bytes(b"MZchanged after launch")
            if mutate_adapter:
                if os.name != "nt":
                    self.adapter.chmod(0o700)
                self.adapter.write_bytes(b"changed vm adapter")
            if reserve_result_path:
                (cwd / "result.json").write_text("reserved", encoding="utf-8")
            return status, exit_code

        return run

    def test_load_profile_requires_measured_regular_adapter(self) -> None:
        profile = load_vm_agent_profile(self.profile_path)
        self.assertEqual(profile.name, "malware-lab")
        self.assertEqual(profile.adapter_sha256, _sha256(self.adapter))

        self._write_profile(adapter_sha256="0" * 64)
        with self.assertRaisesRegex(VmAgentError, "SHA-256"):
            load_vm_agent_profile(self.profile_path)

    def test_detect_profile_probes_clean_snapshot_and_etw(self) -> None:
        seen: list[str] = []

        def probe(command, timeout):
            seen.extend(command)
            self.assertEqual(timeout, 15)
            return 0, '{"version":"2.4.0"}'

        result = detect_vm_agent(self.profile_path, probe=probe)
        self.assertTrue(result.ready)
        self.assertEqual(result.adapter_version, "2.4.0")
        self.assertIn("--collector", seen)
        self.assertIn("etw", seen)

        seen.clear()
        observed = detect_vm_agent(
            self.profile_path,
            probe=probe,
            require_anti_debug=True,
        )
        self.assertTrue(observed.ready)
        self.assertIn("--capability", seen)
        self.assertIn("anti-debug-observation", seen)

    def test_blocked_request_does_not_load_profile_or_execute(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.root / "missing.json",
            approve_execution=False,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(self.workspace.exists())

    def test_anti_debug_observer_requires_separate_approval(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.root / "missing.json",
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=False,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(
            result["dynamic_anti_debugging"]["status"],
            "not_completed",
        )
        self.assertFalse(self.workspace.exists())

    def test_empty_target_is_rejected_before_profile_or_adapter_access(self) -> None:
        empty = self.root / "empty.exe"
        empty.write_bytes(b"")
        result = run_vm_agent_analysis(
            empty,
            self.workspace,
            profile_path=self.root / "missing.json",
            approve_execution=True,
        )
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("512 MiB", result["message"])

    def test_completed_run_preserves_raw_hash_and_normalizes_categories(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, '{"version":"test"}'),
            adapter_runner=self._runner(),
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["backend"], "vm-agent-etw")
        self.assertEqual(result["etw"]["raw_event_count"], 5)
        self.assertEqual(result["etw"]["normalized_event_count"], 5)
        self.assertEqual(result["etw"]["category_counts"]["file"], 2)
        self.assertEqual(len(result["file_io"]), 2)
        self.assertEqual(len(result["file_changes"]), 1)
        self.assertEqual(len(result["thread_events"]), 1)
        self.assertEqual(len(result["handle_events"]), 1)
        raw = Path(result["etw"]["raw_path"])
        self.assertEqual(_sha256(raw), result["etw"]["raw_sha256"])
        request = json.loads(
            (Path(result["run_directory"]) / "request.json").read_text(encoding="utf-8")
        )
        self.assertNotIn(str(self.target), json.dumps(request))
        self.assertEqual(request["target_mode"], "staged_copy")
        self.assertFalse(result["attestation"]["original_target_mounted"])
        self.assertEqual(
            result["behavior_analysis"]["confidence"],
            "high",
        )
        evidence_paths = (
            self.profile_path,
            Path(result["run_directory"]) / "session.json",
            Path(result["run_directory"]) / "request.json",
            Path(result["run_directory"]) / "attestation.json",
            Path(result["run_directory"]) / "result.json",
        )
        reports = [inspect_evidence_file(path) for path in evidence_paths]
        self.assertEqual(
            [report["detected"]["family"] for report in reports],
            [
                "vm-agent-profile",
                "vm-agent-session",
                "vm-agent-request",
                "vm-agent-attestation",
                "vm-agent-result",
            ],
        )
        self.assertTrue(
            all(report["compatibility"]["compatible"] for report in reports)
        )

    def test_module_and_trace_events_preserve_address_evidence(self) -> None:
        target_sha256 = _sha256(self.target)
        runtime_base = 0x7FF600000000
        base = {
            "timestamp": "2026-07-30T12:00:03Z",
            "process": r"C:\sample.exe",
            "pid": 4242,
            "process_guid": "{sample}",
        }
        events = self._events() + [
            {
                **base,
                "sequence": 6,
                "provider": "Microsoft-Windows-Kernel-Image",
                "event_id": 10,
                "category": "module",
                "action": "module_loaded",
                "target": r"C:\twilight\sample.exe",
                "module_base": runtime_base,
                "module_size": 0x20000,
                "module_sha256": target_sha256,
            },
            {
                **base,
                "sequence": 7,
                "provider": "Twilight-Guest-Trace",
                "event_id": 1,
                "category": "trace",
                "action": "instruction_sample",
                "tid": 5000,
                "instruction_pointer": runtime_base + 0x1234,
                "module_base": runtime_base,
                "module_size": 0x20000,
                "module_sha256": target_sha256,
            },
        ]

        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, '{}'),
            adapter_runner=self._runner(events=events),
        )

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["capture_mode"], "live")
        self.assertEqual(len(result["image_loads"]), 1)
        self.assertEqual(len(result["trace_events"]), 1)
        trace = result["trace_events"][0]
        self.assertEqual(trace["instruction_pointer"], runtime_base + 0x1234)
        self.assertEqual(trace["module_base"], runtime_base)
        self.assertEqual(trace["module_sha256"], target_sha256)

    def test_trace_event_without_module_binding_is_rejected(self) -> None:
        events = self._events() + [
            {
                "timestamp": "2026-07-30T12:00:03Z",
                "sequence": 6,
                "provider": "Twilight-Guest-Trace",
                "event_id": 1,
                "category": "trace",
                "action": "instruction_sample",
                "process": r"C:\sample.exe",
                "pid": 4242,
                "instruction_pointer": 0x7FF600001234,
            }
        ]

        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, '{}'),
            adapter_runner=self._runner(events=events),
        )

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["etw"]["rejected_event_count"], 1)
        self.assertEqual(result["trace_events"], [])

    def test_invalid_event_is_preserved_raw_but_rejected_from_normalization(self) -> None:
        events = self._events()
        events.append({"unexpected": "row"})
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(events=events),
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["etw"]["raw_event_count"], 6)
        self.assertEqual(result["etw"]["normalized_event_count"], 5)
        self.assertEqual(result["etw"]["rejected_event_count"], 1)
        self.assertEqual(result["etw"]["status"], "completed_with_rejections")
        self.assertEqual(result["behavior_analysis"]["confidence"], "medium")

    def test_dynamic_anti_debug_observations_are_bounded_and_correlated(self) -> None:
        static = {
            "indicators": [
                {
                    "id": "import-debugger-presence",
                    "confidence": "medium",
                }
            ]
        }
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=True,
            static_anti_debugging=static,
            probe=lambda command, timeout: (
                0,
                json.dumps({"version": "test", "capabilities": ["anti-debug"]}),
            ),
            adapter_runner=self._runner(),
        )
        dynamic = result["dynamic_anti_debugging"]
        self.assertEqual(result["status"], "completed")
        self.assertEqual(dynamic["status"], "completed")
        self.assertEqual(dynamic["observation_count"], 2)
        self.assertEqual(dynamic["assessment"], "strong-observation")
        self.assertEqual(dynamic["correlation"]["status"], "same-family-observed")
        self.assertEqual(dynamic["correlation"]["matched_family_count"], 1)
        self.assertEqual(
            {row["family"] for row in dynamic["findings"]},
            {"debugger-presence", "thread-hiding-context"},
        )
        self.assertEqual(
            len(
                [
                    row
                    for row in result["events"]
                    if row.get("category") == "anti_debug"
                ]
            ),
            2,
        )
        raw = Path(dynamic["raw_path"])
        self.assertEqual(_sha256(raw), dynamic["raw_sha256"])
        anti_evidence = (
            Path(result["run_directory"]) / "anti-debug-request.json",
            Path(result["run_directory"]) / "anti-debug-attestation.json",
            Path(result["run_directory"]) / "anti-debug-result.json",
        )
        reports = [inspect_evidence_file(path) for path in anti_evidence]
        self.assertEqual(
            [report["detected"]["family"] for report in reports],
            [
                "dynamic-anti-debug-request",
                "dynamic-anti-debug-attestation",
                "dynamic-anti-debug-result",
            ],
        )
        self.assertTrue(
            all(report["compatibility"]["compatible"] for report in reports)
        )

    def test_dynamic_anti_debug_request_mutation_fails_closed(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(mutate_anti_debug_request=True),
        )
        self.assertEqual(result["status"], "invalid_result")
        self.assertIn("anti-debug request changed", result["message"])

    def test_dynamic_anti_debug_invalid_rows_are_rejected_not_named(self) -> None:
        rows = self._anti_debug_observations()
        rows.append(
            {
                "sequence": 3,
                "timestamp": "2026-07-30T12:00:03Z",
                "action": "untrusted_custom_action",
            }
        )
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(anti_debug_observations=rows),
        )
        dynamic = result["dynamic_anti_debugging"]
        self.assertEqual(result["status"], "completed")
        self.assertEqual(dynamic["raw_observation_count"], 3)
        self.assertEqual(dynamic["observation_count"], 2)
        self.assertEqual(dynamic["rejected_observation_count"], 1)
        self.assertNotIn(
            "untrusted_custom_action",
            {
                action
                for finding in dynamic["findings"]
                for action in finding["actions"]
            },
        )

    def test_dynamic_anti_debug_attestation_and_result_collision_fail_closed(self) -> None:
        invalid_attestation = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(
                anti_debug_attestation_updates={"observer_stopped": False}
            ),
        )
        self.assertEqual(invalid_attestation["status"], "invalid_result")
        self.assertIn("observer_stopped", invalid_attestation["message"])

        collision = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(
                reserve_anti_debug_result_path=True
            ),
        )
        self.assertEqual(collision["status"], "invalid_result")
        self.assertIn("exist", collision["message"].casefold())

    @unittest.skipIf(os.name == "nt", "symlink creation requires extra Windows privileges")
    def test_dynamic_anti_debug_raw_symlink_is_rejected(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            observe_anti_debug=True,
            approve_anti_debug_observation=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(anti_debug_raw_symlink=True),
        )
        self.assertEqual(result["status"], "invalid_result")
        self.assertIn("symbolic", result["message"])

    def test_empty_etw_stream_is_valid_and_result_path_cannot_be_replaced(self) -> None:
        empty = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(events=[]),
        )
        self.assertEqual(empty["status"], "completed")
        self.assertEqual(empty["etw"]["raw_event_count"], 0)
        self.assertEqual(empty["behavior_analysis"]["confidence"], "none")

        collision = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(reserve_result_path=True),
        )
        self.assertEqual(collision["status"], "invalid_result")
        self.assertIn("이미 존재", collision["message"])

    def test_attestation_mismatch_and_request_mutation_fail_closed(self) -> None:
        mismatch = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(
                attestation_updates={"snapshot_restored": False}
            ),
        )
        self.assertEqual(mismatch["status"], "invalid_result")
        self.assertIn("snapshot_restored", mismatch["message"])

        changed = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(mutate_request=True),
        )
        self.assertEqual(changed["status"], "invalid_result")
        self.assertIn("request changed", changed["message"])

    def test_staged_target_and_adapter_mutation_fail_closed(self) -> None:
        staged_changed = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(mutate_staged_target=True),
        )
        self.assertEqual(staged_changed["status"], "invalid_result")
        self.assertIn("staged target changed", staged_changed["message"])

        adapter_changed = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(mutate_adapter=True),
        )
        self.assertEqual(adapter_changed["status"], "invalid_result")
        self.assertIn("adapter changed", adapter_changed["message"])

    @unittest.skipIf(os.name == "nt", "symlink creation requires extra Windows privileges")
    def test_raw_event_symlink_is_rejected(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(raw_symlink=True),
        )
        self.assertEqual(result["status"], "invalid_result")
        self.assertIn("symbolic", result["message"])

    def test_cancelled_adapter_returns_bounded_status(self) -> None:
        result = run_vm_agent_analysis(
            self.target,
            self.workspace,
            profile_path=self.profile_path,
            approve_execution=True,
            probe=lambda command, timeout: (0, "{}"),
            adapter_runner=self._runner(status="cancelled", exit_code=None),
        )
        self.assertEqual(result["status"], "cancelled")
        self.assertIn("run_directory", result)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == "__main__":
    unittest.main()
