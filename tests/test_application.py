import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from twilight.analysis_policy import load_policy, snapshot_for_request
from twilight.application import AnalysisRequest, execute_analysis
from twilight.control import AnalysisCancelledError


class AnalysisApplicationTests(unittest.TestCase):
    def test_empty_target_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "비어"):
            AnalysisRequest("   ").validate()

    def test_site_map_is_rejected_for_a_file(self):
        with self.assertRaisesRegex(ValueError, "HTTP"):
            AnalysisRequest("sample.exe", map_site=True).validate()

    def test_gui_and_cli_service_require_explicit_network_approval(self):
        request = AnalysisRequest("https://example.test/")
        with patch("twilight.application.analyze_url") as analyze_url:
            analyze_url.side_effect = PermissionError("approval required")
            with self.assertRaises(PermissionError):
                execute_analysis(request)
        analyze_url.assert_called_once_with(
            request.target,
            approve_network=False,
            allow_private_target=False,
            max_redirects=3,
        )

    def test_plain_file_analysis_does_not_discover_or_run_plugins(self):
        sentinel = object()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"sample")
            with patch("twilight.application.analyze_file", return_value=sentinel) as analyze:
                with patch("twilight.application.PluginRegistry.discover") as discover:
                    result = execute_analysis(AnalysisRequest(str(target)))
        self.assertIs(result, sentinel)
        analyze.assert_called_once()
        discover.assert_not_called()

    def test_cancelled_request_stops_before_target_access(self):
        with patch("twilight.application.analyze_file") as analyze:
            with self.assertRaises(AnalysisCancelledError):
                execute_analysis(
                    AnalysisRequest("sample.exe"), cancelled=lambda: True
                )
        analyze.assert_not_called()

    def test_pause_checkpoint_runs_before_target_access(self):
        checkpoints = []
        sentinel = object()
        with patch("twilight.application.analyze_file", return_value=sentinel):
            result = execute_analysis(
                AnalysisRequest("sample.exe"),
                paused=lambda: checkpoints.append("checkpoint"),
            )
        self.assertIs(result, sentinel)
        self.assertGreaterEqual(len(checkpoints), 2)

    def test_ghidra_request_attaches_real_decompiler_document_without_plugin_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.exe"
            target.write_bytes(b"MZ")
            primary = unittest.mock.Mock()
            primary.classification.family = "executable"
            primary.decompilation = None
            decompilation = unittest.mock.Mock()
            decompilation.to_dict.return_value = {
                "status": "success",
                "decompiled_count": 1,
                "functions": [],
            }
            with patch("twilight.application.analyze_file", return_value=primary):
                with patch(
                    "twilight.application.run_ghidra_decompilation",
                    return_value=decompilation,
                ) as run:
                    result = execute_analysis(
                        AnalysisRequest(
                            str(target),
                            workspace=Path(directory),
                            decompile_with_ghidra=True,
                        )
                    )
        self.assertIs(result, primary)
        self.assertEqual(result.decompilation["status"], "success")
        run.assert_called_once()

    def test_dynamic_network_requires_explicit_sandbox_execution_approval(self):
        with self.assertRaisesRegex(ValueError, "네트워크"):
            AnalysisRequest(
                "sample.exe", dynamic_sandbox=True, dynamic_allow_network=True
            ).validate()

    def test_dynamic_vm_agent_requires_profile_and_is_exclusive_with_sandbox(self):
        with self.assertRaisesRegex(ValueError, "profile"):
            AnalysisRequest(
                "sample.exe",
                dynamic_vm_agent=True,
                approve_dynamic_execution=True,
            ).validate()
        with self.assertRaisesRegex(ValueError, "동시에"):
            AnalysisRequest(
                "sample.exe",
                dynamic_sandbox=True,
                dynamic_vm_agent=True,
                vm_agent_profile=Path("vm-agent.json"),
                approve_dynamic_execution=True,
            ).validate()
        AnalysisRequest(
            "sample.exe",
            dynamic_vm_agent=True,
            vm_agent_profile=Path("vm-agent.json"),
            approve_dynamic_execution=True,
        ).validate()
        with self.assertRaisesRegex(ValueError, "Anti-Debug"):
            AnalysisRequest(
                "sample.exe",
                dynamic_sandbox=True,
                dynamic_anti_debug_observation=True,
            ).validate()
        with self.assertRaisesRegex(ValueError, "승인"):
            AnalysisRequest(
                "sample.exe",
                dynamic_vm_agent=True,
                vm_agent_profile=Path("vm-agent.json"),
                approve_dynamic_anti_debug_observation=True,
            ).validate()

    def test_authenticode_verification_requires_selection_and_fresh_approval(self):
        with self.assertRaisesRegex(ValueError, "별도 승인"):
            AnalysisRequest(
                "sample.exe",
                verify_authenticode_offline=True,
            ).validate()
        with self.assertRaisesRegex(ValueError, "Revocation"):
            AnalysisRequest(
                "sample.exe",
                check_authenticode_revocation_online=True,
            ).validate()
        with self.assertRaisesRegex(ValueError, "네트워크 승인"):
            AnalysisRequest(
                "sample.exe",
                verify_authenticode_offline=True,
                approve_authenticode_trust=True,
                check_authenticode_revocation_online=True,
            ).validate()
        with self.assertRaisesRegex(ValueError, "선택"):
            AnalysisRequest(
                "sample.exe",
                approve_authenticode_trust=True,
            ).validate()
        with self.assertRaisesRegex(ValueError, "로컬 PE"):
            AnalysisRequest(
                "https://example.test/",
                verify_authenticode_offline=True,
                approve_authenticode_trust=True,
            ).validate()

    def test_authenticode_result_is_attached_before_optional_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.exe"
            target.write_bytes(b"MZ")
            primary = SimpleNamespace(
                classification=SimpleNamespace(
                    family="executable",
                    kind="pe-executable",
                ),
                analysis_policy=None,
                authenticode_verification=None,
                evidence=[],
                limitations=[],
            )
            verification = {
                "verdict": {
                    "status": "trusted-offline",
                    "revocation_checked": False,
                },
                "policy": {"policy_digest": "a" * 64},
                "limitations": ["revocation not checked"],
            }
            with patch(
                "twilight.application.analyze_file",
                return_value=primary,
            ):
                with patch(
                    "twilight.application.verify_authenticode",
                    return_value=verification,
                ) as verify:
                    result = execute_analysis(
                        AnalysisRequest(
                            str(target),
                            verify_authenticode_offline=True,
                            approve_authenticode_trust=True,
                        )
                    )

        self.assertIs(result, primary)
        self.assertIs(result.authenticode_verification, verification)
        self.assertEqual(
            [item.id for item in result.evidence],
            [
                "authenticode.offline_status",
                "authenticode.policy_digest",
                "authenticode.revocation_checked",
            ],
        )
        self.assertIn("revocation not checked", result.limitations)
        verify.assert_called_once_with(
            str(target),
            approve_trust_verification=True,
            approve_network_access=False,
            policy=None,
        )

    def test_online_authenticode_request_is_attached_with_current_status(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.exe"
            target.write_bytes(b"MZ")
            primary = SimpleNamespace(
                classification=SimpleNamespace(
                    family="executable",
                    kind="pe-executable",
                ),
                analysis_policy=None,
                authenticode_verification=None,
                evidence=[],
                limitations=[],
            )
            verification = {
                "verdict": {
                    "status": "trusted-current",
                    "revocation_checked": True,
                },
                "policy": {"policy_digest": "b" * 64},
                "limitations": ["Windows may reuse valid cache state"],
            }
            with patch(
                "twilight.application.analyze_file",
                return_value=primary,
            ), patch(
                "twilight.application.verify_authenticode",
                return_value=verification,
            ) as verify:
                result = execute_analysis(
                    AnalysisRequest(
                        str(target),
                        verify_authenticode_offline=True,
                        approve_authenticode_trust=True,
                        check_authenticode_revocation_online=True,
                        approve_authenticode_network=True,
                    )
                )

        self.assertEqual(result.evidence[0].id, "authenticode.current_status")
        self.assertTrue(result.evidence[2].value)
        call = verify.call_args
        self.assertTrue(call.kwargs["approve_network_access"])
        self.assertEqual(
            call.kwargs["policy"].policy_id,
            "windows-online-revocation-authenticode-v1",
        )

    def test_sysmon_requires_dynamic_execution_and_eula_acceptance(self):
        with self.assertRaisesRegex(ValueError, "Sysmon"):
            AnalysisRequest("sample.exe", dynamic_use_sysmon=True).validate()
        with self.assertRaisesRegex(ValueError, "EULA"):
            AnalysisRequest(
                "sample.exe",
                dynamic_sandbox=True,
                approve_dynamic_execution=True,
                dynamic_use_sysmon=True,
            ).validate()
        AnalysisRequest(
            "sample.exe",
            dynamic_sandbox=True,
            approve_dynamic_execution=True,
            dynamic_use_sysmon=True,
            accept_sysmon_eula=True,
        ).validate()

    def test_dynamic_sandbox_result_is_attached_without_plugin_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.exe"
            target.write_bytes(b"MZ")
            primary = unittest.mock.Mock()
            primary.dynamic_analysis = None
            with patch("twilight.application.analyze_file", return_value=primary):
                with patch(
                    "twilight.application.run_windows_sandbox_analysis",
                    return_value={"status": "completed", "events": []},
                ) as run:
                    result = execute_analysis(
                        AnalysisRequest(
                            str(target),
                            workspace=Path(directory),
                            dynamic_sandbox=True,
                            approve_dynamic_execution=True,
                        )
                    )
        self.assertIs(result, primary)
        self.assertEqual(result.dynamic_analysis["status"], "completed")
        run.assert_called_once()

    def test_dynamic_vm_agent_result_is_attached_without_plugin_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.exe"
            target.write_bytes(b"MZ")
            profile = Path(directory) / "vm-agent.json"
            primary = unittest.mock.Mock()
            primary.dynamic_analysis = None
            primary.anti_debugging = {"indicators": [{"id": "instruction-peb"}]}
            with patch("twilight.application.analyze_file", return_value=primary):
                with patch(
                    "twilight.application.run_vm_agent_analysis",
                    return_value={
                        "status": "completed",
                        "backend": "vm-agent-etw",
                        "events": [],
                    },
                ) as run:
                    result = execute_analysis(
                        AnalysisRequest(
                            str(target),
                            workspace=Path(directory),
                            dynamic_vm_agent=True,
                            vm_agent_profile=profile,
                            approve_dynamic_execution=True,
                            dynamic_anti_debug_observation=True,
                            approve_dynamic_anti_debug_observation=True,
                        )
                    )
        self.assertIs(result, primary)
        self.assertEqual(result.dynamic_analysis["backend"], "vm-agent-etw")
        run.assert_called_once()
        self.assertTrue(run.call_args.kwargs["observe_anti_debug"])
        self.assertTrue(
            run.call_args.kwargs["approve_anti_debug_observation"]
        )
        self.assertEqual(
            run.call_args.kwargs["static_anti_debugging"],
            primary.anti_debugging,
        )

    def test_ad_hoc_run_attaches_reproducibility_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"policy")
            primary = SimpleNamespace(analysis_policy=None)
            with patch("twilight.application.analyze_file", return_value=primary):
                result = execute_analysis(AnalysisRequest(str(target)))

        snapshot = result.analysis_policy
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot["name"], "Ad-hoc")
        self.assertEqual(len(snapshot["policy_digest"]), 64)
        self.assertEqual(len(snapshot["run_configuration_digest"]), 64)
        self.assertTrue(snapshot["replay_requires_fresh_approval"])

    def test_selected_policy_snapshot_is_validated_and_preserved(self):
        request = AnalysisRequest("sample.exe", decompile_with_ghidra=True)
        policy = load_policy("deep-static")
        snapshot = snapshot_for_request(request, policy)
        request = AnalysisRequest(
            "sample.exe",
            decompile_with_ghidra=True,
            policy_snapshot=snapshot,
        )
        request.validate()
        self.assertEqual(snapshot["name"], "Deep Static")
        self.assertEqual(snapshot["policy_digest"], policy.digest)

    def test_tampered_policy_snapshot_is_rejected_before_target_access(self):
        request = AnalysisRequest("sample.exe")
        snapshot = snapshot_for_request(request, load_policy("safe-static"))
        snapshot["run_configuration_digest"] = "0" * 64
        request = AnalysisRequest("sample.exe", policy_snapshot=snapshot)
        with patch("twilight.application.analyze_file") as analyze:
            with self.assertRaisesRegex(ValueError, "digest"):
                execute_analysis(request)
        analyze.assert_not_called()


if __name__ == "__main__":
    unittest.main()
