import unittest
from pathlib import Path
from types import SimpleNamespace

from twilight.models import (
    AnalysisResult,
    Classification,
    Recommendation,
)
from twilight.pipeline import run_analysis_pipeline
from twilight.plugins import PluginRegistry, RunStatus
from twilight.plugins.manifest import PluginManifest
from twilight.serialization import restore_analysis_output


class _FakeRunner:
    def __init__(self):
        self.calls = []

    def run(self, plugin, target, workspace, **options):
        self.calls.append((plugin.id, str(target), str(workspace), options))
        return SimpleNamespace(
            plugin_id=plugin.id,
            status=RunStatus.SUCCESS,
            message="plugin completed successfully",
            interpretation={
                "summary": f"{plugin.name} 결과 요약",
                "facts": ["확인된 사실"],
                "cautions": ["확정 전 수동 검증 필요"],
                "next_actions": ["원본 증거 확인"],
            },
            parsed_output=None,
            command=[plugin.executable, str(target)],
            run_directory=str(Path(workspace) / plugin.id),
            stdout_path=str(Path(workspace) / plugin.id / "stdout.log"),
            stderr_path=str(Path(workspace) / plugin.id / "stderr.log"),
        )


class _NetworkRunner(_FakeRunner):
    def run(self, plugin, target, workspace, **options):
        result = super().run(plugin, target, workspace, **options)
        if plugin.result_parser == "zeek":
            result.parsed_output = {"conn": [{"ts": 1, "id.orig_h": "a", "id.orig_p": 1,
                                                "id.resp_h": "b", "id.resp_p": 2}]}
        return result


def _primary(kind="pe64", family="executable"):
    return AnalysisResult(
        schema_version="1.0",
        analysis_id="analysis-id",
        target_path="sample.exe",
        target_name="sample.exe",
        started_at="start",
        finished_at="finish",
        summary="Quick Triage 완료",
        classification=Classification(family=family, kind=kind),
        scanner_backend="test",
        evidence=[],
        findings=[],
        recommendations=[
            Recommendation("mandiant.capa", "capa", "reason", "read-only"),
            Recommendation("mandiant.floss", "FLOSS", "reason", "read-only"),
            Recommendation("ghidra", "Ghidra", "reason", "read-only"),
        ],
        limitations=[],
    )


class AnalysisPipelineTests(unittest.TestCase):
    def setUp(self):
        plugin_root = Path(__file__).resolve().parents[1] / "plugins"
        self.registry = PluginRegistry.discover([plugin_root])

    def test_recommended_plugins_are_deduplicated_and_unregistered_ones_are_skipped(self):
        runner = _FakeRunner()
        result = run_analysis_pipeline(
            _primary(),
            "sample.exe",
            self.registry,
            runner,
            "workspace",
            plugin_ids=["mandiant.capa"],
            include_recommended=True,
        )
        self.assertEqual(
            [call[0] for call in runner.calls],
            ["mandiant.capa", "mandiant.floss"],
        )
        self.assertEqual(len(result.plugin_results), 2)
        self.assertIn("성공 2개", result.summary)
        self.assertNotIn("parsed_output", result.to_dict()["plugin_results"][0])

    def test_explicit_incompatible_plugin_is_rejected_before_execution(self):
        runner = _FakeRunner()
        with self.assertRaisesRegex(ValueError, "does not accept"):
            run_analysis_pipeline(
                _primary(),
                "sample.exe",
                self.registry,
                runner,
                "workspace",
                plugin_ids=["projectdiscovery.nuclei"],
            )
        self.assertEqual(runner.calls, [])

    def test_risk_and_private_scope_options_are_forwarded(self):
        runner = _FakeRunner()
        primary = _primary(kind="url", family="web")
        primary.recommendations = [
            Recommendation("projectdiscovery.nuclei", "Nuclei", "reason", "active")
        ]
        run_analysis_pipeline(
            primary,
            "https://example.test",
            self.registry,
            runner,
            "workspace",
            include_recommended=True,
            approve_risk=True,
            approve_isolated_execution=True,
            allow_private_target=True,
        )
        self.assertTrue(runner.calls[0][3]["approve_risk"])
        self.assertTrue(runner.calls[0][3]["approve_isolated_execution"])
        self.assertTrue(runner.calls[0][3]["allow_private_target"])

    def test_packet_capture_recommendation_selects_tshark_adapter(self):
        runner = _FakeRunner()
        primary = _primary(kind="pcap", family="network-capture")
        primary.recommendations = [
            Recommendation("wireshark.tshark", "TShark", "reason", "read-only")
        ]
        run_analysis_pipeline(
            primary,
            "sample.pcap",
            self.registry,
            runner,
            "workspace",
            include_recommended=True,
        )
        self.assertEqual([call[0] for call in runner.calls], ["wireshark.tshark"])

    def test_packet_capture_recommendation_selects_suricata_adapter(self):
        runner = _FakeRunner()
        primary = _primary(kind="pcap", family="network-capture")
        primary.recommendations = [
            Recommendation("oisf.suricata", "Suricata", "reason", "read-only")
        ]
        run_analysis_pipeline(
            primary, "sample.pcap", self.registry, runner, "workspace", include_recommended=True
        )
        self.assertEqual([call[0] for call in runner.calls], ["oisf.suricata"])

    def test_network_plugin_documents_are_exposed_as_correlated_evidence(self):
        runner = _NetworkRunner()
        result = run_analysis_pipeline(
            _primary(kind="pcap", family="network-capture"), "sample.pcap",
            self.registry, runner, "workspace", plugin_ids=["zeek.zeek"]
        )
        self.assertEqual(result.schema_version, "1.9")
        self.assertEqual(len(result.network_evidence), 1)
        self.assertEqual(result.to_dict()["network_evidence"][0]["sources"], ["zeek"])
        self.assertEqual(
            result.to_dict()["network_evidence"][0]["related_events"][0]["source_tool"],
            "zeek",
        )

    def test_active_approval_records_whether_any_active_tool_really_ran(self):
        primary = _primary(kind="url", family="web")
        primary.recommendations = [
            Recommendation("projectdiscovery.nuclei", "Nuclei", "reason", "active")
        ]
        approved = run_analysis_pipeline(
            primary,
            "https://example.test",
            self.registry,
            _FakeRunner(),
            "workspace",
            include_recommended=True,
            approve_risk=True,
        )
        self.assertTrue(approved.execution_activity.active_approval_enabled)
        self.assertEqual(approved.execution_activity.active_plugin_count, 1)
        self.assertEqual(approved.execution_activity.active_executed_count, 1)
        self.assertEqual(approved.plugin_results[0].approval_state, "approved")
        self.assertTrue(approved.plugin_results[0].executed)

    def test_unused_active_approval_is_explicit(self):
        result = run_analysis_pipeline(
            _primary(), "sample.exe", self.registry, _FakeRunner(), "workspace",
            approve_risk=True,
        )
        self.assertEqual(result.execution_activity.active_plugin_count, 0)
        self.assertIn("선택된 능동 플러그인이 없어", result.execution_activity.summary)

    def test_isolated_executor_activity_records_fresh_approval_and_execution(self):
        plugin = PluginManifest.from_dict(
            {
                "schema_version": "1.0",
                "id": "test.docker",
                "name": "Docker Test",
                "version": "1.0",
                "category": "utility",
                "accepts": ["file", "pe64"],
                "runtime": "docker",
                "executable": "scanner",
                "arguments": ["{target}"],
                "risk": "read_only",
                "permissions": {},
                "executor": {
                    "image": f"scanner@sha256:{'e' * 64}",
                },
            }
        )
        result = run_analysis_pipeline(
            _primary(),
            "sample.exe",
            PluginRegistry([plugin]),
            _FakeRunner(),
            "workspace",
            plugin_ids=["test.docker"],
            approve_isolated_execution=True,
        )
        activity = result.execution_activity
        self.assertTrue(activity.isolated_approval_enabled)
        self.assertEqual(activity.isolated_plugin_count, 1)
        self.assertEqual(activity.isolated_executed_count, 1)
        self.assertEqual(result.plugin_results[0].runtime, "docker")
        self.assertTrue(result.plugin_results[0].isolated_execution_approved)
        restored = restore_analysis_output(result.to_dict())
        self.assertEqual(restored.schema_version, "1.9")
        self.assertEqual(restored.plugin_results[0].runtime, "docker")
        self.assertTrue(restored.execution_activity.isolated_approval_enabled)


if __name__ == "__main__":
    unittest.main()
