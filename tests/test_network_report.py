import json
import tempfile
import unittest
from pathlib import Path

from twilight.models import AnalysisResult, Classification
from twilight.network_correlation import CorrelatedNetworkEvent, CorrelatedNetworkEvidence
from twilight.network_report import (
    render_investigation_report,
    render_network_report,
    write_investigation_report,
    write_investigation_json,
    write_network_report,
)
from twilight.pipeline import IntegratedAnalysisResult


def _result():
    primary = AnalysisResult(
        schema_version="1.0", analysis_id="case-1", target_path="capture.pcap",
        target_name="capture <unsafe>.pcap", started_at="start", finished_at="finish",
        summary="complete", classification=Classification("network-capture", "pcap"),
        scanner_backend="test", evidence=[], findings=[], recommendations=[],
        limitations=["TLS payload is not decrypted."],
    )
    event = CorrelatedNetworkEvent(
        1.25, "suricata", "alert", "10.0.0.1", 51000, "203.0.113.5", 443,
        "bad<script>.test", "candidate & review", 1,
    )
    flow = CorrelatedNetworkEvidence(
        "tcp|10.0.0.1|51000|203.0.113.5|443", 1.25, 1.25, "tcp",
        "10.0.0.1", 51000, "203.0.113.5", 443, ("bad<script>.test",),
        ("alert",), ("suricata",), ("candidate & review",), (), "low", 40,
        "medium", ("Rule/notice alert candidate: +40",), (event,),
    )
    return IntegratedAnalysisResult("1.4", primary, [], "integrated", None, (flow,))


class NetworkReportTests(unittest.TestCase):
    def test_report_is_standalone_and_escapes_observed_text(self):
        document = render_network_report(_result())
        self.assertIn("Content-Security-Policy", document)
        self.assertNotIn("<script", document.lower())
        self.assertIn("bad&lt;script&gt;.test", document)
        self.assertIn("candidate &amp; review", document)
        self.assertIn("침해나 악성을 확정하지 않습니다", document)
        self.assertIn("Network Evidence", document)

    def test_quick_triage_result_can_export_dynamic_attack_chain_without_plugins(self):
        primary = _result().primary
        primary.dynamic_analysis = {
            "status": "completed",
            "message": "untrusted <telemetry>",
            "events": [{"timestamp": "1", "action": "remote_thread_created"}],
            "sysmon": {"status": "completed"},
            "etw": {
                "requested": True,
                "status": "completed",
                "raw_event_count": 4,
                "normalized_event_count": 4,
                "rejected_event_count": 0,
                "raw_sha256": "a" * 64,
            },
            "file_io": [{"action": "file_read"}],
            "thread_events": [{"action": "thread_started"}],
            "handle_events": [{"action": "handle_created"}],
            "dynamic_anti_debugging": {
                "status": "completed",
                "assessment": "strong-observation",
                "raw_observation_count": 2,
                "observation_count": 2,
                "rejected_observation_count": 0,
                "raw_sha256": "b" * 64,
                "correlation": {"matched_family_count": 1},
                "findings": [{
                    "confidence": "medium",
                    "technique_id": "T1622",
                    "family": "thread-hiding-context",
                    "observation_count": 1,
                    "actions": ["thread_hide_requested"],
                    "interpretation": "observer <candidate>",
                }],
                "limitations": ["observer perturbs timing"],
            },
            "behavior_analysis": {
                "risk_level": "high", "risk_score": 45, "confidence": "high",
                "findings": [{
                    "severity": "high", "confidence": "high",
                    "technique_id": "T1055", "technique_name": "Process Injection",
                    "process": "sample.exe", "pid": 42, "title": "Remote thread",
                    "target": "victim<script>.exe", "reason": "observed",
                    "evidence_event_indexes": [0],
                }],
                "process_tree": [{
                    "key": "{p}", "name": "sample.exe", "pid": 42, "parent_key": "",
                    "risk_level": "high", "risk_score": 45, "event_count": 1,
                }],
                "attack_chain": {
                    "summary": "one observed step", "limitations": ["no causality"],
                    "steps": [{
                        "sequence": 1, "timestamp": "1", "phase_labels": ["방어 회피"],
                        "severity": "high", "process": "sample.exe", "pid": 42,
                        "technique_id": "T1055", "technique_name": "Process Injection",
                        "title": "Remote thread", "target": "victim<script>.exe",
                        "reason": "observed", "evidence_event_indexes": [0],
                    }],
                },
            },
        }
        document = render_investigation_report(primary)
        self.assertIn("관찰 근거 흐름", document)
        self.assertIn("T1055 Process Injection", document)
        self.assertIn("victim&lt;script&gt;.exe", document)
        self.assertNotIn("victim<script>.exe", document)
        self.assertIn("VM Agent ETW", document)
        self.assertIn("File I/O", document)
        self.assertIn("a" * 64, document)
        self.assertIn("격리 동적 Anti-Debug 관찰", document)
        self.assertIn("T1622", document)
        self.assertIn("observer &lt;candidate&gt;", document)
        self.assertIn("b" * 64, document)

    def test_writer_adds_html_suffix_and_replaces_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_network_report(_result(), Path(directory) / "report")
            self.assertEqual(path.suffix, ".html")
            self.assertTrue(path.read_text(encoding="utf-8").startswith("<!doctype html>"))
            self.assertFalse(path.with_name(path.name + ".tmp").exists())

    def test_new_writer_and_compatibility_writer_share_the_same_document(self):
        with tempfile.TemporaryDirectory() as directory:
            first = write_investigation_report(_result().primary, Path(directory) / "one")
            second = write_network_report(_result().primary, Path(directory) / "two")
            for path in (first, second):
                document = path.read_text(encoding="utf-8")
                self.assertIn("TWILIGHT Investigation Report", document)
                self.assertIn("정적 Quick Triage", document)

    def test_json_report_preserves_analysis_and_explicit_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_investigation_json(_result().primary, Path(directory) / "evidence")
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["document_type"], "twilight-investigation-report")
        self.assertEqual(document["analysis_id"], "case-1")
        self.assertEqual(document["scope"]["plugin_result_count"], 0)
        self.assertEqual(document["analysis"]["target_name"], "capture <unsafe>.pcap")
        self.assertIn("인과관계", document["disclaimer"])

    def test_report_separates_offline_trust_from_revocation_and_safety(self):
        primary = _result().primary
        primary.authenticode_verification = {
            "target": {"sha256": "a" * 64},
            "policy": {
                "policy_digest": "b" * 64,
                "network_access": "cache-only",
                "revocation_mode": "not-checked",
            },
            "adapter": {
                "name": "windows-winverifytrust",
                "status_code": "0x00000000",
            },
            "verdict": {
                "status": "trusted-offline",
                "trusted": True,
                "signature_valid": True,
                "chain_trusted": True,
                "revocation_checked": False,
            },
            "limitations": ["signed does not mean safe"],
        }
        html = render_investigation_report(primary)
        self.assertIn("오프라인 Authenticode 신뢰 검증", html)
        self.assertIn("trusted-offline", html)
        self.assertIn("폐기되지 않았거나 안전하다는 뜻이 아닙니다", html)
        with tempfile.TemporaryDirectory() as directory:
            path = write_investigation_json(
                primary,
                Path(directory) / "authenticode",
            )
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            document["scope"]["authenticode_offline_status"],
            "trusted-offline",
        )
        self.assertFalse(
            document["scope"]["authenticode_revocation_checked"]
        )

    def test_report_summarizes_function_scopes_without_reducing_evidence(self):
        primary = _result().primary
        primary.control_flow = {
            "graph_model_version": "2.0",
            "default_function": 4096,
            "function_graphs": [{
                "address": 4096,
                "end": 4128,
                "name": "entry<script>",
                "boundary": "candidate-range",
                "confidence": "medium",
                "block_count": 2,
                "instruction_count": 4,
                "internal_edge_count": 1,
                "outbound_edge_count": 1,
                "inbound_edge_count": 0,
            }],
            "basic_blocks": [
                {"id": "block-1000", "function_address": 4096},
                {"id": "block-1010", "function_address": 4096},
            ],
            "edges": [
                {"source": "block-1000", "target": "block-1010",
                 "scope": "intra-function"},
                {"source": "block-1010", "target": "block-2000",
                 "scope": "cross-function"},
            ],
        }
        original = json.loads(json.dumps(primary.control_flow))

        document = render_investigation_report(primary)

        self.assertIn("함수별 Code Flow", document)
        self.assertIn("entry&lt;script&gt;", document)
        self.assertNotIn("entry<script>", document)
        self.assertIn("교차 함수 Edge", document)
        self.assertIn("원본 JSON의 전체 CFG를 줄이지 않습니다", document)
        self.assertEqual(primary.control_flow, original)

    def test_report_preserves_api_hash_dictionary_and_collision_boundary(self):
        primary = _result().primary
        primary.api_hash_analysis = {
            "model_version": "1.0",
            "dictionary": {
                "api_name_count": 150,
                "algorithm_count": 7,
                "sha256": "a" * 64,
            },
            "observed_constant_count": 2,
            "match_count": 1,
            "matches": [{
                "address": 4096,
                "function_address": 4096,
                "immediate_hex": "0x12345678",
                "algorithm": "ror13-add-ascii",
                "confidence": "medium",
                "candidates": ["kernel32.dll!Create<script>FileA"],
                "evidence": ["rotate", "backward-branch"],
                "instruction": "cmp eax, 0x12345678",
            }],
        }

        html = render_investigation_report(primary)

        self.assertIn("API Hash 사전 대조", html)
        self.assertIn("Hash 충돌", html)
        self.assertIn("Create&lt;script&gt;FileA", html)
        self.assertNotIn("Create<script>FileA", html)
        with tempfile.TemporaryDirectory() as directory:
            path = write_investigation_json(
                primary,
                Path(directory) / "api-hash",
            )
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["scope"]["api_hash_match_count"], 1)
        self.assertEqual(
            document["scope"]["api_hash_dictionary_sha256"],
            "a" * 64,
        )

    def test_report_includes_escaped_same_hash_history_comparison(self):
        primary = _result().primary
        primary.history_comparison = {
            "status": "compared", "confidence": "high", "target_sha256": "a" * 64,
            "summary": "new observations", "baseline": {"created_at": "before"},
            "counts": {
                "added": 1, "not_reobserved": 0, "persistent": 2,
                "high_priority_added": 1,
            },
            "collection_compatibility": {"differences": []},
            "categories": {
                "dynamic_findings": {
                    "label": "동적 행위", "added_count": 1,
                    "not_reobserved_count": 0, "persistent_count": 0,
                    "added": [{"label": "bad<script>.exe"}],
                    "not_reobserved": [], "persistent": [],
                }
            },
            "priority": [{
                "severity": "high", "category_label": "동적 행위",
                "label": "bad<script>.exe", "source": "sysmon",
                "reason": "new & review",
            }],
            "limitations": ["not a verdict"],
        }
        html = render_investigation_report(primary)
        self.assertIn("재실행 비교", html)
        self.assertIn("bad&lt;script&gt;.exe", html)
        self.assertNotIn("bad<script>.exe", html)
        with tempfile.TemporaryDirectory() as directory:
            path = write_investigation_json(primary, Path(directory) / "comparison")
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["scope"]["history_comparison_status"], "compared")
        self.assertEqual(document["scope"]["history_comparison_priority_count"], 1)


if __name__ == "__main__":
    unittest.main()
