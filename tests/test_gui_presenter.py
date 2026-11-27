import unittest

from twilight.gui.presenter import finding_rows, result_json, summary_html, surface_rows
from twilight.models import AnalysisResult, Classification
from twilight.pipeline import IntegratedAnalysisResult
from twilight.web.surface import SurfaceMapBuilder


def _primary():
    return AnalysisResult(
        schema_version="1.0",
        analysis_id="id",
        target_path="https://example.test/",
        target_name="example.test",
        started_at="start",
        finished_at="finish",
        summary="완료",
        classification=Classification(family="web", kind="url"),
        scanner_backend="test",
        evidence=[],
        findings=[],
        recommendations=[],
        limitations=["한계"],
    )


class GuiPresenterTests(unittest.TestCase):
    def test_presenter_exposes_surface_rows_without_pyside(self):
        builder = SurfaceMapBuilder("https://example.test/")
        builder.add_nuclei_records(
            [
                {
                    "matched-at": "https://example.test/admin",
                    "template-id": "admin-panel",
                    "info": {"name": "Admin panel", "severity": "high"},
                }
            ]
        )
        result = IntegratedAnalysisResult(
            "1.0", _primary(), [], "통합 완료", builder.build()
        )
        nodes = surface_rows(result)
        findings = finding_rows(result)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn('"surface_map"', result_json(result))

    def test_plain_analysis_has_no_surface_rows(self):
        self.assertEqual(surface_rows(_primary()), [])
        self.assertEqual(finding_rows(_primary()), [])

    def test_summary_exposes_function_graph_and_cross_edge_counts(self):
        primary = _primary()
        primary.control_flow = {
            "function_candidates": [{"address": 4096}, {"address": 8192}],
            "function_graphs": [{"address": 4096}],
            "basic_blocks": [{"id": "block-1000"}],
            "edges": [
                {"scope": "intra-function"},
                {"scope": "cross-function"},
            ],
        }
        primary.api_hash_analysis = {
            "dictionary": {
                "api_name_count": 150,
                "algorithm_count": 7,
            },
            "observed_constant_count": 4,
            "match_count": 2,
        }

        document = summary_html(primary)

        self.assertIn("함수 후보 2개", document)
        self.assertIn("함수 CFG 범위 1개", document)
        self.assertIn("교차 함수 Edge 1개", document)
        self.assertIn("내장 API 이름 150개", document)
        self.assertIn("일치 후보 2개", document)

    def test_summary_exposes_vm_agent_etw_scope(self):
        primary = _primary()
        primary.dynamic_analysis = {
            "status": "completed",
            "message": "ETW collected",
            "events": [],
            "processes": [],
            "file_changes": [],
            "registry_changes": [],
            "sysmon": {"status": "not_requested"},
            "etw": {"status": "completed"},
            "file_io": [{}, {}],
            "thread_events": [{}],
            "handle_events": [{}],
            "dynamic_anti_debugging": {
                "status": "completed",
                "assessment": "strong-observation",
                "observation_count": 2,
                "correlation": {"matched_family_count": 1},
            },
        }
        document = summary_html(primary)
        self.assertIn("VM Agent ETW completed", document)
        self.assertIn("File I/O 2개", document)
        self.assertIn("Thread 1개", document)
        self.assertIn("Handle 1개", document)
        self.assertIn("동적 Anti-Debug strong-observation 2개", document)
        self.assertIn("같은 기법군 1개", document)


if __name__ == "__main__":
    unittest.main()
