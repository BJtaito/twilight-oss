import json
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from twilight.classifier import classify_file
from twilight.cli import main
from twilight.network_report import render_investigation_report
from twilight.serialization import restore_analysis_output
from twilight.triage import analyze_file
from twilight.web.har import HarAnalysisError, analyze_har


SECRETS = (
    "url-token-secret-9173",
    "normal-query-secret-4481",
    "Bearer authorization-secret-6182",
    "request-cookie-secret-7254",
    "response-cookie-secret-8305",
    "request-body-secret-9426",
    "response-body-secret-1547",
    "redirect-code-secret-2698",
    "api-key-secret-3710",
    "alice-userinfo",
    "userinfo-password-4821",
)


def har_document() -> dict:
    first_url = (
        "http://alice-userinfo:userinfo-password-4821@example.test/"
        "login?token=url-token-secret-9173&normal=normal-query-secret-4481#fragment"
    )
    second_url = (
        "https://other.test/callback?code=redirect-code-secret-2698"
    )
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "test", "version": "1"},
            "entries": [
                {
                    "startedDateTime": "2026-07-28T01:00:00Z",
                    "time": 12.5,
                    "request": {
                        "method": "POST",
                        "url": first_url,
                        "headers": [
                            {
                                "name": "Authorization",
                                "value": "Bearer authorization-secret-6182",
                            },
                            {
                                "name": "Cookie",
                                "value": "sid=request-cookie-secret-7254",
                            },
                            {
                                "name": "X-API-Key",
                                "value": "api-key-secret-3710",
                            },
                        ],
                        "queryString": [
                            {"name": "token", "value": "url-token-secret-9173"},
                            {
                                "name": "normal",
                                "value": "normal-query-secret-4481",
                            },
                        ],
                        "cookies": [
                            {
                                "name": "sid",
                                "value": "request-cookie-secret-7254",
                            }
                        ],
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"password":"request-body-secret-9426"}',
                        },
                        "bodySize": 42,
                    },
                    "response": {
                        "status": 302,
                        "statusText": "Found",
                        "redirectURL": second_url,
                        "headers": [
                            {
                                "name": "Location",
                                "value": second_url,
                            },
                            {
                                "name": "Set-Cookie",
                                "value": "sid=response-cookie-secret-8305; Path=/",
                            },
                        ],
                        "cookies": [
                            {
                                "name": "sid",
                                "value": "response-cookie-secret-8305",
                                "secure": False,
                                "httpOnly": False,
                            }
                        ],
                        "content": {
                            "mimeType": "text/html",
                            "text": "response-body-secret-1547",
                        },
                        "bodySize": 128,
                    },
                },
                {
                    "startedDateTime": "2026-07-28T01:00:01Z",
                    "time": 8,
                    "request": {
                        "method": "GET",
                        "url": second_url,
                        "headers": [],
                        "queryString": [
                            {
                                "name": "code",
                                "value": "redirect-code-secret-2698",
                            }
                        ],
                        "cookies": [],
                        "bodySize": -1,
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {
                                "name": "Access-Control-Allow-Origin",
                                "value": "*",
                            },
                            {
                                "name": "Access-Control-Allow-Credentials",
                                "value": "true",
                            },
                        ],
                        "cookies": [],
                        "content": {"mimeType": "text/html"},
                        "bodySize": 12,
                    },
                },
            ],
        }
    }


class HarAnalysisTests(unittest.TestCase):
    def _write(self, root: str, document: object, name: str = "traffic.har") -> Path:
        path = Path(root) / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_offline_analysis_redacts_all_sensitive_values_and_builds_flow(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, har_document())
            before = path.read_bytes()
            with patch(
                "socket.create_connection",
                side_effect=AssertionError("offline HAR analysis attempted networking"),
            ):
                result = analyze_har(path)
            self.assertEqual(path.read_bytes(), before)

        self.assertEqual(result.entry_count, 2)
        self.assertEqual(result.entries[0].url, (
            "http://example.test/login?"
            "token=<redacted>&normal=<redacted>"
        ))
        self.assertNotIn("alice-userinfo", result.entries[0].url)
        self.assertEqual(result.entries[0].request_cookie_names, ("sid",))
        self.assertIn("authorization-header", result.entries[0].sensitive_request_markers)
        self.assertEqual(result.entries[0].request_body_bytes, 42)
        self.assertIsNone(result.entries[1].request_body_bytes)
        self.assertEqual(result.redirects[0].target_index, 1)
        self.assertTrue(result.redirects[0].cross_origin)

        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)
        self.assertNotIn("#fragment", serialized)
        self.assertIn('"values_retained": false', serialized)

        candidate_ids = {item.id for item in result.review_candidates}
        self.assertIn("har.cleartext_sensitive", candidate_ids)
        self.assertIn("har.sensitive_query", candidate_ids)
        self.assertIn("har.cookie_attributes", candidate_ids)
        self.assertIn("har.cors_wildcard_credentials", candidate_ids)
        self.assertIn("har.cross_origin_redirect", candidate_ids)

    def test_token_like_path_segment_is_redacted(self):
        document = har_document()
        document["log"]["entries"] = [document["log"]["entries"][1]]
        document["log"]["entries"][0]["request"]["url"] = (
            "https://example.test/download/"
            "abcdefghijklmnopqrstuvwxyz0123456789"
        )
        document["log"]["entries"][0]["request"]["queryString"] = []
        with tempfile.TemporaryDirectory() as directory:
            result = analyze_har(self._write(directory, document))
        self.assertIn("<redacted-segment>", result.entries[0].url)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz0123456789", result.entries[0].url)

    def test_parser_is_bounded_and_rejects_invalid_documents(self):
        document = har_document()
        document["log"]["entries"].append({"request": {}})
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, document)
            result = analyze_har(path, max_entries=2)
            self.assertTrue(result.truncated)
            self.assertEqual(result.entry_count, 2)
            complete = analyze_har(path, max_entries=3)
            self.assertFalse(complete.truncated)
            self.assertEqual(complete.malformed_entry_count, 1)
            bad = self._write(directory, {"not": "har"}, "bad.har")
            with self.assertRaises(HarAnalysisError):
                analyze_har(bad)
        with self.assertRaises(ValueError):
            analyze_har("missing.har", max_entries=0)

    def test_classifier_and_quick_triage_expose_har_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, har_document())
            classification = classify_file(path)
            result = analyze_file(path)
        self.assertEqual(classification.family, "web-artifact")
        self.assertEqual(classification.kind, "har")
        self.assertEqual(result.har_analysis["entry_count"], 2)
        self.assertEqual(result.evidence[-1].id, "har.redaction")
        self.assertTrue(any(item.id == "har.sensitive_query" for item in result.findings))
        self.assertEqual(result.recommendations[0].plugin_id, "manual-proxy")

    def test_restored_results_and_reports_preserve_redacted_har_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, har_document())
            original = analyze_file(path)
        direct_report = render_investigation_report(original)
        self.assertIn("authorization-header", direct_report)
        restored = restore_analysis_output(original.to_dict())
        self.assertEqual(restored.har_analysis["entry_count"], 2)
        report = render_investigation_report(restored)
        self.assertIn("오프라인 HAR 분석", report)
        self.assertIn("URL (values redacted)", report)
        for secret in SECRETS:
            self.assertNotIn(secret, report)

    def test_json_with_har_shape_is_detected_without_har_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, har_document(), "traffic.json")
            classification = classify_file(path)
        self.assertEqual(classification.kind, "har")

    def test_cli_json_report_contains_only_redacted_har_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, har_document())
            workspace = Path(directory) / "workspace"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(
                    [
                        "analyze",
                        str(path),
                        "--json",
                        "--workspace",
                        str(workspace),
                    ]
                )
            history_documents = [
                item.read_text(encoding="utf-8")
                for item in (workspace / "history").glob("*.json")
            ]
        self.assertEqual(code, 0, stderr.getvalue())
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["classification"]["kind"], "har")
        self.assertEqual(document["har_analysis"]["entry_count"], 2)
        for secret in SECRETS:
            self.assertNotIn(secret, stdout.getvalue())
            self.assertTrue(
                all(secret not in document for document in history_documents)
            )


if __name__ == "__main__":
    unittest.main()
