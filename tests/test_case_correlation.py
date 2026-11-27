import copy
import json
import unittest

from twilight.case_correlation import (
    build_analysis_indicators,
    build_case_correlation,
)


SHA_A = "a" * 64
SHA_B = "b" * 64


def _indicator(value, source):
    return {"value": value, "sources": [source]}


def _snapshot(analysis_id, *, sha256, domains=(), ips=(), files=(), registry=(), techniques=()):
    return {
        "analysis_id": analysis_id,
        "added_at": f"time-{analysis_id}",
        "target": {
            "name": f"{analysis_id}.exe",
            "path": rf"C:\\Samples\\{analysis_id}.exe",
            "sha256": sha256,
        },
        "network_evidence": [],
        "indicators": {
            "sha256": [_indicator(sha256, "quick-triage")],
            "domains": [_indicator(value, "sysmon-dns") for value in domains],
            "ips": [_indicator(value, "network-flow") for value in ips],
            "files": [_indicator(value, "sysmon-file") for value in files],
            "registry": [_indicator(value, "sysmon-registry") for value in registry],
            "attack_techniques": [
                _indicator(value, "dynamic-finding") for value in techniques
            ],
        },
    }


def _case(*snapshots):
    return {
        "schema_version": "1.0",
        "name": "Incident",
        "analyses": list(snapshots),
    }


class CaseCorrelationTests(unittest.TestCase):
    def test_same_sha256_is_a_strong_explainable_link(self):
        document = _case(
            _snapshot("one", sha256=SHA_A),
            _snapshot("two", sha256=SHA_A),
        )
        correlation = build_case_correlation(document)
        self.assertEqual(correlation["counts"]["links"], 1)
        edge = correlation["edges"][0]
        self.assertEqual(edge["strength"], "strong")
        self.assertEqual(edge["score"], 100)
        self.assertIn(SHA_A, edge["reason"])
        self.assertFalse(edge["malicious_confirmed"])

    def test_shared_infrastructure_and_behavior_preserve_source_labels(self):
        one = _snapshot(
            "one",
            sha256=SHA_A,
            domains=("C2.Example",),
            ips=("8.8.8.8",),
            files=(r"C:\\Users\\analyst\\AppData\\Local\\drop.dll",),
            registry=(r"HKCU\\Software\\Demo\\Run",),
            techniques=("T1547.001",),
        )
        two = _snapshot(
            "two",
            sha256=SHA_B,
            domains=("c2.example.",),
            ips=("8.8.8.8",),
            files=(r"c:\\users\\analyst\\appdata\\local\\drop.dll",),
            registry=(r"HKEY_CURRENT_USER\\Software\\Demo\\Run",),
            techniques=("t1547.001",),
        )
        correlation = build_case_correlation(_case(one, two))
        edge = correlation["edges"][0]
        shared_types = {row["type"] for row in edge["shared_indicators"]}
        self.assertEqual(
            shared_types,
            {"domains", "ips", "files", "registry", "attack_techniques"},
        )
        domain = next(
            row for row in edge["shared_indicators"] if row["type"] == "domains"
        )
        self.assertEqual(domain["value"], "c2.example")
        self.assertEqual(domain["sources"]["one"], ["sysmon-dns"])
        self.assertIn("ATT&CK 보조 근거", edge["reason"])

    def test_attack_technique_alone_does_not_create_a_link(self):
        correlation = build_case_correlation(
            _case(
                _snapshot("one", sha256=SHA_A, techniques=("T1055",)),
                _snapshot("two", sha256=SHA_B, techniques=("T1055",)),
            )
        )
        self.assertEqual(correlation["edges"], [])
        technique = correlation["shared_indicators"][0]
        self.assertEqual(technique["type"], "attack_techniques")
        self.assertFalse(technique["standalone_link_allowed"])

    def test_noise_is_excluded_from_correlation(self):
        noisy = {
            "schema_version": "1.8",
            "primary": {
                "target_path": "sample.exe",
                "evidence": [{"id": "file.sha256", "value": SHA_A}],
                "dynamic_analysis": {
                    "events": [
                        {"category": "dns", "target": "localhost", "source": "sysmon"},
                        {"category": "network", "target": "192.168.1.9", "source": "sysmon"},
                        {
                            "category": "file",
                            "target": r"C:\\Windows\\System32\\kernel32.dll",
                            "source": "sysmon",
                        },
                    ]
                },
            },
            "network_evidence": [],
        }
        indicators = build_analysis_indicators(noisy)
        self.assertEqual(indicators["domains"], [])
        self.assertEqual(indicators["ips"], [])
        self.assertEqual(indicators["files"], [])

    def test_old_case_network_snapshot_remains_correlatable(self):
        legacy_one = {
            "analysis_id": "one",
            "target": {"name": "one.pcap", "path": "/one.pcap", "sha256": SHA_A},
            "network_evidence": [
                {
                    "domains": ["legacy.example"],
                    "source": "10.0.0.2",
                    "destination": "8.8.4.4",
                }
            ],
        }
        legacy_two = copy.deepcopy(legacy_one)
        legacy_two["analysis_id"] = "two"
        legacy_two["target"]["name"] = "two.pcap"
        legacy_two["target"]["sha256"] = SHA_B
        correlation = build_case_correlation(_case(legacy_one, legacy_two))
        self.assertEqual(correlation["counts"]["links"], 1)
        types = {row["type"] for row in correlation["edges"][0]["shared_indicators"]}
        self.assertEqual(types, {"domains", "ips"})

    def test_output_is_deterministic_and_does_not_mutate_case(self):
        document = _case(
            _snapshot("one", sha256=SHA_A, domains=("shared.example",)),
            _snapshot("two", sha256=SHA_B, domains=("shared.example",)),
            _snapshot("three", sha256="c" * 64),
        )
        before = json.dumps(document, sort_keys=True)
        first = build_case_correlation(document)
        second = build_case_correlation(document)
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(document, sort_keys=True), before)
        self.assertEqual(first["clusters"][0]["analysis_ids"], ["one", "two"])


if __name__ == "__main__":
    unittest.main()
