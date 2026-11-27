import copy
import json
import unittest

from twilight.case_progression import build_case_progression


SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


def _indicator(value, source):
    return {"value": value, "sources": [source]}


def _snapshot(
    analysis_id,
    *,
    sha256,
    domains=(),
    techniques=(),
    risk=0,
):
    return {
        "analysis_id": analysis_id,
        "added_at": f"time-{analysis_id}",
        "target": {
            "name": f"{analysis_id}.exe",
            "path": analysis_id,
            "sha256": sha256,
        },
        "network_evidence": [
            {
                "domains": list(domains),
                "alerts": [],
                "risk_score": risk,
            }
        ],
        "indicators": {
            "sha256": [_indicator(sha256, "quick-triage")],
            "domains": [_indicator(value, "sysmon-dns") for value in domains],
            "ips": [],
            "files": [],
            "registry": [],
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


class CaseProgressionTests(unittest.TestCase):
    def test_steps_compare_each_analysis_with_the_previous_snapshot(self):
        progression = build_case_progression(
            _case(
                _snapshot(
                    "one",
                    sha256=SHA_A,
                    domains=("old.example",),
                    risk=20,
                ),
                _snapshot(
                    "two",
                    sha256=SHA_B,
                    domains=("old.example", "new.example"),
                    risk=70,
                ),
            )
        )

        second = progression["steps"][1]
        self.assertEqual(second["compared_with"], "one")
        self.assertEqual(second["risk_delta"], 50)
        self.assertEqual(second["counts"]["added"], 2)
        self.assertEqual(second["counts"]["not_reobserved"], 1)
        self.assertEqual(second["counts"]["repeated"], 1)
        self.assertFalse(second["causal"])
        states = {
            (row["state"], row["type"], row["value"])
            for row in progression["changes"]
            if row["analysis_id"] == "two"
        }
        self.assertIn(("added", "domains", "new.example"), states)
        self.assertIn(("not_reobserved", "sha256", SHA_A), states)
        self.assertIn(("repeated", "domains", "old.example"), states)

    def test_new_evidence_link_is_attached_to_the_later_case_step(self):
        progression = build_case_progression(
            _case(
                _snapshot("one", sha256=SHA_A, domains=("shared.example",)),
                _snapshot("two", sha256=SHA_B, domains=("shared.example",)),
                _snapshot("three", sha256=SHA_C),
            )
        )

        self.assertEqual(progression["steps"][0]["counts"]["new_links"], 0)
        self.assertEqual(progression["steps"][1]["counts"]["new_links"], 1)
        link = progression["steps"][1]["new_links"][0]
        self.assertEqual(link["source_analysis_id"], "one")
        self.assertEqual(link["target_analysis_id"], "two")
        self.assertEqual(link["score"], 35)
        self.assertEqual(progression["counts"]["new_links"], 1)

    def test_pivot_queue_preserves_sources_actions_and_interpretation_boundary(self):
        progression = build_case_progression(
            _case(
                _snapshot(
                    "one",
                    sha256=SHA_A,
                    domains=("pivot.example",),
                    techniques=("T1055",),
                ),
                _snapshot(
                    "two",
                    sha256=SHA_B,
                    domains=("pivot.example",),
                    techniques=("T1055",),
                ),
            )
        )

        domain = next(
            row for row in progression["pivots"] if row["type"] == "domains"
        )
        self.assertEqual(domain["priority"], "medium")
        self.assertEqual(domain["analysis_ids"], ["one", "two"])
        self.assertIn("sysmon-dns", domain["sources"])
        self.assertIn("DNS", domain["next_check"])
        self.assertIn("미확정", domain["boundary"])

        technique = next(
            row
            for row in progression["pivots"]
            if row["type"] == "attack_techniques"
        )
        self.assertEqual(technique["priority"], "supporting")
        self.assertFalse(technique["standalone_link_allowed"])
        self.assertIn("보조", technique["boundary"])

    def test_legacy_case_network_evidence_is_used_without_schema_migration(self):
        one = {
            "analysis_id": "one",
            "added_at": "first",
            "target": {"name": "one.pcap", "path": "one", "sha256": SHA_A},
            "network_evidence": [
                {
                    "domains": ["legacy.example"],
                    "source": "10.0.0.2",
                    "destination": "8.8.8.8",
                    "risk_score": 10,
                }
            ],
        }
        two = copy.deepcopy(one)
        two["analysis_id"] = "two"
        two["added_at"] = "second"
        two["target"]["sha256"] = SHA_B

        progression = build_case_progression(_case(one, two))

        self.assertEqual(progression["steps"][1]["counts"]["repeated"], 2)
        self.assertEqual(progression["steps"][1]["counts"]["new_links"], 1)
        pivot_types = {row["type"] for row in progression["pivots"]}
        self.assertEqual(pivot_types, {"domains", "ips"})

    def test_output_is_deterministic_and_does_not_mutate_case(self):
        document = _case(
            _snapshot("one", sha256=SHA_A, domains=("shared.example",)),
            _snapshot("two", sha256=SHA_B, domains=("shared.example",)),
        )
        before = json.dumps(document, sort_keys=True)

        first = build_case_progression(document)
        second = build_case_progression(document)

        self.assertEqual(first, second)
        self.assertEqual(json.dumps(document, sort_keys=True), before)
        self.assertEqual(first["ordering"], "case-addition-order")
        self.assertEqual(first["comparison_basis"], "previous-analysis")

    def test_empty_and_invalid_documents_are_handled_explicitly(self):
        progression = build_case_progression(
            {"schema_version": "1.0", "name": "Empty", "analyses": []}
        )
        self.assertEqual(progression["steps"], [])
        self.assertEqual(progression["pivots"], [])
        self.assertEqual(progression["counts"]["changes"], 0)
        with self.assertRaisesRegex(ValueError, "invalid"):
            build_case_progression({"schema_version": "1.0"})


if __name__ == "__main__":
    unittest.main()
