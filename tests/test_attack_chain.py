import unittest

from twilight.attack_chain import build_attack_chain


class AttackChainTests(unittest.TestCase):
    def test_steps_follow_evidence_time_and_keep_process_relationships_non_causal(self):
        document = {
            "events": [
                {"timestamp": "2", "action": "value_set", "category": "registry"},
                {"timestamp": "1", "action": "process_created", "category": "process"},
            ]
        }
        behavior = {
            "confidence": "high",
            "process_tree": [
                {"key": "{parent}", "name": "sample.exe", "pid": 10, "parent_key": ""},
                {"key": "{child}", "name": "cmd.exe", "pid": 20, "parent_key": "{parent}"},
            ],
            "findings": [
                {
                    "id": "persist", "title": "Run key", "severity": "high",
                    "confidence": "high", "reason": "observed", "tactic": "persistence",
                    "technique_id": "T1547.001", "technique_name": "Run Keys",
                    "process_key": "{child}", "evidence_event_indexes": [0],
                },
                {
                    "id": "exec", "title": "Command shell", "severity": "medium",
                    "confidence": "medium", "reason": "observed", "tactic": "execution",
                    "technique_id": "T1059.003", "technique_name": "Command Shell",
                    "process_key": "{parent}", "evidence_event_indexes": [1],
                },
            ],
        }
        chain = build_attack_chain(document, behavior)
        self.assertEqual([step["finding_id"] for step in chain["steps"]], ["exec", "persist"])
        self.assertEqual(chain["edges"][0]["relation"], "child_process_chronology")
        self.assertFalse(chain["edges"][0]["causal"])
        self.assertEqual(chain["phase_count"], 2)
        self.assertEqual(chain["technique_count"], 2)

    def test_invalid_evidence_index_does_not_invent_timestamp_or_drop_finding(self):
        chain = build_attack_chain(
            {"events": []},
            {
                "confidence": "low",
                "process_tree": [],
                "findings": [
                    {
                        "id": "candidate", "title": "Candidate", "severity": "low",
                        "confidence": "low", "reason": "bounded", "tactic": "",
                        "evidence_event_indexes": [999, -1, "bad"],
                    }
                ],
            },
        )
        self.assertEqual(chain["step_count"], 1)
        self.assertEqual(chain["steps"][0]["timestamp"], "")
        self.assertEqual(chain["steps"][0]["phases"], ["unclassified"])
        self.assertIn("불완전한 Snapshot", " ".join(chain["limitations"]))

    def test_empty_findings_produce_no_rule_match(self):
        chain = build_attack_chain(
            {"events": [{"timestamp": "1"}]},
            {"confidence": "high", "process_tree": [], "findings": []},
        )
        self.assertEqual(chain["verdict"], "no_rule_match")
        self.assertEqual(chain["steps"], [])


if __name__ == "__main__":
    unittest.main()
