import unittest

from twilight.dynamic_behavior import (
    analyze_dynamic_behavior,
    filter_events_for_process,
)
from twilight.sysmon import merge_sysmon_telemetry


def process_event(
    guid: str,
    pid: int,
    name: str,
    *,
    parent_guid: str = "",
    parent_pid: int = 0,
    command: str = "",
    timestamp: str = "2026-07-22T01:00:00Z",
):
    return {
        "timestamp": timestamp,
        "category": "process",
        "action": "process_created",
        "source": "sysmon",
        "event_id": 1,
        "record_id": pid,
        "process": name,
        "pid": pid,
        "process_guid": guid,
        "parent_process_guid": parent_guid,
        "target": "",
        "detail": "",
        "fields": {
            "ProcessGuid": guid,
            "ProcessId": str(pid),
            "Image": rf"C:\Twilight\Local\{name}",
            "CommandLine": command,
            "ParentProcessGuid": parent_guid,
            "ParentProcessId": str(parent_pid),
        },
    }


class DynamicBehaviorTests(unittest.TestCase):
    def test_process_guid_tree_and_selected_event_filter_are_stable(self):
        events = [
            process_event("{root}", 10, "sample.exe"),
            process_event(
                "{child}", 20, "child.exe", parent_guid="{root}", parent_pid=10,
                timestamp="2026-07-22T01:00:01Z",
            ),
            {
                "timestamp": "2026-07-22T01:00:02Z",
                "category": "process",
                "action": "remote_thread_created",
                "source": "sysmon",
                "event_id": 8,
                "record_id": 30,
                "process": "child.exe",
                "pid": 20,
                "process_guid": "{child}",
                "parent_process_guid": "",
                "target": r"C:\Windows\System32\svchost.exe",
                "detail": "",
                "fields": {
                    "SourceProcessGuid": "{child}",
                    "SourceProcessId": "20",
                    "TargetProcessGuid": "{target}",
                    "TargetProcessId": "30",
                    "TargetImage": r"C:\Windows\System32\svchost.exe",
                },
            },
        ]
        document = {"events": events, "processes": [], "sysmon": {"status": "completed"}}
        behavior = analyze_dynamic_behavior(document)
        document["behavior_analysis"] = behavior

        rows = {row["key"]: row for row in behavior["process_tree"]}
        self.assertEqual(rows["{child}"]["parent_key"], "{root}")
        self.assertEqual(rows["{child}"]["depth"], 1)
        self.assertEqual(behavior["findings"][0]["technique_id"], "T1055")
        self.assertEqual(behavior["risk_level"], "high")
        self.assertEqual(len(filter_events_for_process(document, "{child}")), 2)
        self.assertEqual(len(filter_events_for_process(document, "{root}")), 2)

    def test_collector_bootstrap_is_not_scored_as_powershell(self):
        event = process_event(
            "{collector}",
            10,
            "powershell.exe",
            command=(
                "powershell.exe -EncodedCommand AAAA -File "
                r"C:\Twilight\Input\twilight_dynamic.ps1"
            ),
        )
        behavior = analyze_dynamic_behavior(
            {"events": [event], "processes": [], "sysmon": {"status": "completed"}}
        )
        self.assertEqual(behavior["findings"], [])
        self.assertEqual(behavior["risk_score"], 0)
        self.assertEqual(behavior["verdict"], "no_rule_match")

    def test_persistence_ads_and_encoded_powershell_keep_attack_candidates(self):
        events = [
            process_event("{p}", 42, "sample.exe"),
            {
                "timestamp": "2", "category": "registry", "action": "value_set",
                "source": "sysmon", "event_id": 13, "record_id": 2,
                "process": "sample.exe", "pid": 42, "process_guid": "{p}",
                "target": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
                "detail": "", "fields": {"ProcessGuid": "{p}", "ProcessId": "42"},
            },
            {
                "timestamp": "3", "category": "file", "action": "alternate_stream_created",
                "source": "sysmon", "event_id": 15, "record_id": 3,
                "process": "sample.exe", "pid": 42, "process_guid": "{p}",
                "target": r"C:\Users\Public\note.txt:hidden", "detail": "",
                "fields": {"ProcessGuid": "{p}", "ProcessId": "42"},
            },
            process_event(
                "{ps}", 50, "powershell.exe", parent_guid="{p}", parent_pid=42,
                command="powershell.exe -EncodedCommand AAAA",
                timestamp="4",
            ),
            process_event(
                "{js}", 51, "cscript.exe", parent_guid="{p}", parent_pid=42,
                command=r"cscript.exe C:\Users\Public\payload.js",
                timestamp="5",
            ),
        ]
        behavior = analyze_dynamic_behavior(
            {"events": events, "processes": [], "sysmon": {"status": "completed"}}
        )
        techniques = {item["technique_id"] for item in behavior["findings"]}
        self.assertTrue(
            {"T1547.001", "T1564.004", "T1059.001", "T1059.007"}.issubset(techniques)
        )
        self.assertLessEqual(behavior["risk_score"], 100)
        self.assertIn("악성 판정", " ".join(behavior["limitations"]))
        self.assertEqual(behavior["attack_chain"]["step_count"], len(behavior["findings"]))
        self.assertFalse(any(edge["causal"] for edge in behavior["attack_chain"]["edges"]))

    def test_process_access_requires_injection_capable_mask(self):
        base = process_event("{p}", 42, "sample.exe")
        harmless = {
            "timestamp": "2", "category": "process", "action": "process_accessed",
            "source": "sysmon", "event_id": 10, "record_id": 2,
            "process": "sample.exe", "pid": 42, "process_guid": "{p}",
            "target": "notepad.exe", "detail": "",
            "fields": {"SourceProcessGuid": "{p}", "GrantedAccess": "0x1000"},
        }
        suspicious = {**harmless, "record_id": 3, "timestamp": "3"}
        suspicious["fields"] = {
            "SourceProcessGuid": "{p}", "GrantedAccess": "0x2a",
        }
        behavior = analyze_dynamic_behavior(
            {"events": [base, harmless, suspicious], "sysmon": {"status": "completed"}}
        )
        rules = [item["rule_id"] for item in behavior["findings"]]
        self.assertEqual(rules.count("process.injection_access"), 1)

    def test_sysmon_merge_attaches_behavior_analysis_and_preserves_raw_timeline(self):
        document = {
            "events": [],
            "processes": [],
            "connections": [],
            "file_changes": [],
            "registry_changes": [],
            "limitations": [],
            "sysmon": {"requested": True, "enabled": True, "status": "completed"},
            "sysmon_events": [
                {
                    "event_id": 1,
                    "record_id": 1,
                    "timestamp": "2026-07-22T01:00:00Z",
                    "fields": {
                        "ProcessGuid": "{p}", "ProcessId": "42",
                        "Image": r"C:\Twilight\Local\sample.exe",
                    },
                },
                {
                    "event_id": 19,
                    "record_id": 2,
                    "timestamp": "2026-07-22T01:00:01Z",
                    "fields": {"Name": "TwilightFilter"},
                },
            ],
        }
        merged = merge_sysmon_telemetry(document)
        self.assertEqual(len(merged["events"]), 2)
        self.assertEqual(merged["behavior_analysis"]["process_count"], 1)
        self.assertEqual(
            merged["behavior_analysis"]["findings"][0]["technique_id"],
            "T1546.003",
        )


if __name__ == "__main__":
    unittest.main()
