import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from twilight.sysmon import (
    build_sysmon_config,
    detect_sysmon,
    merge_sysmon_telemetry,
    normalize_sysmon_events,
)


class SysmonCollectorTests(unittest.TestCase):
    def test_non_windows_host_is_explicitly_unsupported(self):
        status = detect_sysmon(platform_name="Linux", environment={})
        self.assertFalse(status.ready)
        self.assertEqual(status.status, "unsupported_host")

    def test_explicit_binary_is_found_without_executing_it(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "Sysmon64.exe"
            executable.write_bytes(b"not executed")
            status = detect_sysmon(
                explicit_path=executable,
                platform_name="Windows",
                environment={},
                which=lambda _name: None,
            )
        self.assertTrue(status.ready)
        self.assertEqual(status.executable, str(executable.resolve()))
        self.assertEqual(status.source, "explicit")

    def test_configuration_collects_evidence_without_blocking_files(self):
        document = build_sysmon_config()
        root = ET.fromstring(document)
        filtering = root.find("EventFiltering")
        self.assertIsNotNone(filtering)
        names = {item.tag for item in filtering}
        self.assertIn("ProcessCreate", names)
        self.assertIn("NetworkConnect", names)
        self.assertIn("ImageLoad", names)
        self.assertIn("RegistryEvent", names)
        self.assertIn("DnsQuery", names)
        self.assertNotIn("FileBlockExecutable", names)
        self.assertNotIn("FileBlockShredding", names)

    def test_records_are_normalized_with_process_guid_and_source(self):
        records = [
            {
                "event_id": 1,
                "record_id": 7,
                "timestamp": "2026-07-22T01:02:03Z",
                "fields": {
                    "ProcessGuid": "{child}",
                    "ParentProcessGuid": "{parent}",
                    "ProcessId": "42",
                    "Image": r"C:\Twilight\Local\sample.exe",
                    "CommandLine": "sample.exe --test",
                },
            },
            {
                "event_id": 3,
                "record_id": 8,
                "timestamp": "2026-07-22T01:02:04Z",
                "fields": {
                    "ProcessGuid": "{child}",
                    "ProcessId": "42",
                    "Image": r"C:\Twilight\Local\sample.exe",
                    "Protocol": "tcp",
                    "SourceIp": "10.0.0.2",
                    "SourcePort": "51000",
                    "DestinationIp": "203.0.113.10",
                    "DestinationPort": "443",
                },
            },
        ]
        events = normalize_sysmon_events(records)
        self.assertEqual(events[0]["action"], "process_created")
        self.assertEqual(events[0]["process"], "sample.exe")
        self.assertEqual(events[0]["process_guid"], "{child}")
        self.assertEqual(events[0]["parent_process_guid"], "{parent}")
        self.assertEqual(events[0]["source"], "sysmon")
        self.assertEqual(events[1]["target"], "203.0.113.10:443")

    def test_merge_builds_specialized_evidence_lists(self):
        document = {
            "events": [{"timestamp": "2026-07-22T01:00:00Z", "category": "execution"}],
            "processes": [],
            "connections": [],
            "file_changes": [],
            "registry_changes": [],
            "sysmon": {"requested": True, "enabled": True, "status": "completed"},
            "sysmon_events": [
                {
                    "event_id": 7,
                    "record_id": 10,
                    "timestamp": "2026-07-22T01:00:01Z",
                    "fields": {
                        "ProcessGuid": "{p}",
                        "ProcessId": "20",
                        "Image": r"C:\Twilight\Local\sample.exe",
                        "ImageLoaded": r"C:\Twilight\Local\payload.dll",
                    },
                },
                {
                    "event_id": 22,
                    "record_id": 11,
                    "timestamp": "2026-07-22T01:00:02Z",
                    "fields": {
                        "ProcessGuid": "{p}",
                        "ProcessId": "20",
                        "Image": r"C:\Twilight\Local\sample.exe",
                        "QueryName": "example.test",
                    },
                },
                {
                    "event_id": 13,
                    "record_id": 12,
                    "timestamp": "2026-07-22T01:00:03Z",
                    "fields": {
                        "ProcessGuid": "{p}",
                        "ProcessId": "20",
                        "Image": r"C:\Twilight\Local\sample.exe",
                        "TargetObject": r"HKCU\Software\Example\Value",
                        "Details": "data",
                    },
                },
            ],
            "limitations": [
                "500ms 표본 사이에 생성되고 종료된 짧은 Process는 누락될 수 있습니다."
            ],
        }
        result = merge_sysmon_telemetry(document)
        self.assertNotIn("sysmon_events", result)
        self.assertEqual(result["sysmon"]["normalized_event_count"], 3)
        self.assertEqual(len(result["image_loads"]), 1)
        self.assertEqual(len(result["dns_queries"]), 1)
        self.assertEqual(len(result["registry_changes"]), 1)
        self.assertEqual(result["events"][0]["source"], "snapshot")
        self.assertFalse(any("500ms 표본" in item for item in result["limitations"]))


if __name__ == "__main__":
    unittest.main()
