import unittest

from twilight.plugins.interpreters import interpret_plugin_output


class PluginInterpreterTests(unittest.TestCase):
    def test_capa_result_is_summarized_without_claiming_execution(self):
        document = {
            "rules": {
                "send HTTP request": {
                    "meta": {
                        "namespace": "communication/http/client",
                        "attack": [
                            {
                                "id": "T1071.001",
                                "technique": "Web Protocols",
                            }
                        ],
                    },
                    "matches": [],
                },
                "create process": {
                    "meta": {"namespace": "host-interaction/process/create"},
                    "matches": [],
                },
            }
        }
        result = interpret_plugin_output("capa", document)
        self.assertIn("2개의 capability", result.summary)
        self.assertTrue(any("ATT&CK" in fact for fact in result.facts))
        self.assertTrue(any("실제 실행" in caution for caution in result.cautions))

    def test_floss_result_reports_string_categories(self):
        document = {
            "strings": {
                "static_strings": [{"string": "hello"}],
                "language_strings": [],
                "stack_strings": [{"string": "cmd.exe"}],
                "tight_strings": [],
                "decoded_strings": [{"string": "example.test"}],
            }
        }
        result = interpret_plugin_output("floss", document)
        self.assertIn("3개의 문자열", result.summary)
        self.assertIn("2개", result.summary)
        self.assertTrue(any("복호화 문자열" in fact for fact in result.facts))

    def test_schema_drift_returns_a_caution_instead_of_crashing(self):
        result = interpret_plugin_output("capa", {"unexpected": []})
        self.assertIn("해석하지 못했습니다", result.summary)
        self.assertTrue(result.cautions)

    def test_nuclei_matches_are_candidates_not_confirmed_vulnerabilities(self):
        document = [
            {
                "template-id": "example-cve",
                "info": {
                    "name": "Example CVE check",
                    "severity": "high",
                    "classification": {"cve-id": ["CVE-2099-0001"]},
                },
            },
            {
                "template-id": "header-check",
                "info": {"name": "Header check", "severity": "info"},
            },
        ]
        result = interpret_plugin_output("nuclei", document)
        self.assertIn("2개의 Match", result.summary)
        self.assertIn("취약점 확정이 아니라", result.summary)
        self.assertTrue(any("high 1개" in fact for fact in result.facts))
        self.assertTrue(any("CVE-2099-0001" in fact for fact in result.facts))

    def test_empty_nuclei_output_does_not_claim_safety(self):
        result = interpret_plugin_output("nuclei", [])
        self.assertIn("안전", result.cautions[-1])

    def test_tshark_packets_are_normalized_into_network_facts(self):
        document = [
            {"_source": {"layers": {
                "frame": {"frame.protocols": "eth:ethertype:ip:udp:dns"},
                "ip": {"ip.src": "192.0.2.10", "ip.dst": "198.51.100.53"},
                "dns": {"Queries": {"dns.qry.name": "example.test"}},
            }}},
            {"_source": {"layers": {
                "frame.protocols": ["eth:ip:tcp:tls"],
                "ip.src": "192.0.2.10", "ip.dst": "203.0.113.20",
                "tls.handshake.extensions_server_name": ["api.example.test"],
            }}},
        ]
        result = interpret_plugin_output("tshark", document)
        self.assertIn("2개 Packet", result.summary)
        self.assertTrue(any("DNS 질의" in fact and "example.test" in fact for fact in result.facts))
        self.assertTrue(any("TLS SNI" in fact and "api.example.test" in fact for fact in result.facts))
        self.assertTrue(any("10,000" in caution for caution in result.cautions))

    def test_tshark_schema_drift_is_reported_safely(self):
        result = interpret_plugin_output("tshark", {"packets": []})
        self.assertIn("해석하지 못했습니다", result.summary)

    def test_zeek_logs_are_correlated_into_network_facts(self):
        document = {
            "conn": [{"id.orig_h": "192.0.2.10", "id.resp_h": "203.0.113.20", "service": "ssl"}],
            "dns": [{"query": "example.test"}],
            "http": [{"method": "GET", "host": "example.test"}],
            "ssl": [{"server_name": "api.example.test"}],
            "files": [{"fuid": "F1"}],
            "notice": [{"note": "SSL::Invalid_Server_Cert"}],
        }
        result = interpret_plugin_output("zeek", document)
        self.assertIn("6종", result.summary)
        self.assertTrue(any("DNS 질의" in fact and "example.test" in fact for fact in result.facts))
        self.assertTrue(any("TLS Server Name" in fact and "api.example.test" in fact for fact in result.facts))
        self.assertTrue(any("Notice" in fact and "Invalid_Server_Cert" in fact for fact in result.facts))

    def test_zeek_schema_drift_is_reported_safely(self):
        result = interpret_plugin_output("zeek", [])
        self.assertIn("해석하지 못했습니다", result.summary)

    def test_suricata_eve_events_are_normalized_without_confirming_intrusion(self):
        document = [
            {"event_type": "flow", "src_ip": "192.0.2.10", "dest_ip": "203.0.113.20"},
            {"event_type": "dns", "dns": {"rrname": "example.test"}},
            {"event_type": "http", "http": {"hostname": "example.test", "http_method": "GET"}},
            {"event_type": "tls", "tls": {"sni": "api.example.test"}},
            {"event_type": "fileinfo", "fileinfo": {"filename": "sample.bin"}},
            {"event_type": "anomaly", "anomaly": {"event": "UNEXPECTED_PROTOCOL"}},
            {"event_type": "alert", "alert": {"signature": "Example suspicious traffic", "severity": 2}},
        ]
        result = interpret_plugin_output("suricata", document)
        self.assertIn("7개 EVE Event", result.summary)
        self.assertIn("1개 Alert 후보", result.summary)
        self.assertTrue(any("example.test" in fact for fact in result.facts))
        self.assertTrue(any("Example suspicious traffic" in fact for fact in result.facts))
        self.assertTrue(any("단독으로 확정" in caution for caution in result.cautions))

    def test_suricata_schema_drift_is_reported_safely(self):
        result = interpret_plugin_output("suricata", {"events": []})
        self.assertIn("해석하지 못했습니다", result.summary)


if __name__ == "__main__":
    unittest.main()
