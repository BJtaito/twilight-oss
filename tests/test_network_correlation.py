import unittest

from twilight.network_correlation import correlate_network_outputs


class NetworkCorrelationTests(unittest.TestCase):
    def test_three_tools_join_bidirectional_flow_and_preserve_alert(self):
        tshark = [{"_source": {"layers": {
            "frame.time_epoch": "10.0", "ip.src": "10.0.0.2", "ip.dst": "203.0.113.8",
            "tcp.srcport": "50000", "tcp.dstport": "443",
            "tls.handshake.extensions_server_name": "example.test",
        }}}]
        zeek = {"ssl": [{"ts": 10.5, "id.orig_h": "10.0.0.2", "id.orig_p": 50000,
                          "id.resp_h": "203.0.113.8", "id.resp_p": 443,
                          "proto": "tcp", "server_name": "example.test"}]}
        suricata = [{"timestamp": "1970-01-01T00:00:11Z", "src_ip": "203.0.113.8",
                     "src_port": 443, "dest_ip": "10.0.0.2", "dest_port": 50000,
                     "proto": "TCP", "event_type": "alert",
                     "alert": {"signature": "TLS policy candidate"}}]
        result = correlate_network_outputs((("tshark", tshark), ("zeek", zeek), ("suricata", suricata)))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].sources, ("suricata", "tshark", "zeek"))
        self.assertEqual(result[0].confidence, "high")
        self.assertEqual(result[0].domains, ("example.test",))
        self.assertEqual(result[0].alerts, ("TLS policy candidate",))
        self.assertEqual(result[0].risk_score, 15)
        self.assertEqual(result[0].risk_level, "low")
        self.assertEqual(len(result[0].related_events), 3)
        self.assertEqual(
            [event.source_tool for event in result[0].related_events],
            ["tshark", "zeek", "suricata"],
        )
        document = result[0].to_dict()
        self.assertEqual(document["related_events"][2]["alert"], "TLS policy candidate")

    def test_domain_disagreement_is_preserved_as_conflict(self):
        zeek = {"http": [{"ts": 20, "id.orig_h": "a", "id.orig_p": 1,
                           "id.resp_h": "b", "id.resp_p": 80, "host": "one.test"}]}
        suricata = [{"timestamp": 20.2, "src_ip": "a", "src_port": 1,
                     "dest_ip": "b", "dest_port": 80, "event_type": "http",
                     "http": {"hostname": "two.test"}}]
        item = correlate_network_outputs((("zeek", zeek), ("suricata", suricata)))[0]
        self.assertEqual(item.domains, ("one.test", "two.test"))
        self.assertTrue(item.conflicts)
        self.assertEqual(item.risk_score, 12)

    def test_severe_alert_and_conflict_raise_priority_and_explain_score(self):
        zeek = {"ssl": [{"ts": 30, "id.orig_h": "a", "id.orig_p": 50000,
                           "id.resp_h": "b", "id.resp_p": 9443,
                           "server_name": "one.test"}]}
        suricata = [{"timestamp": 30.1, "src_ip": "a", "src_port": 50000,
                     "dest_ip": "b", "dest_port": 9443, "event_type": "alert",
                     "alert": {"signature": "candidate", "severity": 1},
                     "tls": {"sni": "two.test"}}]
        item = correlate_network_outputs((('zeek', zeek), ('suricata', suricata)))[0]
        self.assertEqual(item.risk_score, 60)
        self.assertEqual(item.risk_level, "high")
        self.assertTrue(any("severity 1" in reason for reason in item.risk_reasons))

    def test_results_are_sorted_by_risk_before_time(self):
        rows = [{"timestamp": 20, "src_ip": "a", "src_port": 1, "dest_ip": "b",
                 "dest_port": 2, "event_type": "flow"},
                {"timestamp": 30, "src_ip": "c", "src_port": 3, "dest_ip": "d",
                 "dest_port": 4, "event_type": "alert",
                 "alert": {"signature": "candidate", "severity": 2}}]
        result = correlate_network_outputs((("suricata", rows),))
        self.assertEqual(result[0].risk_score, 30)
        self.assertEqual(result[1].risk_score, 0)

    def test_same_flow_outside_time_window_is_not_merged(self):
        rows = {"conn": [
            {"ts": 1, "id.orig_h": "a", "id.orig_p": 1, "id.resp_h": "b", "id.resp_p": 2},
            {"ts": 10, "id.orig_h": "a", "id.orig_p": 1, "id.resp_h": "b", "id.resp_p": 2},
        ]}
        self.assertEqual(len(correlate_network_outputs((("zeek", rows),))), 2)


if __name__ == "__main__":
    unittest.main()
