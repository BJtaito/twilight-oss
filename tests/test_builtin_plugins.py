import unittest
from pathlib import Path

from twilight.plugins.registry import PluginRegistry


class BuiltinPluginTests(unittest.TestCase):
    def test_builtin_manifests_are_discoverable(self):
        plugin_root = Path(__file__).resolve().parents[1] / "plugins"
        registry = PluginRegistry.discover([plugin_root])
        self.assertEqual(
            {plugin.id for plugin in registry.list()},
            {
                "mandiant.capa", "mandiant.floss", "horsicq.die", "projectdiscovery.nuclei",
                "wireshark.tshark", "zeek.zeek", "oisf.suricata", "nsa.ghidra-headless",
            },
        )
        self.assertEqual(registry.get("mandiant.capa").arguments, ("-j", "{target}"))
        self.assertEqual(registry.get("mandiant.capa").result_parser, "capa")
        self.assertEqual(registry.get("mandiant.floss").result_parser, "floss")
        nuclei = registry.get("projectdiscovery.nuclei")
        self.assertEqual(nuclei.result_parser, "nuclei")
        self.assertTrue(nuclei.requires_approval)
        self.assertEqual(nuclei.output_format.value, "jsonl")
        self.assertIn("{network_scope_guard}", nuclei.arguments)
        self.assertIn("headless,code,javascript", nuclei.arguments)
        tshark = registry.get("wireshark.tshark")
        self.assertEqual(tshark.accepts, ("pcap", "pcapng", "network-capture"))
        self.assertEqual(tshark.result_parser, "tshark")
        self.assertFalse(tshark.requires_approval)
        self.assertEqual(tshark.arguments[:4], ("-r", "{target}", "-n", "-T"))
        zeek = registry.get("zeek.zeek")
        self.assertEqual(zeek.accepts, ("pcap", "pcapng", "network-capture"))
        self.assertEqual(zeek.result_parser, "zeek")
        self.assertFalse(zeek.requires_approval)
        self.assertEqual(zeek.arguments[:3], ("-C", "-r", "{target}"))
        suricata = registry.get("oisf.suricata")
        self.assertEqual(suricata.accepts, ("pcap", "pcapng", "network-capture"))
        self.assertEqual(suricata.result_parser, "suricata")
        self.assertFalse(suricata.requires_approval)
        self.assertEqual(suricata.arguments[:4], ("-r", "{target}", "-l", "{run_dir}"))


if __name__ == "__main__":
    unittest.main()
