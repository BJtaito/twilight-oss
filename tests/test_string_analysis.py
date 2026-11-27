import unittest

from twilight.string_analysis import analyze_strings


class StringAnalysisTests(unittest.TestCase):
    def test_classifies_security_relevant_strings_without_claiming_behavior(self):
        values = [
            {"address": 1, "value": "http://example.test/payload"},
            {"address": 2, "value": "HKEY_CURRENT_USER\\Software\\Demo"},
            {"address": 3, "value": "powershell.exe -NoProfile"},
            {"address": 4, "value": "password"},
            {"address": 5, "value": "ordinary text"},
        ]
        result = analyze_strings(values)
        by_address = {item.address: item for item in result.insights}

        self.assertEqual(by_address[1].category, "url")
        self.assertEqual(by_address[3].risk, "high")
        self.assertIn("확정", by_address[3].uncertainty)
        self.assertNotIn(5, by_address)

    def test_ip_path_command_and_key_material_categories(self):
        values = [
            {"address": 1, "value": "192.0.2.10"},
            {"address": 2, "value": r"C:\\Windows\\Temp\\a.dat"},
            {"address": 3, "value": "cmd.exe /c whoami"},
            {"address": 4, "value": "-----BEGIN PRIVATE KEY-----"},
        ]
        result = analyze_strings(values)
        self.assertEqual(
            [item.category for item in result.insights],
            ["ip-address", "file-path", "command-line", "key-material"],
        )

    def test_malformed_url_and_limits_are_safe(self):
        result = analyze_strings([{"address": 1, "value": "http://[broken"}])
        self.assertEqual(result.insights, ())
        with self.assertRaises(ValueError):
            analyze_strings([], max_insights=0)

    def test_result_is_bounded(self):
        result = analyze_strings(
            [{"address": index, "value": "token"} for index in range(3)],
            max_insights=2,
        )
        self.assertEqual(len(result.insights), 2)
        self.assertTrue(result.truncated)


if __name__ == "__main__":
    unittest.main()
