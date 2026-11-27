import unittest

from twilight.gui.table_filters import matches_filter


class TableFilterTests(unittest.TestCase):
    def test_query_is_case_insensitive_across_columns(self):
        self.assertTrue(matches_filter(["0x1000", "PowerShell.EXE"], query="powershell"))
        self.assertFalse(matches_filter(["0x1000", "config.json"], query="registry"))

    def test_risk_and_category_must_both_match(self):
        self.assertTrue(
            matches_filter([], risk="high", category="powershell", row_risk="HIGH", row_category="PowerShell")
        )
        self.assertFalse(
            matches_filter([], risk="high", category="registry", row_risk="high", row_category="powershell")
        )

    def test_all_disables_structured_filter(self):
        self.assertTrue(matches_filter(["anything"], risk="all", category="all"))

    def test_kind_encoding_and_reference_filters_are_independent(self):
        values = ["0x1000", "string", "example", "utf-16le", "url"]
        self.assertTrue(
            matches_filter(
                values,
                kind="string",
                encoding="utf-16le",
                reference="referenced",
                row_kind="string",
                row_encoding="utf-16le",
                row_referenced=True,
            )
        )
        self.assertFalse(
            matches_filter(
                values,
                kind="export",
                row_kind="string",
            )
        )
        self.assertFalse(
            matches_filter(
                values,
                reference="unreferenced",
                row_referenced="yes",
            )
        )


if __name__ == "__main__":
    unittest.main()
