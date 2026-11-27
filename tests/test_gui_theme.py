import unittest

from twilight.gui.theme import (
    APP_BACKGROUND,
    CTF_DETAIL_SIZES,
    CTF_WORKSPACE_SIZES,
    DARK_STYLESHEET,
    LIGHT_APP_BACKGROUND,
    LIGHT_STYLESHEET,
    TWILIGHT_STYLESHEET,
)


class GuiThemeTests(unittest.TestCase):
    def test_switchable_themes_keep_blue_dark_mode_and_visible_checkboxes(self):
        red, green, blue = (
            int(APP_BACKGROUND[index:index + 2], 16)
            for index in (1, 3, 5)
        )

        self.assertGreater(blue, red)
        self.assertGreater(blue, green)
        self.assertEqual(TWILIGHT_STYLESHEET, LIGHT_STYLESHEET)
        self.assertIn(LIGHT_APP_BACKGROUND, LIGHT_STYLESHEET)
        self.assertIn(APP_BACKGROUND, DARK_STYLESHEET)
        for stylesheet in (LIGHT_STYLESHEET, DARK_STYLESHEET):
            self.assertIn("QPlainTextEdit#codeView", stylesheet)
            self.assertIn("QPushButton:checked", stylesheet)
            self.assertIn("QCheckBox::indicator:checked", stylesheet)

    def test_ctf_starting_ratios_prioritize_code_and_keep_bytes_readable(self):
        explorer, code = CTF_WORKSPACE_SIZES
        pseudocode, context = CTF_DETAIL_SIZES

        self.assertGreaterEqual(code / (explorer + code), 0.75)
        self.assertGreaterEqual(pseudocode / (pseudocode + context), 0.50)
        self.assertGreaterEqual(context / (pseudocode + context), 0.40)


if __name__ == "__main__":
    unittest.main()
