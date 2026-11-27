import unittest

from twilight.gui.window import _ctf_copilot_answer_html, _ctf_solver_output_html


class CtfCopilotGuiTests(unittest.TestCase):
    def test_answer_addresses_are_local_navigation_links(self):
        rendered = _ctf_copilot_answer_html("검증 함수 0x140001000\n다음 0X2000")

        self.assertIn(
            'href="twilight://address/0x140001000"',
            rendered,
        )
        self.assertIn('href="twilight://address/0x2000"', rendered)
        self.assertIn("<br>", rendered)

    def test_model_html_is_escaped_before_addresses_are_linked(self):
        rendered = _ctf_copilot_answer_html("<script>alert(1)</script> 0x1000")

        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn('href="twilight://address/0x1000"', rendered)

    def test_solver_output_is_escaped_and_never_becomes_active_html(self):
        rendered = _ctf_solver_output_html("<img src=x onerror=alert(1)>\nflag{x}")

        self.assertNotIn("<img", rendered)
        self.assertIn("&lt;img", rendered)
        self.assertIn("<br>", rendered)


if __name__ == "__main__":
    unittest.main()
