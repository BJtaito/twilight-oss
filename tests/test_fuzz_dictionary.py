import unittest

from twilight.fuzz_dictionary import (
    build_dictionary,
    escape_token,
    magic_tokens,
    tokens_from_bytes,
)


class FuzzDictionaryTests(unittest.TestCase):
    def test_escaping_matches_afl_literal_format(self):
        self.assertEqual(escape_token(b"GET /"), '"GET /"')
        self.assertEqual(escape_token(b'a"b\\c'), '"a\\"b\\\\c"')
        self.assertEqual(escape_token(b"\x89PNG\r\n"), '"\\x89PNG\\x0d\\x0a"')

    def test_build_dictionary_dedupes_and_bounds_length(self):
        text = build_dictionary(["POST", "POST", b"\x89PNG", "x", "MZ"], min_length=2)
        lines = text.splitlines()
        # "x" is below min_length and the duplicate "POST" is dropped.
        self.assertEqual(len(lines), 3)
        self.assertTrue(all("=" in line for line in lines))
        self.assertIn('tw_0="POST"', lines)
        self.assertTrue(text.endswith("\n"))

    def test_max_entries_caps_output(self):
        text = build_dictionary([str(i) * 3 for i in range(100)], max_entries=5)
        self.assertEqual(len(text.splitlines()), 5)

    def test_empty_input_produces_empty_dictionary(self):
        self.assertEqual(build_dictionary([]), "")

    def test_tokens_from_bytes_pulls_printable_runs(self):
        tokens = tokens_from_bytes(b"\x00\x01HTTP/1.1\x00Content-Type\x02", min_length=4)
        self.assertEqual(tokens, [b"HTTP/1.1", b"Content-Type"])

    def test_magic_tokens_cover_both_byte_orders(self):
        self.assertEqual(magic_tokens([0x5A4D], widths=(2,)), [b"MZ", b"ZM"])
        self.assertEqual(magic_tokens([0xFF], widths=(1,)), [b"\xff"])

    def test_dictionary_round_trips_through_token_extraction(self):
        data = b"\x00\x7fELF\x00\x00section\x00\x00"
        text = build_dictionary(tokens_from_bytes(data, min_length=3))
        self.assertIn('"ELF"', text)
        self.assertIn('"section"', text)


if __name__ == "__main__":
    unittest.main()
