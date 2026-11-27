import unittest
from unittest.mock import patch

from twilight.api_hash import analyze_api_hashes, hash_api_name


def _flow():
    return {
        "basic_blocks": [
            {
                "id": "block-1000",
                "start": 0x1000,
                "end": 0x1010,
                "function_address": 0x1000,
            },
            {
                "id": "block-2000",
                "start": 0x2000,
                "end": 0x2010,
                "function_address": 0x2000,
            },
        ]
    }


class ApiHashTests(unittest.TestCase):
    def test_algorithm_vectors_are_stable_and_independently_known(self):
        self.assertEqual(
            hash_api_name("CreateFileA", "ror13-add-ascii"),
            0x7C0017A5,
        )
        expected = {
            "ror13-add-ascii": 0xCD669B6F,
            "ror13-add-uppercase-ascii": 0x8C64934F,
            "djb2-ascii": 0x0F923099,
            "fnv1a32-ascii": 0x4F9F2CAB,
            "crc32-ascii": 0x3610A686,
            "sdbm-ascii": 0x28D19932,
            "jenkins-oaat-ascii": 0xC8FD181B,
        }
        self.assertEqual(
            {
                algorithm: hash_api_name("hello", algorithm)
                for algorithm in expected
            },
            expected,
        )

    def test_hash_loop_matches_bounded_dictionary_without_claiming_resolution(self):
        expected = hash_api_name("CreateFileA", "ror13-add-ascii")
        result = analyze_api_hashes(
            {
                "instructions": [
                    {
                        "address": 0x1000,
                        "mnemonic": "ror",
                        "operands": "eax, 0xd",
                        "flow": "",
                    },
                    {
                        "address": 0x1004,
                        "mnemonic": "cmp",
                        "operands": f"eax, 0x{expected:08x}",
                        "flow": "",
                    },
                    {
                        "address": 0x1008,
                        "mnemonic": "jne",
                        "operands": "0x1000",
                        "flow": "branch",
                        "target_address": 0x1000,
                    },
                ]
            },
            _flow(),
            {},
        )

        self.assertEqual(result.model_version, "1.0")
        self.assertEqual(result.match_count, 1)
        self.assertEqual(result.matches[0].address, 0x1004)
        self.assertEqual(result.matches[0].function_address, 0x1000)
        self.assertEqual(result.matches[0].algorithm, "ror13-add-ascii")
        self.assertIn(
            "kernel32.dll!CreateFileA",
            result.matches[0].candidates,
        )
        self.assertEqual(result.matches[0].confidence, "medium")
        self.assertIn("backward-branch", result.matches[0].evidence)
        self.assertEqual(
            result.dictionary["sha256"],
            "9819caea3474f3d0e3674bae60d10def08423eb34d5fb469aa001de5fbf93ce1",
        )
        self.assertEqual(result.dictionary["algorithm_count"], 7)
        self.assertEqual(result.dictionary["api_name_count"], 152)
        self.assertTrue(any("확정하지" in value for value in result.limitations))

    def test_resolver_xref_and_rotate_raise_confidence_without_a_loop_claim(self):
        expected = hash_api_name("VirtualAlloc", "fnv1a32-ascii")
        result = analyze_api_hashes(
            {
                "instructions": [
                    {
                        "address": 0x1000,
                        "mnemonic": "rol",
                        "operands": "eax, 7",
                        "flow": "",
                    },
                    {
                        "address": 0x1004,
                        "mnemonic": "mov",
                        "operands": f"ecx, 0x{expected:08x}",
                        "flow": "",
                    },
                ]
            },
            _flow(),
            {
                "records": [{
                    "source": 0x1000,
                    "target": 0x3000,
                    "kind": "import",
                    "symbol": "KERNEL32.dll!GetProcAddress",
                }]
            },
        )

        self.assertEqual(result.match_count, 1)
        self.assertEqual(result.matches[0].confidence, "medium")
        self.assertEqual(
            result.matches[0].evidence,
            ("resolver-xref", "rotate"),
        )

    def test_loop_and_resolver_evidence_raise_confidence_to_high(self):
        expected = hash_api_name("VirtualProtect", "crc32-ascii")
        result = analyze_api_hashes(
            {
                "instructions": [
                    {
                        "address": 0x1000,
                        "mnemonic": "crc32",
                        "operands": "eax, byte ptr [rcx]",
                        "flow": "",
                    },
                    {
                        "address": 0x1004,
                        "mnemonic": "cmp",
                        "operands": f"eax, 0x{expected:08x}",
                        "flow": "",
                    },
                    {
                        "address": 0x1008,
                        "mnemonic": "jne",
                        "operands": "0x1000",
                        "flow": "branch",
                        "target_address": 0x1000,
                    },
                ]
            },
            _flow(),
            {
                "records": [{
                    "source": 0x1000,
                    "kind": "import",
                    "symbol": "KERNEL32.dll!GetProcAddress",
                }]
            },
        )

        self.assertEqual(result.match_count, 1)
        self.assertEqual(result.matches[0].confidence, "high")
        self.assertEqual(
            result.matches[0].evidence,
            ("backward-branch", "hash-arithmetic", "resolver-xref"),
        )

    def test_dictionary_collisions_remain_ordered_candidates(self):
        with patch(
            "twilight.api_hash._dictionary_lookup",
            return_value={
                0x12345678: (
                    (
                        "ror13-add-ascii",
                        (
                            "kernel32.dll!CreateFileA",
                            "kernel32.dll!CreateFileW",
                        ),
                    ),
                )
            },
        ):
            result = analyze_api_hashes(
                {
                    "instructions": [
                        {
                            "address": 0x1000,
                            "mnemonic": "ror",
                            "operands": "eax, 13",
                            "flow": "",
                        },
                        {
                            "address": 0x1004,
                            "mnemonic": "cmp",
                            "operands": "eax, 0x12345678",
                            "flow": "",
                        },
                        {
                            "address": 0x1008,
                            "mnemonic": "jne",
                            "operands": "0x1000",
                            "flow": "branch",
                            "target_address": 0x1000,
                        },
                    ]
                },
                _flow(),
                {},
            )

        self.assertEqual(result.match_count, 1)
        self.assertEqual(
            result.matches[0].candidates,
            (
                "kernel32.dll!CreateFileA",
                "kernel32.dll!CreateFileW",
            ),
        )
        self.assertEqual(result.matches[0].candidate_count, 2)
        self.assertFalse(result.matches[0].candidates_truncated)

    def test_known_constant_without_function_hash_signals_is_not_named(self):
        expected = hash_api_name("CreateProcessW", "crc32-ascii")
        result = analyze_api_hashes(
            {
                "instructions": [{
                    "address": 0x2000,
                    "mnemonic": "cmp",
                    "operands": f"eax, 0x{expected:08x}",
                    "flow": "",
                }]
            },
            _flow(),
            {},
        )

        self.assertEqual(result.observed_constant_count, 0)
        self.assertEqual(result.matches, ())

    def test_match_and_constant_limits_are_fail_closed(self):
        first = hash_api_name("CreateFileA", "ror13-add-ascii")
        second = hash_api_name("CreateFileW", "ror13-add-ascii")
        disassembly = {
            "instructions": [
                {
                    "address": 0x1000,
                    "mnemonic": "ror",
                    "operands": "eax, 0xd",
                    "flow": "",
                },
                {
                    "address": 0x1002,
                    "mnemonic": "cmp",
                    "operands": f"eax, 0x{first:08x}",
                    "flow": "",
                },
                {
                    "address": 0x1004,
                    "mnemonic": "cmp",
                    "operands": f"eax, 0x{second:08x}",
                    "flow": "",
                },
                {
                    "address": 0x1008,
                    "mnemonic": "jne",
                    "operands": "0x1000",
                    "flow": "branch",
                    "target_address": 0x1000,
                },
            ]
        }

        result = analyze_api_hashes(
            disassembly,
            _flow(),
            {},
            max_matches=1,
        )

        self.assertEqual(result.match_count, 1)
        self.assertTrue(result.truncated)
        with self.assertRaisesRegex(ValueError, "max_matches"):
            analyze_api_hashes({}, {}, {}, max_matches=0)
        with self.assertRaisesRegex(ValueError, "max_constants"):
            analyze_api_hashes({}, {}, {}, max_constants=0)

    def test_algorithm_names_are_explicit_and_ascii_only(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            hash_api_name("CreateFileA", "unknown")
        with self.assertRaisesRegex(ValueError, "ASCII"):
            hash_api_name("파일", "ror13-add-ascii")

    def test_malformed_nested_rows_fail_closed(self):
        result = analyze_api_hashes(
            {
                "instructions": [
                    {"address": None, "mnemonic": "ror", "operands": "eax, 13"},
                    {"address": True, "mnemonic": "cmp", "operands": "eax, 1"},
                    "not-a-row",
                ]
            },
            {
                "basic_blocks": [
                    {
                        "start": "0x1000",
                        "end": 0x1010,
                        "function_address": 0x1000,
                    },
                    {"start": 0x1000, "end": None, "function_address": 0x1000},
                ]
            },
            {"records": "not-a-list"},
        )

        self.assertEqual(result.observed_constant_count, 0)
        self.assertEqual(result.match_count, 0)


if __name__ == "__main__":
    unittest.main()
