from dataclasses import dataclass
import unittest

from twilight.ctf_workspace import CtfNavigationIndex


@dataclass(frozen=True)
class Function:
    address: int
    end: int
    display_name: str
    instructions: tuple[dict, ...]
    references: tuple[dict, ...]
    review_score: int = 0


class CtfNavigationIndexTests(unittest.TestCase):
    def setUp(self):
        self.low = Function(
            0x1000,
            0x1010,
            "low_priority",
            ({"address": 0x1000}, {"address": 0x1005}),
            (
                {
                    "source": 0x1005,
                    "target": 0x3000,
                    "kind": "string",
                    "symbol": "Correct flag",
                    "resolved": True,
                },
            ),
            10,
        )
        self.high = Function(
            0x2000,
            0x2010,
            "check_flag",
            ({"address": 0x2000}, {"address": 0x2003}),
            (
                {
                    "source": 0x2003,
                    "target": 0x3000,
                    "kind": "string",
                    "symbol": "Correct flag",
                    "resolved": True,
                },
            ),
            80,
        )
        self.index = CtfNavigationIndex((self.low, self.high))

    def test_direct_code_resolves_to_its_function_and_nearest_instruction(self):
        location = self.index.resolve(0x1007)

        self.assertEqual(location.function_address, 0x1000)
        self.assertEqual(location.function_name, "low_priority")
        self.assertEqual(location.instruction_address, 0x1005)
        self.assertEqual(location.resolution, "direct-code")

    def test_string_target_opens_highest_priority_referencing_function(self):
        location = self.index.resolve(0x3000, prefer_incoming=True)

        self.assertEqual(location.function_address, 0x2000)
        self.assertEqual(location.instruction_address, 0x2003)
        self.assertEqual(location.reference_target, 0x3000)
        self.assertEqual(len(location.incoming_references), 2)
        self.assertEqual(location.incoming_references[0]["source"], 0x2003)

    def test_unknown_address_remains_explicitly_unresolved(self):
        location = self.index.resolve(0x9000)

        self.assertIsNone(location.function_address)
        self.assertIsNone(location.instruction_address)
        self.assertEqual(location.resolution, "unresolved")

    def test_selected_string_reference_does_not_fall_back_to_a_different_source(self):
        selected = self.index.resolve_string(0x3000, reference_source=0x1005)
        self.assertEqual(selected.function_address, 0x1000)
        self.assertEqual(selected.instruction_address, 0x1005)
        self.assertEqual([row["source"] for row in selected.incoming_references], [0x2003, 0x1005])

        absent = self.index.resolve_string(0x3000, reference_source=0x1000)
        self.assertEqual(absent.resolution, "unresolved")
        self.assertIsNone(absent.instruction_address)


if __name__ == "__main__":
    unittest.main()
