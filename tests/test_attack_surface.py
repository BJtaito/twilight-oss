import unittest

from twilight.attack_surface import analyze_attack_surface
from twilight.pe_imports import PeImport


def _imports(*pairs):
    return tuple(PeImport(dll, name, None, 0x1000 + i) for i, (dll, name) in enumerate(pairs))


class AttackSurfaceTests(unittest.TestCase):
    def test_classifies_and_ranks_by_risk(self):
        surface = analyze_attack_surface(
            _imports(
                ("msvcrt.dll", "printf"),
                ("kernel32.dll", "CreateProcessW"),
                ("msvcrt.dll", "strcpy"),
            )
        )
        self.assertEqual(surface.highest_risk(), "high")
        # High-risk leads come first.
        self.assertEqual(surface.matches[0].risk, "high")
        self.assertEqual(surface.matches[-1].category, "format-string")

    def test_benign_imports_are_ignored(self):
        surface = analyze_attack_surface(
            _imports(("kernel32.dll", "CloseHandle"), ("kernel32.dll", "GetLastError"))
        )
        self.assertEqual(surface.matches, ())
        self.assertIsNone(surface.highest_risk())

    def test_matching_is_case_insensitive(self):
        surface = analyze_attack_surface(_imports(("msvcrt.dll", "STRCPY")))
        self.assertEqual(len(surface.matches), 1)
        self.assertEqual(surface.matches[0].category, "memory-unsafe")
        self.assertEqual(surface.matches[0].cwe, "CWE-120")

    def test_same_api_in_two_dlls_is_reported_once_each(self):
        surface = analyze_attack_surface(
            _imports(("a.dll", "system"), ("b.dll", "system"), ("a.dll", "system"))
        )
        self.assertEqual(len(surface.matches), 2)
        self.assertEqual({m.dll for m in surface.matches}, {"a.dll", "b.dll"})

    def test_ordinal_only_imports_are_skipped(self):
        ordinal = (PeImport("ws2_32.dll", None, 115, 0x1000),)
        self.assertEqual(analyze_attack_surface(ordinal).matches, ())

    def test_by_category_groups_matches(self):
        surface = analyze_attack_surface(
            _imports(("k.dll", "LoadLibraryA"), ("k.dll", "GetProcAddress"))
        )
        grouped = surface.by_category()
        self.assertEqual(len(grouped["library-load"]), 2)


if __name__ == "__main__":
    unittest.main()
