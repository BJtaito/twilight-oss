import unittest
from types import SimpleNamespace

from twilight.gui.pseudocode_aliases import PseudocodeAliases
from twilight.reverse_workspace import build_reverse_workspace, render_pseudocode

CALLER, CALLEE = 0x140001000, 0x140001050


def _functions(*, ghidra_callee=None, recommended_callee=None):
    """Reverse-workspace functions for a caller that directly calls CALLEE."""
    callee = {"address": CALLEE, "end": CALLEE + 0x10, "name": f"sub_{CALLEE:x}"}
    if recommended_callee:
        callee["recommended_name"] = recommended_callee
    decompiled = []
    if ghidra_callee:
        decompiled = [
            {"address": CALLER, "end": CALLER + 0x20, "name": "caller", "status": "success",
             "code": f"void caller(void) {{\n    {ghidra_callee}();\n}}"},
            {"address": CALLEE, "end": CALLEE + 0x10, "name": ghidra_callee, "status": "success",
             "code": f"void {ghidra_callee}(void) {{\n    return;\n}}"},
        ]
    primary = SimpleNamespace(
        disassembly={"entry_point": CALLER, "instructions": [
            {"address": CALLER + 4, "size": 5, "mnemonic": "call",
             "operands": f"0x{CALLEE:x}", "flow": "call",
             "target_address": CALLEE, "target_kind": "direct"},
            {"address": CALLEE, "size": 1, "mnemonic": "ret", "flow": "return"},
        ]},
        control_flow={"function_candidates": [
            {"address": CALLER, "end": CALLER + 0x20, "name": "caller"}, callee,
        ]},
        decompilation={"functions": decompiled},
    )
    return {item.address: item for item in build_reverse_workspace(primary).functions}


class PseudocodeAliasTests(unittest.TestCase):
    def test_only_whole_identifiers_are_renamed(self):
        aliases = PseudocodeAliases({"init": "setup", "free": "release"})
        self.assertEqual(
            aliases.apply("r = init(); initialize(&c); free(p); freeaddrinfo(a); x_init();"),
            "r = setup(); initialize(&c); release(p); freeaddrinfo(a); x_init();",
        )

    def test_string_and_character_literals_are_evidence_and_stay_unchanged(self):
        aliases = PseudocodeAliases({"helper": "decrypt"})
        self.assertEqual(
            aliases.apply('puts("helper failed"); c = \'h\'; helper();'),
            'puts("helper failed"); c = \'h\'; decrypt();',
        )

    def test_escaped_quotes_do_not_end_a_literal_early(self):
        aliases = PseudocodeAliases({"helper": "decrypt"})
        self.assertEqual(
            aliases.apply(r'puts("a \"helper\" b"); helper();'),
            r'puts("a \"helper\" b"); decrypt();',
        )

    def test_an_alias_is_never_rewritten_by_another_alias(self):
        # Sequential replacement used to turn init_main into init_entry.
        aliases = PseudocodeAliases({"init": "init_main", "main": "entry"})
        self.assertEqual(aliases.apply("init(); main();"), "init_main(); entry();")

    def test_longest_original_wins_and_prefixes_do_not_match(self):
        aliases = PseudocodeAliases({"FUN_1000": "short", "FUN_10000": "long"})
        self.assertEqual(aliases.apply("FUN_1000(); FUN_10000(); FUN_100000();"),
                         "short(); long(); FUN_100000();")

    def test_aliases_with_spaces_and_punctuation_are_inserted_verbatim(self):
        aliases = PseudocodeAliases({"FUN_401000": "decrypt (stage 2)"})
        self.assertEqual(aliases.apply("FUN_401000(buf);"), "decrypt (stage 2)(buf);")

    def test_line_by_line_application_matches_the_whole_text(self):
        # The call-link installer renames one exported line at a time; it must
        # agree with the substitution applied to the full rendered function.
        aliases = PseudocodeAliases({"helper": "decrypt", "init": "setup"})
        text = 'void f(void) {\n  init();\n  puts("init");\n  helper(1);\n}\n'
        self.assertEqual(
            "\n".join(aliases.apply(line) for line in text.split("\n")),
            aliases.apply(text),
        )

    def test_static_calls_show_the_alias_of_a_renamed_callee(self):
        # The static view writes calls as sub_<address>, not the display name.
        recommended = f"file_activity_candidate_{CALLEE:x}"
        functions = _functions(recommended_callee=recommended)
        self.assertEqual(functions[CALLEE].display_name, recommended)
        aliases = PseudocodeAliases.for_functions({CALLEE: "decrypt_config"}, functions)
        caller = aliases.apply(render_pseudocode(functions[CALLER]))
        self.assertIn("    decrypt_config();", caller)
        self.assertNotIn(f"sub_{CALLEE:x}", caller)
        callee = aliases.apply(render_pseudocode(functions[CALLEE]))
        self.assertIn("void decrypt_config(void)", callee)

    def test_ghidra_text_shows_the_alias_where_ghidra_keeps_a_generated_name(self):
        # TWILIGHT displays a role-based name for a FUN_ function, but Ghidra's
        # C, in callers and in the function itself, keeps FUN_<address>.
        ghidra_name = f"FUN_{CALLEE:x}"
        recommended = f"file_activity_candidate_{CALLEE:x}"
        functions = _functions(ghidra_callee=ghidra_name, recommended_callee=recommended)
        self.assertEqual(functions[CALLEE].display_name, recommended)
        aliases = PseudocodeAliases.for_functions({CALLEE: "decrypt_config"}, functions)
        for address, expected in (
            (CALLER, "    decrypt_config();"),
            (CALLEE, "void decrypt_config(void)"),
        ):
            with self.subTest(function=hex(address)):
                text = aliases.apply(render_pseudocode(functions[address]))
                self.assertIn(expected, text)
                self.assertNotIn(ghidra_name, text)

    def test_extra_spellings_never_change_how_a_display_name_is_replaced(self):
        # 0x2000 is displayed under the spelling the static view uses for 0x1000.
        functions = {
            0x1000: SimpleNamespace(address=0x1000, display_name="parse", decompiler_name=""),
            0x2000: SimpleNamespace(address=0x2000, display_name="sub_1000", decompiler_name=""),
        }
        aliases = PseudocodeAliases.for_functions(
            {0x1000: "a", 0x2000: "b", 0x3000: "unknown"}, functions
        )
        self.assertEqual(
            aliases.apply("parse(); sub_1000(); sub_2000(); sub_3000();"),
            "a(); b(); b(); sub_3000();",
        )

    def test_empty_and_identity_mappings_leave_text_untouched(self):
        for mapping in ({}, {"same": "same"}, {"": "x"}, {"x": ""}):
            with self.subTest(mapping=mapping):
                aliases = PseudocodeAliases(mapping)
                self.assertFalse(aliases)
                self.assertEqual(aliases.apply("same(); x();"), "same(); x();")


if __name__ == "__main__":
    unittest.main()
