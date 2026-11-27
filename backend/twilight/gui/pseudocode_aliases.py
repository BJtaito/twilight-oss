"""Apply analyst function aliases to rendered pseudocode without side effects.

Renaming a function must change only the identifiers that name that function.
It must not touch other identifiers that merely contain the old name
(``init`` inside ``initialize``), and it must not touch string or character
literals: those are evidence copied from the binary, and showing an altered
string would misrepresent what the sample contains. Aliases are applied in a
single pass over the original text, so one alias is never rewritten by another.

This module has no Qt dependency so the rules can be tested directly.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from twilight.reverse_workspace import ReverseFunction

# C string and character literals. They cannot span a raw newline in C, so the
# result of applying aliases line by line equals applying them to the whole text.
_LITERAL = r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\''
_IDENTIFIER_CHARS = "A-Za-z0-9_"


class PseudocodeAliases:
    """A compiled, reusable alias substitution for one rendered function."""

    __slots__ = ("_aliases", "_pattern")

    def __init__(self, aliases: Mapping[str, str]) -> None:
        self._aliases = {
            original: alias
            for original, alias in aliases.items()
            if original and alias and alias != original
        }
        if not self._aliases:
            self._pattern: re.Pattern[str] | None = None
            return
        # Longest names first so the alternation prefers the longest original
        # that starts at a position; the boundary checks reject partial names.
        names = "|".join(
            re.escape(name) for name in sorted(self._aliases, key=len, reverse=True)
        )
        self._pattern = re.compile(
            rf"(?P<literal>{_LITERAL})"
            rf"|(?<![{_IDENTIFIER_CHARS}])(?P<name>{names})(?![{_IDENTIFIER_CHARS}])"
        )

    @classmethod
    def for_functions(
        cls, aliases: Mapping[int, str], functions: Mapping[int, ReverseFunction]
    ) -> PseudocodeAliases:
        """Compile analyst aliases (function address -> new name) for display.

        Pseudocode can spell a function differently from its display name: the
        static view writes calls as ``sub_<address>``, and Ghidra keeps its own
        name (such as ``FUN_<address>``) where TWILIGHT shows a role-based one.
        Every spelling of a renamed function is mapped to its alias.
        """

        renamed = [
            (function, alias)
            for address, alias in aliases.items()
            if (function := functions.get(address)) is not None
        ]
        names: dict[str, str] = {}
        # Two functions can share a display name; keep the first alias, as the
        # earlier sequential replacement effectively did.
        for function, alias in renamed:
            names.setdefault(function.display_name, alias)
        # The other spellings only fill gaps, so they never change how a
        # display name is replaced.
        for function, alias in renamed:
            names.setdefault(f"sub_{function.address:x}", alias)
            if function.decompiler_name:
                names.setdefault(function.decompiler_name, alias)
        return cls(names)

    def __bool__(self) -> bool:
        return self._pattern is not None

    def apply(self, text: str) -> str:
        """Return ``text`` with whole-identifier aliases applied outside literals."""
        if self._pattern is None:
            return text
        return self._pattern.sub(self._replacement, text)

    def _replacement(self, match: re.Match[str]) -> str:
        name = match.group("name")
        return match.group(0) if name is None else self._aliases[name]
