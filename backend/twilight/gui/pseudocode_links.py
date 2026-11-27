from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator

from PySide6.QtGui import QTextBlock, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import QTextBrowser

from twilight.gui.pseudocode_index import PseudocodeIndex
from twilight.reverse_workspace import ReverseFunction


_LIFTED_CALL = re.compile(
    r"^\s*(?P<name>[^();]+?\(\));\s*//\s*(?P<source>0x[0-9a-fA-F]{1,16})\s*$"
)
_C_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _direct_calls(function: ReverseFunction) -> dict[int, int]:
    targets: dict[int, set[int]] = {}
    for row in function.instructions:
        source, target = row.get("address"), row.get("target_address")
        if (
            type(source) is int
            and type(target) is int
            and row.get("flow") == "call"
            and row.get("target_kind") == "direct"
            and not row.get("computed")
        ):
            targets.setdefault(source, set()).add(target)
    return {
        source: next(iter(values))
        for source, values in targets.items()
        if len(values) == 1
    }


def _same_text(text: str) -> str:
    return text


def _call_spans(
    function: ReverseFunction, editor: QTextBrowser, index: PseudocodeIndex,
    rename: Callable[[str], str] = _same_text,
) -> Iterator[tuple[QTextBlock, int, int, int, int]]:
    document = editor.document()
    calls = _direct_calls(function)
    if not calls:
        return
    if not function.decompiled_code:
        # The static renderer emits one instruction address at the end of each line.
        block = document.firstBlock()
        while block.isValid():
            if (match := _LIFTED_CALL.fullmatch(block.text())) is not None:
                source = int(match["source"], 16)
                if source in calls:
                    yield block, match.start("name"), match.end("name"), source, calls[source]
            block = block.next()
        return

    # Ghidra's C view can contain unbound names. Link a token only when the
    # existing export binds it to a direct call on the exact displayed line.
    # The displayed text carries the analyst's function aliases, so compare it
    # with the exported line after applying the same aliases.
    for block_number, line in index.decompiler_rows:
        block = document.findBlockByNumber(block_number)
        if not block.isValid():
            break
        expected = line.get("text")
        text = block.text()
        if not isinstance(expected, str) or text.strip() != rename(expected).strip():
            continue
        tokens = line.get("tokens")
        if not isinstance(tokens, (tuple, list)):
            continue
        spans: dict[tuple[int, int], set[tuple[int, int]]] = {}
        for token in tokens:
            if not isinstance(token, dict) or token.get("pcode") != "CALL":
                continue
            source, name = token.get("min_address"), token.get("text")
            if type(source) is not int or source not in calls:
                continue
            if not isinstance(name, str) or not _C_IDENTIFIER.fullmatch(name):
                continue
            shown = rename(name)
            matches = list(re.finditer(rf"(?<!\w){re.escape(shown)}(?=\s*\()", text))
            if len(matches) == 1:
                match = matches[0]
                spans.setdefault(match.span(), set()).add((source, calls[source]))
        for (start, end), links in spans.items():
            if len(links) == 1:
                source, target = next(iter(links))
                yield block, start, end, source, target


def install_pseudocode_call_links(
    editor: QTextBrowser, function: ReverseFunction, known_functions: Collection[int],
    index: PseudocodeIndex, rename: Callable[[str], str] = _same_text,
) -> frozenset[tuple[int, int]]:
    """Underline local direct-call links without changing the displayed text.

    ``rename`` must be the alias substitution used to render the displayed text,
    so a renamed callee keeps its link.
    """
    installed: set[tuple[int, int]] = set()
    for block, start, end, source, target in _call_spans(function, editor, index, rename):
        if target not in known_functions:
            continue
        # QTextCursor positions are UTF-16 code units; Python spans count characters.
        text = block.text()
        prefix = text[:start].encode("utf-16-le", errors="surrogatepass")
        span = text[start:end].encode("utf-16-le", errors="surrogatepass")
        cursor = QTextCursor(editor.document())
        cursor.setPosition(block.position() + len(prefix) // 2)
        cursor.setPosition(
            cursor.position() + len(span) // 2,
            QTextCursor.MoveMode.KeepAnchor,
        )
        style = QTextCharFormat()
        style.setAnchor(True)
        style.setAnchorHref(f"twilight://call/0x{source:x}/0x{target:x}")
        style.setFontUnderline(True)
        style.setToolTip(f"0x{target:x} 호출 대상 함수로 이동")
        cursor.mergeCharFormat(style)
        installed.add((source, target))
    return frozenset(installed)
