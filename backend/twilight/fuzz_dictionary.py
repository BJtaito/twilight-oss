"""Build an AFL/libFuzzer dictionary from a target's strings and constants.

A fuzzer that knows a format's keywords and magic bytes reaches deep code far
faster than one mutating from scratch. Twilight already extracts a target's
strings, so this turns tokens (strings, magic numbers, imported API names) into
a dictionary file in the format AFL++ and libFuzzer both read (``-dict=``).

The output is text; nothing is executed. The resulting file is passed to the
fuzzer the analyst runs under their own isolation.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# AFL recommends short tokens; very long ones rarely help and bloat the dict.
DEFAULT_MIN_LENGTH = 2
DEFAULT_MAX_LENGTH = 64
DEFAULT_MAX_ENTRIES = 2048



def _as_bytes(token: object) -> bytes:
    if isinstance(token, bytes):
        return token
    if isinstance(token, str):
        return token.encode("utf-8", "surrogatepass")
    raise TypeError(f"token must be bytes or str, not {type(token).__name__}")


def escape_token(token: bytes) -> str:
    """Render bytes as an AFL/libFuzzer dictionary quoted literal.

    Printable ASCII is kept; a backslash and a double quote are escaped; every
    other byte becomes ``\\xNN``. The format is shared by AFL++ and libFuzzer.
    """

    out = ['"']
    for byte in token:
        if byte == 0x5C:  # backslash
            out.append("\\\\")
        elif byte == 0x22:  # double quote
            out.append('\\"')
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    out.append('"')
    return "".join(out)


def build_dictionary(
    tokens: Iterable[object],
    *,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_length: int = DEFAULT_MAX_LENGTH,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> str:
    """Build dictionary text from tokens, deduplicated and bounded.

    Tokens may be ``bytes`` or ``str``. Each distinct token within the length
    bounds becomes one ``name="literal"`` line; names are stable and unique.
    """

    if min_length < 1 or max_length < min_length:
        raise ValueError("require 1 <= min_length <= max_length")
    if not 1 <= max_entries <= 100_000:
        raise ValueError("max_entries must be from 1 to 100000")

    seen: set[bytes] = set()
    lines: list[str] = []
    for token in tokens:
        data = _as_bytes(token)
        if not min_length <= len(data) <= max_length:
            continue
        if data in seen:
            continue
        seen.add(data)
        lines.append(f"tw_{len(lines)}={escape_token(data)}")
        if len(lines) >= max_entries:
            break
    return "\n".join(lines) + ("\n" if lines else "")


def tokens_from_bytes(data: bytes, *, min_length: int = 4) -> list[bytes]:
    """Extract printable ASCII runs from bytes as candidate dictionary tokens."""

    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    return pattern.findall(data)


def magic_tokens(values: Iterable[int], *, widths: Iterable[int] = (4,)) -> list[bytes]:
    """Encode integer magic constants as little- and big-endian byte tokens.

    File formats are often recognised by a magic number; feeding both byte
    orders lets the fuzzer discover length and tag fields it would rarely hit.
    """

    widths = tuple(widths)
    for width in widths:
        if width not in (1, 2, 4, 8):
            raise ValueError("widths must be among 1, 2, 4, 8")
    tokens: list[bytes] = []
    for value in values:
        for width in widths:
            if 0 <= value < (1 << (8 * width)):
                tokens.append(value.to_bytes(width, "little"))
                if width > 1:
                    tokens.append(value.to_bytes(width, "big"))
    return tokens


# --- Composing a dictionary file from presets, sample files and tokens -------

MAX_TOKEN_SOURCE_BYTES = 32 * 1024 * 1024
MAX_TOKEN_SOURCE_FILES = 16


class FuzzDictionaryError(ValueError):
    """A dictionary request could not be fulfilled."""


def preset_names() -> tuple[str, ...]:
    """Names of the bundled AFL++ format dictionaries (``png``, ``pdf``, ...)."""

    from twilight._afl_dictionaries import AFL_DICTIONARIES

    return tuple(sorted(AFL_DICTIONARIES))


def preset_dictionary(name: str) -> str:
    from twilight._afl_dictionaries import AFL_DICTIONARIES, AFL_DICTIONARY_TAG

    text = AFL_DICTIONARIES.get(name)
    if text is None:
        raise FuzzDictionaryError(
            f"Unknown dictionary preset {name!r}; choose from: {', '.join(preset_names())}."
        )
    return f"# --- AFL++ {AFL_DICTIONARY_TAG} {name}.dict (Apache-2.0) ---\n{text.rstrip()}\n"


def tokens_from_files(paths: Iterable[object], *, min_length: int = 4) -> list[bytes]:
    """Printable ASCII runs from local sample or target files, in file order."""

    from pathlib import Path

    from twilight.local_file import LocalFileError, read_local_file

    paths = list(paths)
    if len(paths) > MAX_TOKEN_SOURCE_FILES:
        raise FuzzDictionaryError(f"Select at most {MAX_TOKEN_SOURCE_FILES} token source files.")
    tokens: list[bytes] = []
    for path in paths:
        try:
            data = read_local_file(Path(path), MAX_TOKEN_SOURCE_BYTES, "Token source file")
        except LocalFileError as exc:
            raise FuzzDictionaryError(str(exc)) from exc
        tokens.extend(tokens_from_bytes(data, min_length=min_length))
    return tokens


def compose_dictionary(
    *,
    presets: Iterable[str] = (),
    token_files: Iterable[object] = (),
    tokens: Iterable[object] = (),
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> str:
    """One dictionary file: chosen presets first, then tokens from files and the caller.

    Extracted tokens are deduplicated and bounded by :func:`build_dictionary`.
    The text is only written for a fuzzer the analyst runs themselves.
    """

    blocks = [preset_dictionary(name) for name in dict.fromkeys(presets)]
    extracted = [*tokens, *tokens_from_files(token_files)]
    if extracted:
        built = build_dictionary(extracted, max_entries=max_entries)
        if built:
            blocks.append("# --- Tokens extracted by Twilight ---\n" + built)
    if not blocks:
        raise FuzzDictionaryError("Choose a preset, a token source file or at least one token.")
    return "\n".join(blocks)
