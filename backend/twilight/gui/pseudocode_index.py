from __future__ import annotations

import re
from dataclasses import dataclass, field

from twilight.reverse_workspace import ReverseFunction


_LIFTED_ADDRESS = re.compile(r"\s//\s*(0x[0-9a-fA-F]{1,16})\s*$")


@dataclass(frozen=True, slots=True)
class PseudocodeIndex:
    block_by_address: dict[int, int] = field(default_factory=dict)
    address_by_block: dict[int, int] = field(default_factory=dict)
    decompiler_rows: tuple[tuple[int, dict], ...] = ()

    @classmethod
    def build(cls, function: ReverseFunction, text: str) -> PseudocodeIndex:
        if not function.decompiled_code:
            instructions = {row.get("address") for row in function.instructions
                            if type(row.get("address")) is int}
            by_block = {}
            for block, line in enumerate(text.split("\n")):
                match = _LIFTED_ADDRESS.search(line)
                if match is not None:
                    address = int(match[1], 16)
                    if address in instructions:
                        by_block[block] = address
            return cls({address: block for block, address in by_block.items()}, by_block)

        rows = _match_ghidra_rows(function, text)
        by_block = {}
        best: dict[int, tuple[int, int]] = {}
        for block, line in rows:
            raw_tokens = line.get("tokens")
            tokens = raw_tokens if isinstance(raw_tokens, (tuple, list)) else ()
            exact = _endpoints(function, tokens)
            bounds = _endpoints(function, (line,)) - exact
            candidates = exact or bounds
            if candidates:
                by_block[block] = min(candidates)
            # A token bound to this instruction is more specific than a line's
            # overall endpoints. Never use interior addresses or nearest lines.
            for rank, endpoints in enumerate((exact, bounds)):
                for address in endpoints:
                    best[address] = min(best.get(address, (rank, block)), (rank, block))
        return cls(
            {address: block for address, (_, block) in best.items()},
            by_block,
            rows,
        )


def _endpoints(function: ReverseFunction, records) -> set[int]:
    return {
        address
        for record in records
        if isinstance(record, dict)
        for key in ("min_address", "max_address")
        if type(address := record.get(key)) is int
        and function.address <= address < function.end
    }


def _match_ghidra_rows(
    function: ReverseFunction, text: str,
) -> tuple[tuple[int, dict], ...]:
    # Align the existing C text and exported markup. Ignore whitespace-only lines
    # on either side, and stop if a nonblank line differs. Either export can be
    # truncated, so never skip an unmatched statement and assign its addresses.
    code = function.decompiled_code.rstrip()
    suffix = code + "\n"
    if not text.endswith(suffix):
        return ()
    first_code_block = text[:-len(suffix)].count("\n")
    source = (
        (index, value.strip())
        for index, value in enumerate(code.split("\n"), first_code_block)
        if value.strip()
    )
    evidence = (
        (row, value.strip())
        for row in function.decompiler_lines
        if isinstance(value := row.get("text"), str) and value.strip()
    )
    result = []
    for (index, visible), (row, exported) in zip(source, evidence):
        if visible != exported:
            break
        result.append((index, row))
    return tuple(result)
