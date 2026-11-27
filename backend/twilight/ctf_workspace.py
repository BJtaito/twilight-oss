from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True, slots=True)
class CtfCodeLocation:
    """One evidence-backed destination inside the CTF reverse workspace."""

    requested_address: int
    function_address: int | None
    function_name: str
    instruction_address: int | None
    reference_target: int | None
    incoming_references: tuple[dict[str, Any], ...]
    resolution: str


class CtfNavigationIndex:
    """Resolve strings, XREFs and code addresses to one synchronized view.

    The index only rearranges existing reverse-workspace evidence.  It never
    invents function boundaries, instructions or references.
    """

    def __init__(self, functions: Iterable[object]) -> None:
        self._functions = tuple(
            sorted(functions, key=lambda item: int(getattr(item, "address", 0)))
        )
        self._starts = tuple(
            int(getattr(item, "address", 0)) for item in self._functions
        )
        incoming: dict[int, list[dict[str, Any]]] = {}
        string_interiors: dict[int, list[dict[str, Any]]] = {}
        for function in self._functions:
            for reference in getattr(function, "references", ()):
                if not isinstance(reference, dict):
                    continue
                target = reference.get("target")
                if not isinstance(target, int):
                    continue
                incoming.setdefault(target, []).append(reference)
                base = reference.get("symbol_address")
                offset = reference.get("symbol_offset")
                if (
                    reference.get("kind") == "string"
                    and type(base) is int and type(offset) is int
                    and 0 <= base < target and target - base == offset
                    and (reference.get("encoding") != "utf-16le" or offset % 2 == 0)
                ):
                    string_interiors.setdefault(base, []).append(reference)
        self._incoming = {
            target: tuple(sorted(rows, key=self._reference_sort_key))
            for target, rows in incoming.items()
        }
        self._string_interiors = string_interiors

    def references_to(self, address: int) -> tuple[dict[str, Any], ...]:
        return self._incoming.get(int(address), ())

    def function_containing(self, address: int) -> object | None:
        if not self._functions:
            return None
        index = bisect_right(self._starts, int(address)) - 1
        if index < 0:
            return None
        function = self._functions[index]
        start = int(getattr(function, "address", 0))
        end = int(getattr(function, "end", start + 1))
        return function if start <= int(address) < max(start + 1, end) else None

    def resolve(
        self,
        address: int,
        *,
        prefer_incoming: bool = False,
    ) -> CtfCodeLocation:
        requested = int(address)
        return self._resolve(
            requested,
            self.references_to(requested),
            self.function_containing(requested),
            prefer_incoming=prefer_incoming,
        )

    def resolve_string(
        self, address: int, *, reference_source: int | None = None,
    ) -> CtfCodeLocation:
        """Follow the chosen reference, or the first observed use if none was chosen."""
        requested = int(address)
        exact = (
            row for row in self.references_to(requested)
            if row.get("kind") in ("string", "data", "address", "reference")
        )
        incoming = tuple(sorted(
            (*exact, *self._string_interiors.get(requested, ())),
            key=self._reference_sort_key,
        ))
        return self._resolve(
            requested, incoming, None, prefer_incoming=True, exact_reference=True,
            reference_source=reference_source,
        )

    def _resolve(
        self,
        requested: int,
        incoming: tuple[dict[str, Any], ...],
        direct_function: object | None,
        *,
        prefer_incoming: bool,
        exact_reference: bool = False,
        reference_source: int | None = None,
    ) -> CtfCodeLocation:
        if incoming and (prefer_incoming or direct_function is None):
            for reference in incoming:
                source = int(reference.get("source", 0))
                if reference_source is not None and source != reference_source:
                    continue
                function = self.function_containing(source)
                if function is not None:
                    return self._location(
                        requested=requested,
                        function=function,
                        instruction_address=(
                            source if exact_reference else self._instruction_address(function, source)
                        ),
                        reference_target=requested,
                        incoming=incoming,
                        resolution="incoming-reference",
                    )

        if direct_function is not None:
            return self._location(
                requested=requested,
                function=direct_function,
                instruction_address=self._instruction_address(
                    direct_function, requested
                ),
                reference_target=None,
                incoming=incoming,
                resolution="direct-code",
            )

        return CtfCodeLocation(
            requested_address=requested,
            function_address=None,
            function_name="",
            instruction_address=None,
            reference_target=requested if incoming else None,
            incoming_references=incoming,
            resolution="unresolved",
        )

    def _location(
        self,
        *,
        requested: int,
        function: object | None,
        instruction_address: int | None,
        reference_target: int | None,
        incoming: tuple[dict[str, Any], ...],
        resolution: str,
    ) -> CtfCodeLocation:
        if function is None:
            return CtfCodeLocation(
                requested_address=requested,
                function_address=None,
                function_name="",
                instruction_address=instruction_address,
                reference_target=reference_target,
                incoming_references=incoming,
                resolution="unresolved",
            )
        start = int(getattr(function, "address", 0))
        name = str(
            getattr(function, "display_name", "")
            or getattr(function, "name", "")
            or f"sub_{start:x}"
        )
        return CtfCodeLocation(
            requested_address=requested,
            function_address=start,
            function_name=name,
            instruction_address=instruction_address,
            reference_target=reference_target,
            incoming_references=incoming,
            resolution=resolution,
        )

    @staticmethod
    def _instruction_address(function: object | None, requested: int) -> int | None:
        if function is None:
            return None
        addresses = sorted(
            int(row.get("address", 0))
            for row in getattr(function, "instructions", ())
            if isinstance(row, dict) and isinstance(row.get("address"), int)
        )
        if not addresses:
            return None
        index = bisect_right(addresses, int(requested)) - 1
        return addresses[max(0, index)]

    def _reference_sort_key(self, reference: dict[str, Any]) -> tuple[int, int]:
        source = int(reference.get("source", 0))
        function = self.function_containing(source)
        score = int(getattr(function, "review_score", 0)) if function else 0
        return (-score, source)
