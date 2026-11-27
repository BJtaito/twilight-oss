from __future__ import annotations

from collections.abc import Iterable


def matches_filter(
    values: Iterable[object],
    *,
    query: str = "",
    risk: str = "all",
    category: str = "all",
    kind: str = "all",
    encoding: str = "all",
    reference: str = "all",
    row_risk: str = "",
    row_category: str = "",
    row_kind: str = "",
    row_encoding: str = "",
    row_referenced: bool | str = False,
) -> bool:
    needle = query.strip().casefold()
    if needle and needle not in " ".join(str(value) for value in values).casefold():
        return False
    if risk != "all" and row_risk.casefold() != risk.casefold():
        return False
    if category != "all" and row_category.casefold() != category.casefold():
        return False
    if kind != "all" and row_kind.casefold() != kind.casefold():
        return False
    if encoding != "all" and row_encoding.casefold() != encoding.casefold():
        return False
    referenced = (
        row_referenced
        if isinstance(row_referenced, bool)
        else str(row_referenced).casefold()
        in {"yes", "true", "referenced", "1"}
    )
    if reference == "referenced" and not referenced:
        return False
    if reference == "unreferenced" and referenced:
        return False
    return True
