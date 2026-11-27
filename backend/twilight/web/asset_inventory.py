"""Summarize a local inventory whose asset identities have already been removed."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import re

from twilight.local_file import LocalFileError, read_local_file

MAX_INVENTORY_BYTES = 1024 * 1024
MAX_INVENTORY_ROWS = 10_000
ASSET_TYPES = ("web", "api", "host", "service", "storage", "other")
_ASSET_ID = re.compile(r"asset#[1-9][0-9]{0,8}")
_DUPLICATE_FIELDS = object()


class AssetInventoryError(ValueError):
    """An invalid inventory. Messages contain no input values or paths."""


@dataclass(frozen=True, slots=True)
class InventoryAsset:
    label: str
    kind: str
    occurrences: int

    def row(self) -> tuple[str, str, str]:
        return self.label, self.kind, str(self.occurrences)


@dataclass(frozen=True, slots=True)
class AssetInventory:
    input_rows: int
    assets: tuple[InventoryAsset, ...]

    @property
    def unique_assets(self) -> int:
        return len(self.assets)

    @property
    def duplicate_rows(self) -> int:
        return self.input_rows - self.unique_assets

    def by_type(self) -> dict[str, int]:
        counts = Counter(asset.kind for asset in self.assets)
        return {kind: counts[kind] for kind in ASSET_TYPES}

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "input_rows": self.input_rows,
            "unique_assets": self.unique_assets,
            "duplicate_rows": self.duplicate_rows,
            "by_type": self.by_type(),
            "assets": [
                {"label": asset.label, "type": asset.kind, "occurrences": asset.occurrences}
                for asset in self.assets
            ],
        }

    def display_text(self) -> str:
        counts = ", ".join(f"{kind} {count}" for kind, count in self.by_type().items())
        lines = [
            f"Asset inventory: {self.input_rows} rows, {self.unique_assets} unique assets, "
            f"{self.duplicate_rows} duplicate rows.",
            f"Unique by type: {counts}.",
        ]
        if self.assets:
            lines.extend(("", "Asset\tType\tOccurrences"))
            lines.extend("\t".join(asset.row()) for asset in self.assets)
        return "\n".join(lines) + "\n"


def _json_object(pairs: list[tuple[str, object]]) -> object:
    fields = dict(pairs)
    return fields if len(fields) == len(pairs) else _DUPLICATE_FIELDS


def _require_fields(value: object, fields: tuple[str, ...], context: str) -> dict:
    if value is _DUPLICATE_FIELDS:
        raise AssetInventoryError(f"{context}: duplicate JSON field names.")
    if not isinstance(value, dict) or value.keys() != set(fields):
        raise AssetInventoryError(f"{context}: expected an object with only {' and '.join(fields)}.")
    return value


def load_asset_inventory(path: Path) -> AssetInventory:
    try:
        raw = read_local_file(path, MAX_INVENTORY_BYTES, "Asset inventory")
    except LocalFileError as exc:
        raise AssetInventoryError(str(exc)) from None
    try:
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_json_object)
    except UnicodeDecodeError:
        raise AssetInventoryError("Asset inventory must be UTF-8 JSON.") from None
    except json.JSONDecodeError as exc:
        raise AssetInventoryError(
            f"Invalid inventory JSON at line {exc.lineno}, column {exc.colno}."
        ) from None
    except (ValueError, RecursionError):
        raise AssetInventoryError("Invalid or excessively nested inventory JSON.") from None

    root = _require_fields(document, ("schema_version", "assets"), "Asset inventory")
    version = root["schema_version"]
    if type(version) is not int or version != 1:
        raise AssetInventoryError("Asset inventory schema_version must be the integer 1.")
    rows = root["assets"]
    if not isinstance(rows, list):
        raise AssetInventoryError("Asset inventory assets must be an array.")
    if len(rows) > MAX_INVENTORY_ROWS:
        raise AssetInventoryError(f"Asset inventory exceeds the {MAX_INVENTORY_ROWS:,}-row limit.")

    # The submitted labels are used only for equality inside this file.
    grouped: dict[str, tuple[str, int]] = {}
    for number, row in enumerate(rows, 1):
        context = f"item {number}"
        fields = _require_fields(row, ("id", "type"), context)
        asset_id, kind = fields["id"], fields["type"]
        if not isinstance(asset_id, str) or not _ASSET_ID.fullmatch(asset_id):
            raise AssetInventoryError(f"{context}: id must be an asset# number (1 to 9 digits).")
        if not isinstance(kind, str) or kind not in ASSET_TYPES:
            raise AssetInventoryError(f"{context}: type must be one of {', '.join(ASSET_TYPES)}.")
        previous = grouped.get(asset_id)
        if previous is not None and previous[0] != kind:
            raise AssetInventoryError(f"{context}: the same id has conflicting types.")
        grouped[asset_id] = (kind, (previous[1] if previous else 0) + 1)

    return AssetInventory(
        input_rows=len(rows),
        assets=tuple(
            InventoryAsset(f"asset#{number}", kind, count)
            for number, (kind, count) in enumerate(grouped.values(), 1)
        ),
    )
