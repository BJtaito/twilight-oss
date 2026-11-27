"""Structure of a JSON document, without its values, and the difference of two.

``json_shape`` records, for every JSON path, which types appear there and, for
arrays, how many items they hold. Values are never kept. Object keys that look
like identifiers or secrets (numbers, UUIDs, ObjectIds, long tokens, e-mail
addresses) are replaced by ``{key}`` and merged, so a map keyed by user IDs
shows one path instead of leaking every ID.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import re
from typing import Any
from urllib.parse import unquote

MAX_DEPTH = 32
MAX_NODES = 100_000
MAX_JSON_CHARS = 8 * 1024 * 1024
_IDENTIFIER_KEY = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"[0-9a-fA-F]{24}|[A-Fa-f0-9]{32,}|[A-Za-z0-9_-]{32,}|[^@\s]+@[^@\s]+\.[A-Za-z]{2,})$"
)
_PLAIN_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]{0,63}$")


class JsonShapeError(ValueError):
    """A body is not JSON. Never quotes the body."""


class JsonShapeLimitError(JsonShapeError):
    """Valid JSON that exceeds the comparison limits; comparing a partial shape would mislead."""


@dataclass
class _Node:
    types: set[str] = field(default_factory=set)
    lengths: set[int] = field(default_factory=set)


def _type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _child(path: str, key: str) -> str:
    # Judge the decoded key too, so a percent-encoded e-mail or token is still masked.
    if _IDENTIFIER_KEY.match(key) or _IDENTIFIER_KEY.match(unquote(key)):
        return f"{path}.{{key}}"
    if _PLAIN_KEY.match(key):
        return f"{path}.{key}"
    return f"{path}[{json.dumps(key[:64])}]"


def json_shape(text: str) -> dict[str, _Node]:
    if len(text) > MAX_JSON_CHARS:
        raise JsonShapeLimitError("The JSON body is larger than the comparison limit.")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        raise JsonShapeError("The body is not JSON.") from None
    except RecursionError:
        raise JsonShapeLimitError("The JSON body is nested too deeply to compare.") from None
    shape: dict[str, _Node] = {}
    pending = [("$", document, 0)]
    nodes = 0
    while pending:
        path, value, depth = pending.pop()
        if depth > MAX_DEPTH:
            # Skipping deeper values would hide their differences; refuse instead.
            raise JsonShapeLimitError(f"The JSON body is nested deeper than {MAX_DEPTH} levels.")
        nodes += 1
        if nodes > MAX_NODES:
            raise JsonShapeLimitError(f"The JSON body has more than {MAX_NODES} values.")
        node = shape.setdefault(path, _Node())
        node.types.add(_type(value))
        if isinstance(value, dict):
            pending.extend((_child(path, str(key)), item, depth + 1) for key, item in value.items())
        elif isinstance(value, list):
            node.lengths.add(len(value))
            pending.extend((f"{path}[]", item, depth + 1) for item in value)
    return shape


@dataclass(frozen=True, slots=True)
class ShapeRow:
    path: str
    a_types: tuple[str, ...]
    b_types: tuple[str, ...]
    a_lengths: tuple[int, ...]
    b_lengths: tuple[int, ...]
    observations: tuple[str, ...]

    def row(self) -> tuple[str, ...]:
        def kinds(types, lengths):
            if not types:
                return "-"
            text = "|".join(types)
            return f"{text} ({'/'.join(map(str, lengths))})" if lengths else text

        return (self.path, kinds(self.a_types, self.a_lengths), kinds(self.b_types, self.b_lengths),
                " · ".join(SHAPE_LABELS[item] for item in self.observations) or "같음")


SHAPE_LABELS = {
    "only-b": "B에만 있음",
    "only-a": "A에만 있음",
    "type-differs": "타입 다름",
    "length-differs": "배열 길이 다름",
}
SHAPE_HEADERS = ("JSON 경로", "A", "B", "관찰")


def compare_shapes(a: dict[str, _Node], b: dict[str, _Node], *, include_same: bool = False) -> tuple[ShapeRow, ...]:
    rows = []
    for path in sorted(a.keys() | b.keys()):
        left, right = a.get(path), b.get(path)
        observations = []
        if left is None:
            observations.append("only-b")
        elif right is None:
            observations.append("only-a")
        else:
            if left.types != right.types:
                observations.append("type-differs")
            if left.lengths != right.lengths and (left.lengths or right.lengths):
                observations.append("length-differs")
        if observations or include_same:
            rows.append(ShapeRow(
                path,
                tuple(sorted(left.types)) if left else (), tuple(sorted(right.types)) if right else (),
                tuple(sorted(left.lengths)) if left else (), tuple(sorted(right.lengths)) if right else (),
                tuple(observations),
            ))
    return tuple(rows)


@dataclass(frozen=True, slots=True)
class JsonShapeComparison:
    method: str
    origin: str
    path: str
    a_entry: int
    b_entry: int
    a_status: int
    b_status: int
    a_json: bool
    b_json: bool
    rows: tuple[ShapeRow, ...]
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, **asdict(self)}

    def display_text(self) -> str:
        lines = [
            f"{self.method} {self.origin}{self.path}",
            f"A #{self.a_entry} (status {self.a_status}{'' if self.a_json else ', not JSON'}) · "
            f"B #{self.b_entry} (status {self.b_status}{'' if self.b_json else ', not JSON'})",
            "",
            "\t".join(SHAPE_HEADERS),
        ]
        lines += ["\t".join(item.row()) for item in self.rows]
        lines += ["", *[f"Note: {note}" for note in self.notes]]
        return "\n".join(lines).rstrip() + "\n"
