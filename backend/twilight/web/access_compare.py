"""Line up what two accounts' HAR exports observed, endpoint by endpoint.

Record the same flows as account A and as account B (for example in Burp),
export each as HAR, and compare. Nothing is sent. For each endpoint of the same
origin (scheme, host and port), with object identifiers and token-like segments
masked, the result shows A's and B's status codes, response sizes and whether
each account was seen there, plus observations worth a closer look.

These are observations, not findings: a request seen in one export only, or
200 for both accounts, does not by itself show an access-control problem.
Identifier values never appear in the output; each gets an id#N label that is
only meaningful within one comparison, so the same identifier can be followed
across A and B, and rows point to HAR entry numbers to find the request.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from twilight.local_file import read_local_file
from twilight.web.har import _is_sensitive_query_name
from twilight.web.har_common import HarFormatError, decode_response_text
from twilight.web.js_analysis import MAX_HAR_BYTES, JsAnalysisError, _har_entries
from twilight.web.json_shape import (
    JsonShapeComparison,
    JsonShapeError,
    JsonShapeLimitError,
    compare_shapes,
    json_shape,
)
from twilight.web.scope import BountyScope

MAX_ROWS = 2_000
_MAX_ENTRY_REFS = 8
_MAX_BODY_SCAN = 256 * 1024
_NUMERIC = re.compile(r"^\d{1,19}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_OBJECT_ID = re.compile(r"^[0-9a-fA-F]{24}$")
_TOKENISH = re.compile(r"^(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9_-]{32,})$")
_ID_PARAM = re.compile(r"(?:^|[_-])(?:id|uid|uuid|no|num|number|key)$|^(?:user|account|order|invoice|"
                       r"doc|document|file|post|item|profile|customer|org|team|project)s?$", re.IGNORECASE)
_STATIC = re.compile(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map)$", re.IGNORECASE)

OBSERVATION_LABELS = {
    "only-a": "A 기록에만 있음",
    "only-b": "B 기록에만 있음",
    "both": "양쪽 기록에 있음",
    "different-ids": "A·B가 서로 다른 ID 사용",
    "same-id-both-2xx": "같은 ID에 양쪽 모두 2xx",
    "b-body-has-a-id": "B 응답 본문에 A만 쓴 ID 등장",
}


class AccessCompareError(ValueError):
    """The inputs could not be compared."""


@dataclass(frozen=True, slots=True)
class _Request:
    entry: int
    method: str
    origin: tuple[str, str, int]  # (scheme, host, port) compared as separate values
    template: str
    ids: tuple[str, ...]
    status: int
    size: int | None
    body: str
    body_error: str | None = None


@dataclass(frozen=True, slots=True)
class ObservedEndpoint:
    method: str
    origin: str
    path: str  # identifiers shown as {id}, token-like segments masked
    a_statuses: tuple[int, ...]
    b_statuses: tuple[int, ...]
    a_sizes: tuple[int, ...]
    b_sizes: tuple[int, ...]
    a_entries: tuple[int, ...]
    b_entries: tuple[int, ...]
    a_ids: tuple[str, ...]  # id#N labels, valid within one comparison only
    b_ids: tuple[str, ...]
    observations: tuple[str, ...]

    def labels(self) -> tuple[str, ...]:
        return tuple(OBSERVATION_LABELS[item] for item in self.observations)

    def row(self) -> tuple[str, ...]:
        def join(values) -> str:
            return ", ".join(str(value) for value in values) or "-"

        return (
            " · ".join(self.labels()), self.method, self.origin, self.path,
            join(self.a_statuses), join(self.b_statuses), join(self.a_sizes), join(self.b_sizes),
            join(f"#{item}" for item in self.a_entries), join(f"#{item}" for item in self.b_entries),
        )


ROW_HEADERS = ("관찰", "메서드", "출처", "경로", "A 상태", "B 상태", "A 크기", "B 크기", "A 항목", "B 항목")


@dataclass(frozen=True, slots=True)
class AccessComparison:
    a_requests: int
    b_requests: int
    skipped_out_of_scope: int
    endpoints: tuple[ObservedEndpoint, ...]
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 2, **asdict(self)}

    def display_text(self) -> str:
        lines = [
            f"Requests: A {self.a_requests}, B {self.b_requests}"
            + (f" (out of scope skipped: {self.skipped_out_of_scope})" if self.skipped_out_of_scope else ""),
            "",
            "\t".join(ROW_HEADERS),
        ]
        lines += ["\t".join(item.row()) for item in self.endpoints]
        lines += ["", *[f"Note: {note}" for note in self.notes]]
        return "\n".join(lines).rstrip() + "\n"


def _display_origin(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    shown = f"[{host}]" if ":" in host else host  # keep IPv6 brackets
    return f"{scheme}://{shown}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")


def _label_order(label: str) -> int:
    return int(label.removeprefix("id#"))


def _identifier(value: str) -> bool:
    return bool(_NUMERIC.match(value) or _UUID.match(value) or _OBJECT_ID.match(value))


def _parse(number: int, entry: object, scope: BountyScope | None, name: str) -> _Request | None | bool:
    """A request, None for skipped static files, or False when outside the scope."""
    try:
        request, response = entry["request"], entry["response"]  # type: ignore[index]
        url = request["url"]
        method = str(request.get("method", "GET")).upper()
        status = response.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not 0 <= status <= 999:
            raise ValueError(f"status {status!r} is not an HTTP status code")
        if not isinstance(url, str):
            raise TypeError("url is not text")
        parts = urlsplit(url)
        port = parts.port  # raises ValueError for an invalid port
        host = parts.hostname
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise AccessCompareError(f"{name}: entry {number} has an unreadable request, URL or status ({exc}).") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        raise AccessCompareError(f"{name}: entry {number} is not an http(s) URL.")
    if _STATIC.search(parts.path):
        return None
    if scope is not None and not scope.check(url).allowed:
        return False
    default = 443 if scheme == "https" else 80
    origin = (scheme, host.lower(), port if port is not None else default)
    ids: list[str] = []
    segments = []
    for segment in parts.path.split("/"):
        decoded = unquote(segment)
        if _identifier(decoded):
            ids.append(decoded)
            segments.append("{id}")
        elif _TOKENISH.match(decoded):
            segments.append("<redacted-segment>")
        else:
            segments.append(segment)
    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if not _is_sensitive_query_name(key) and value and not _TOKENISH.match(value) and (
            _identifier(value) or _ID_PARAM.search(key)
        ):
            ids.append(value)
            query.append(f"{key}={{id}}")
        else:
            query.append(key)
    template = "/".join(segments) + ("?" + "&".join(sorted(query)) if query else "")
    content = response.get("content") if isinstance(response, dict) else None
    try:
        body, body_error = decode_response_text(content) or "", None
    except HarFormatError as exc:
        body, body_error = "", str(exc)
    size = content.get("size") if isinstance(content, dict) else None
    return _Request(
        number, method, origin, template, tuple(dict.fromkeys(ids)), status,
        size if isinstance(size, int) and size >= 0 else None,
        body,
        body_error,
    )


def _load(path: Path, scope: BountyScope | None) -> tuple[list[_Request], int]:
    raw = read_local_file(Path(path), MAX_HAR_BYTES, "HAR file")
    try:
        entries = _har_entries(raw, Path(path).name)
    except JsAnalysisError as exc:
        raise AccessCompareError(str(exc)) from exc
    requests, outside = [], 0
    for number, entry in enumerate(entries, 1):
        parsed = _parse(number, entry, scope, Path(path).name)
        if parsed is False:
            outside += 1
        elif parsed is not None:
            requests.append(parsed)
    if not requests:
        raise AccessCompareError(f"{Path(path).name} has no in-scope page or API request to compare.")
    return requests, outside


def compare_har_accounts(a_path: Path, b_path: Path, *, scope: BountyScope | None = None) -> AccessComparison:
    a, a_outside = _load(a_path, scope)
    b, b_outside = _load(b_path, scope)

    def success(item: _Request) -> bool:
        return 200 <= item.status < 300

    grouped: dict[tuple[str, str, str], tuple[list[_Request], list[_Request]]] = {}
    for side, items in ((0, a), (1, b)):
        for item in items:
            grouped.setdefault((item.origin, item.method, item.template), ([], []))[side].append(item)

    # Labels mean something only inside this comparison, so separate results
    # cannot be linked through them and no value can be guessed back.
    labels: dict[tuple[str, str], str] = {}
    for item in [*a, *b]:
        for identifier in item.ids:
            labels.setdefault((item.origin, identifier), f"id#{len(labels) + 1}")

    # A-only identifiers per origin: an unrelated service on another origin
    # can use the same number by coincidence.
    patterns: dict[str, list[re.Pattern[str]]] = {}
    for origin in {item.origin for item in a}:
        a_ok = {i for item in a if item.origin == origin and success(item) for i in item.ids}
        b_ok = {i for item in b if item.origin == origin and success(item) for i in item.ids}
        patterns[origin] = [
            re.compile(rf"(?<![0-9A-Za-z]){re.escape(i)}(?![0-9A-Za-z])")
            for i in sorted(a_ok - b_ok) if len(i) >= 5  # short numbers appear everywhere
        ]

    rows = []
    for (origin, method, template), (a_items, b_items) in sorted(grouped.items()):
        observations = ["both" if a_items and b_items else "only-a" if a_items else "only-b"]
        a_ok = {i for item in a_items if success(item) for i in item.ids}
        b_ok = {i for item in b_items if success(item) for i in item.ids}
        if a_ok and b_ok and a_ok != b_ok:
            observations.append("different-ids")
        if a_ok & b_ok:
            observations.append("same-id-both-2xx")
        if any(success(item) and item.body
               and any(p.search(item.body, 0, _MAX_BODY_SCAN) for p in patterns.get(origin, ()))
               for item in b_items):
            observations.append("b-body-has-a-id")
        rows.append(ObservedEndpoint(
            method, _display_origin(origin), template,
            tuple(sorted({item.status for item in a_items})), tuple(sorted({item.status for item in b_items})),
            tuple(sorted({item.size for item in a_items if item.size is not None})),
            tuple(sorted({item.size for item in b_items if item.size is not None})),
            tuple(item.entry for item in a_items[:_MAX_ENTRY_REFS]),
            tuple(item.entry for item in b_items[:_MAX_ENTRY_REFS]),
            tuple(sorted({labels[(origin, i)] for item in a_items for i in item.ids}, key=_label_order)),
            tuple(sorted({labels[(origin, i)] for item in b_items for i in item.ids}, key=_label_order)),
            tuple(observations),
        ))
        if len(rows) >= MAX_ROWS:
            break
    notes = [
        "Observations only: a request seen in one export, or 2xx for both accounts, is not by itself an "
        "access-control problem. Confirm by hand within the program scope.",
        "Identifier values are not shown; id#N labels follow the same identifier within this comparison "
        "only, and #N points to the HAR entry.",
    ]
    if a_outside or b_outside:
        notes.append("Out-of-scope requests in the HAR files were not compared.")
    if len(rows) >= MAX_ROWS:
        notes.append(f"Only the first {MAX_ROWS} endpoints are listed.")
    priority = ("b-body-has-a-id", "same-id-both-2xx", "different-ids", "only-a", "only-b", "both")
    rows.sort(key=lambda row: (min(priority.index(item) for item in row.observations), row.origin, row.path))
    return AccessComparison(len(a), len(b), a_outside + b_outside, tuple(rows), tuple(notes))


def compare_json_shapes(
    a_path: Path,
    b_path: Path,
    *,
    origin: str,
    method: str,
    path: str,
    a_entry: int | None = None,
    b_entry: int | None = None,
    scope: BountyScope | None = None,
    include_same: bool = False,
) -> JsonShapeComparison:
    """Compare the JSON structure of one A response and one B response of a row.

    The row is the comparison table's origin, method and masked path. Without
    entry numbers, each side's first successful response is used; the entries
    actually compared are always reported. Values are never output.
    """

    a, _ = _load(a_path, scope)
    b, _ = _load(b_path, scope)
    method = method.upper()

    def members(items: list[_Request]) -> list[_Request]:
        return [item for item in items
                if _display_origin(item.origin) == origin and item.method == method and item.template == path]

    def pick(items: list[_Request], number: int | None, label: str, name: str) -> _Request:
        # The row is named in the error by position only: the input may carry real values.
        if not items:
            raise AccessCompareError(f"{name} has no request in the selected row.")
        choices = ", ".join(f"#{item.entry}" for item in items[:20])
        if number is None:
            chosen = next((item for item in items if 200 <= item.status < 300), None)
            if chosen is None:
                raise AccessCompareError(
                    f"{label} has no 2xx response in this row; choose an entry yourself: {choices}."
                )
            return chosen
        for item in items:
            if item.entry == number:
                return item
        raise AccessCompareError(f"{label} entry #{number} is not part of this row; choose one of {choices}.")

    left = pick(members(a), a_entry, "A", Path(a_path).name)
    right = pick(members(b), b_entry, "B", Path(b_path).name)

    def shape(item: _Request, name: str):
        if item.body_error:
            raise AccessCompareError(f"{name}: entry {item.entry}: {item.body_error}.")
        try:
            return json_shape(item.body), True
        except JsonShapeLimitError as exc:
            # A partial shape would report fields as missing; stop instead.
            raise AccessCompareError(f"{name}: entry {item.entry}: {exc}") from None
        except JsonShapeError:
            return {}, False

    a_shape, a_json = shape(left, Path(a_path).name)
    b_shape, b_json = shape(right, Path(b_path).name)
    notes = [
        "Structure only: JSON values are not read into the result; id-like keys appear as {key}.",
        "Differences are observations; compare the responses yourself before drawing conclusions.",
    ]
    if not (a_json and b_json):
        notes.append("Both responses must be JSON to compare structures; choose other entries.")
    return JsonShapeComparison(
        method, origin, path, left.entry, right.entry, left.status, right.status, a_json, b_json,
        compare_shapes(a_shape, b_shape, include_same=include_same) if (a_json and b_json) else (),
        tuple(notes),
    )
