from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass

from twilight.analysis_policy import (
    APPROVAL_FIELDS,
    POLICY_DOCUMENT_TYPE,
    POLICY_SCHEMA_VERSION,
    AnalysisPolicyError,
    parse_policy_json,
)
from twilight.input_test_result import InputTestResult


@dataclass(frozen=True, slots=True)
class _Case:
    name: str
    payload: bytes
    accept: bool
    option: tuple[str, object] | None = None


def run_policy_input_tests() -> tuple[InputTestResult, ...]:
    """Generate bounded inputs for Twilight's own Analysis Policy parser."""
    return tuple(_run_case(case) for case in _cases())


def _run_case(case: _Case) -> InputTestResult:
    expected = "accepted" if case.accept else "rejected"
    try:
        policy = parse_policy_json(case.payload)
    except AnalysisPolicyError as exc:
        return InputTestResult(case.name, expected, "rejected", str(exc) if case.accept else "")
    except Exception as exc:  # Show a failed case if the parser did not report a validation error.
        return InputTestResult(case.name, expected, "error", type(exc).__name__)

    if not case.accept:
        return InputTestResult(case.name, expected, "accepted")
    try:
        if case.option is not None:
            key, value = case.option
            observed = policy.options.get(key)
            if type(observed) is not type(value) or observed != value:
                return InputTestResult(case.name, expected, "changed", key)
        exported = policy.to_document()
        restored = parse_policy_json(_encode(exported))
        if restored.to_document() != exported:
            return InputTestResult(case.name, expected, "changed", "JSON round trip")
    except Exception as exc:  # A malformed export is also a test failure.
        return InputTestResult(case.name, expected, "error", f"JSON round trip: {type(exc).__name__}")
    return InputTestResult(case.name, expected, "accepted")


def _encode(document: object) -> bytes:
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _document(**fields: object) -> bytes:
    return _encode({
        "document_type": POLICY_DOCUMENT_TYPE,
        "schema_version": POLICY_SCHEMA_VERSION,
        "name": "Twilight input test",
        "description": "Generated policy input for validation.",
        "applicable_targets": ["file"],
        "options": {},
        "approval_policy": {
            "stored_approvals": False,
            "fresh_per_run_confirmation": True,
            "excluded_fields": sorted(APPROVAL_FIELDS),
        },
        "boundary": "Validation only.",
        **fields,
    })


def _option_case(key: str, value: object, accept: bool, *, label: str = "") -> _Case:
    return _Case(
        f"{key}: {label or json.dumps(value)}",
        _document(options={key: value}),
        accept,
        (key, value) if accept else None,
    )


def _cases() -> Iterator[_Case]:
    valid = _document()
    for name, payload, accept in (
        ("Standard JSON", valid, True),
        ("UTF-8 with BOM", b"\xef\xbb\xbf" + valid, True),
        ("Empty input", b"", False),
        ("Incomplete JSON", valid[:-1], False),
        ("Invalid UTF-8", b"\xff", False),
        ("Array instead of an object", b"[]", False),
    ):
        yield _Case(name, payload, accept)

    for key in ("require_native", "with_recommended", "decompile_with_ghidra"):
        for value, accept in ((True, True), (False, True), ("false", False), (0, False), (None, False)):
            yield _option_case(key, value, accept)

    # Keep these expectations independent of the validator's implementation.
    for key, low, high in (
        ("max_redirects", 0, 10),
        ("crawl_max_pages", 1, 100),
        ("crawl_max_depth", 0, 5),
        ("ghidra_max_functions", 1, 10_000),
        ("dynamic_duration_seconds", 5, 300),
    ):
        for value, accept in ((low - 1, False), (low, True), (high, True), (high + 1, False), (True, False)):
            yield _option_case(key, value, accept)

    for size, accept in ((0, False), (1, True), (64, True), (65, False)):
        yield _Case(f"name: {size} characters", _document(name="A" * size), accept)
    for size, accept in ((0, True), (1000, True), (1001, False)):
        yield _Case(f"description: {size} characters", _document(description="가" * size), accept)
    for size, accept in ((0, True), (32, True), (33, False)):
        yield _option_case("plugin_ids", [f"test.plugin{i}" for i in range(size)], accept, label=f"{size} entries")
