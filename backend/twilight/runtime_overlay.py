from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Any, Mapping, Sequence


MAX_RUNTIME_EVENTS = 50_000
MAX_OVERLAY_HITS = 10_000
RUNTIME_OVERLAY_REPLAY_SCHEMA_VERSION = "1.0"
_HEX_ADDRESS = re.compile(r"(?<![0-9A-Fa-f])0x([0-9A-Fa-f]{4,16})(?![0-9A-Fa-f])")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TRUSTED_ADDRESS_SOURCES = frozenset(
    {"vm-agent-etw", "sysmon", "windows-sandbox-trace"}
)


@dataclass(frozen=True, slots=True)
class RuntimeFunctionHit:
    function_address: int
    function_name: str
    event_index: int
    timestamp: str
    action: str
    api: str
    source_address: int | None
    runtime_address: int | None
    static_address: int | None
    runtime_module_base: int | None
    static_image_base: int | None
    module_rva: int | None
    module_sha256: str
    evidence_source: str
    target_bound: bool
    execution_confirmed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RuntimeOverlay:
    status: str
    capture_mode: str
    target_binding: str
    event_count: int
    matched_event_count: int
    address_matched_function_count: int
    executed_function_count: int
    correlated_function_count: int
    rejected_address_count: int
    rebased_address_count: int
    hits: tuple[RuntimeFunctionHit, ...]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "capture_mode": self.capture_mode,
            "target_binding": self.target_binding,
            "event_count": self.event_count,
            "matched_event_count": self.matched_event_count,
            "address_matched_function_count": self.address_matched_function_count,
            "executed_function_count": self.executed_function_count,
            "correlated_function_count": self.correlated_function_count,
            "rejected_address_count": self.rejected_address_count,
            "rebased_address_count": self.rebased_address_count,
            "hits": [hit.to_dict() for hit in self.hits],
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True, slots=True)
class _RuntimeModule:
    base: int
    size: int
    sha256: str

    def contains(self, address: int) -> bool:
        return self.base <= address < self.base + self.size


@dataclass(frozen=True, slots=True)
class _AddressSample:
    address: int
    module_base: int
    module_size: int
    module_sha256: str


def build_runtime_overlay(primary: object, workspace: object) -> RuntimeOverlay:
    dynamic = _document(primary, "dynamic_analysis")
    raw_events = dynamic.get("events", [])
    events = (
        [
            (index, row)
            for index, row in enumerate(raw_events[:MAX_RUNTIME_EVENTS])
            if isinstance(row, Mapping)
        ]
        if isinstance(raw_events, (list, tuple))
        else []
    )
    functions = tuple(getattr(workspace, "functions", ()) or ())
    if not dynamic:
        return RuntimeOverlay(
            status="not_requested",
            capture_mode="none",
            target_binding="missing",
            event_count=0,
            matched_event_count=0,
            address_matched_function_count=0,
            executed_function_count=0,
            correlated_function_count=0,
            rejected_address_count=0,
            rebased_address_count=0,
            hits=(),
            truncated=False,
            limitations=(
                "격리 동적 분석 결과가 없어 정적 화면에 실행 흔적을 겹치지 않았습니다.",
            ),
        )

    capture_mode = _capture_mode(dynamic)
    static_target_sha256 = _static_target_sha256(primary)
    dynamic_target_sha256 = _sha256_text(dynamic.get("target_sha256"))
    target_binding = _target_binding(static_target_sha256, dynamic_target_sha256)
    static_image_base = _static_image_base(primary)

    import_sources: dict[str, list[tuple[object, int]]] = {}
    for function in functions:
        for reference in getattr(function, "references", ()) or ():
            if not isinstance(reference, dict):
                continue
            kind = str(reference.get("kind") or reference.get("type") or "").casefold()
            symbol = str(reference.get("symbol") or "")
            if "import" not in kind and "!" not in symbol:
                continue
            source = reference.get("source")
            if isinstance(source, int):
                for key in _api_keys(symbol):
                    import_sources.setdefault(key, []).append((function, source))

    starts = sorted(
        (
            int(getattr(function, "address", 0)),
            int(getattr(function, "end", 0)),
            function,
        )
        for function in functions
    )
    modules = _runtime_modules(events)
    hits: list[RuntimeFunctionHit] = []
    matched_events: set[int] = set()
    rejected_address_count = 0
    rebased_address_count = 0
    truncated = isinstance(raw_events, (list, tuple)) and len(raw_events) > MAX_RUNTIME_EVENTS

    def append_hit(
        *,
        function: object,
        event_index: int,
        event: Mapping[str, Any],
        api: str,
        source_address: int | None,
        runtime_address: int | None,
        static_address: int | None,
        runtime_module_base: int | None,
        module_rva: int | None,
        module_sha256: str,
        target_bound: bool,
        execution_confirmed: bool,
        reason: str,
    ) -> None:
        nonlocal truncated
        if len(hits) >= MAX_OVERLAY_HITS:
            truncated = True
            return
        matched_events.add(event_index)
        hits.append(
            RuntimeFunctionHit(
                function_address=int(getattr(function, "address", 0)),
                function_name=str(
                    getattr(function, "display_name", "")
                    or getattr(function, "name", "")
                ),
                event_index=event_index,
                timestamp=str(event.get("timestamp") or ""),
                action=str(event.get("action") or event.get("category") or ""),
                api=api,
                source_address=source_address,
                runtime_address=runtime_address,
                static_address=static_address,
                runtime_module_base=runtime_module_base,
                static_image_base=static_image_base or None,
                module_rva=module_rva,
                module_sha256=module_sha256,
                evidence_source=str(event.get("source") or ""),
                target_bound=target_bound,
                execution_confirmed=execution_confirmed,
                reason=reason,
            )
        )

    for index, event in events:
        api = _event_api(event)
        seen_functions: set[tuple[int, int | None, str]] = set()
        if api and target_binding != "mismatch":
            for key in _api_keys(api):
                for function, source in import_sources.get(key, ()):
                    identity = (int(getattr(function, "address", 0)), source, "api")
                    if identity in seen_functions:
                        continue
                    seen_functions.add(identity)
                    append_hit(
                        function=function,
                        event_index=index,
                        event=event,
                        api=api,
                        source_address=source,
                        runtime_address=None,
                        static_address=source,
                        runtime_module_base=None,
                        module_rva=None,
                        module_sha256="",
                        target_bound=target_binding == "matched",
                        execution_confirmed=False,
                        reason="runtime-api-to-static-import-xref",
                    )

        for sample in _event_address_samples(event):
            source = str(event.get("source") or "")
            module = _select_module(sample, modules)
            module_base = sample.module_base or (module.base if module else 0)
            module_size = sample.module_size or (module.size if module else 0)
            module_sha256 = sample.module_sha256 or (module.sha256 if module else "")
            if source not in _TRUSTED_ADDRESS_SOURCES:
                rejected_address_count += 1
                continue
            if target_binding == "mismatch":
                rejected_address_count += 1
                continue
            if module_base and sample.address < module_base:
                rejected_address_count += 1
                continue
            module_rva = sample.address - module_base if module_base else None
            if module_rva is not None and module_size and module_rva >= module_size:
                rejected_address_count += 1
                continue
            if module_sha256 and dynamic_target_sha256 and module_sha256 != dynamic_target_sha256:
                rejected_address_count += 1
                continue

            if module_base:
                if not static_image_base:
                    rejected_address_count += 1
                    continue
                assert module_rva is not None
                static_address = static_image_base + module_rva
                reason = "runtime-module-rva-in-static-function"
            else:
                static_address = sample.address
                reason = "runtime-address-in-static-function"
            function = _containing_function(starts, static_address)
            if function is None:
                rejected_address_count += 1
                continue
            target_bound = target_binding == "matched" and bool(
                module_sha256 and module_sha256 == dynamic_target_sha256
            )
            execution_confirmed = capture_mode == "live" and target_bound
            identity = (
                int(getattr(function, "address", 0)),
                static_address,
                "address",
            )
            if identity in seen_functions:
                continue
            seen_functions.add(identity)
            if module_base:
                rebased_address_count += 1
            append_hit(
                function=function,
                event_index=index,
                event=event,
                api=api,
                source_address=static_address,
                runtime_address=sample.address,
                static_address=static_address,
                runtime_module_base=module_base or None,
                module_rva=module_rva,
                module_sha256=module_sha256,
                target_bound=target_bound,
                execution_confirmed=execution_confirmed,
                reason=reason,
            )

    correlated_functions = {hit.function_address for hit in hits}
    address_matched_functions = {
        hit.function_address for hit in hits if hit.runtime_address is not None
    }
    executed_functions = {
        hit.function_address for hit in hits if hit.execution_confirmed
    }
    return RuntimeOverlay(
        status=str(dynamic.get("status") or "available"),
        capture_mode=capture_mode,
        target_binding=target_binding,
        event_count=len(events),
        matched_event_count=len(matched_events),
        address_matched_function_count=len(address_matched_functions),
        executed_function_count=len(executed_functions),
        correlated_function_count=len(correlated_functions),
        rejected_address_count=rejected_address_count,
        rebased_address_count=rebased_address_count,
        hits=tuple(hits),
        truncated=truncated,
        limitations=(
            "API 일치는 동적 이벤트 이름과 정적 Import XREF의 상관관계이며 해당 Call Site 실행을 단독으로 증명하지 않습니다.",
            "실행 확인은 live 수집, 동일 대상 SHA-256, 허용된 수집기 주소, 모듈 SHA-256/RVA 결합이 모두 성립할 때만 계산합니다.",
            "replay 주소는 ASLR 재배치 검증에는 사용하지만 실제 실행 함수 수에는 포함하지 않습니다.",
            "정밀 Basic Block coverage는 별도 Guest trace 수집기가 필요하며 호스트에서 대상 파일을 직접 실행하지 않습니다.",
        ),
    )


def build_runtime_overlay_replay_record(
    primary: object,
    workspace: object,
) -> dict[str, object]:
    """Build digest-bound replay evidence without launching a target."""

    dynamic = _document(primary, "dynamic_analysis")
    if _capture_mode(dynamic) != "replay":
        raise ValueError("runtime overlay replay record requires capture_mode=replay")
    overlay = build_runtime_overlay(primary, workspace)
    if overlay.target_binding != "matched":
        raise ValueError("runtime overlay replay target SHA-256 is not bound")
    if overlay.address_matched_function_count <= 0:
        raise ValueError("runtime overlay replay did not map an address to a function")
    if overlay.executed_function_count != 0:
        raise ValueError("runtime overlay replay must not claim live execution")

    functions = tuple(getattr(workspace, "functions", ()) or ())
    static_evidence = [
        {
            "address": int(getattr(function, "address", 0)),
            "end": int(getattr(function, "end", 0)),
            "name": str(getattr(function, "name", "")),
        }
        for function in functions
    ]
    target_sha256 = _static_target_sha256(primary)
    record: dict[str, object] = {
        "document_type": "twilight-runtime-overlay-replay-record",
        "schema_version": RUNTIME_OVERLAY_REPLAY_SCHEMA_VERSION,
        "status": "passed",
        "target_sha256": target_sha256,
        "static_image_base": _static_image_base(primary),
        "static_evidence_digest": _document_digest(static_evidence),
        "telemetry_evidence_digest": _document_digest(dynamic.get("events", [])),
        "overlay": overlay.to_dict(),
        "boundary": {
            "record_only": True,
            "capture_mode": "replay",
            "telemetry_live_collected": False,
            "runtime_addresses_synthetic": True,
            "target_binary_executed": False,
            "verification_executes_target": False,
        },
    }
    record["record_digest"] = _document_digest(record)
    return record


def verify_runtime_overlay_replay_record(
    document: Mapping[str, object],
) -> dict[str, object]:
    issues: list[str] = []
    if document.get("document_type") != "twilight-runtime-overlay-replay-record":
        issues.append("runtime overlay replay document_type is invalid")
    if document.get("schema_version") != RUNTIME_OVERLAY_REPLAY_SCHEMA_VERSION:
        issues.append("runtime overlay replay schema_version is unsupported")
    payload = dict(document)
    supplied_digest = payload.pop("record_digest", None)
    if supplied_digest != _document_digest(payload):
        issues.append("runtime overlay replay record digest does not match")
    for field in (
        "target_sha256",
        "static_evidence_digest",
        "telemetry_evidence_digest",
    ):
        if not _sha256_text(document.get(field)):
            issues.append(f"{field} is not a lowercase SHA-256 digest")
    overlay = document.get("overlay")
    if not isinstance(overlay, Mapping):
        issues.append("runtime overlay replay payload is missing")
    else:
        if overlay.get("capture_mode") != "replay":
            issues.append("runtime overlay capture mode is not replay")
        if overlay.get("target_binding") != "matched":
            issues.append("runtime overlay target binding is not matched")
        matched = overlay.get("address_matched_function_count")
        if isinstance(matched, bool) or not isinstance(matched, int) or matched <= 0:
            issues.append("runtime overlay has no address-backed function match")
        if overlay.get("executed_function_count") != 0:
            issues.append("runtime overlay replay claims live execution")
        hits = overlay.get("hits")
        if not isinstance(hits, list) or any(
            not isinstance(hit, Mapping) or hit.get("execution_confirmed") is not False
            for hit in hits
        ):
            issues.append("runtime overlay replay contains a confirmed execution hit")
    boundary = document.get("boundary")
    if not isinstance(boundary, Mapping) or any(
        boundary.get(field) is not False
        for field in (
            "telemetry_live_collected",
            "target_binary_executed",
            "verification_executes_target",
        )
    ):
        issues.append("runtime overlay replay boundary is invalid")
    if document.get("status") != "passed":
        issues.append("runtime overlay replay record is not passing")
    unique = list(dict.fromkeys(issues))[:128]
    return {
        "document_type": "twilight-runtime-overlay-replay-verification",
        "schema_version": RUNTIME_OVERLAY_REPLAY_SCHEMA_VERSION,
        "status": "verified" if not unique else "invalid",
        "healthy": not unique,
        "record_digest": document.get("record_digest"),
        "issues": unique,
        "rerun_started": False,
        "boundary": {
            "record_only": True,
            "target_binary_executed": False,
        },
    }


def _event_api(event: Mapping[str, Any]) -> str:
    fields = event.get("fields")
    fields = fields if isinstance(fields, Mapping) else {}
    for value in (
        event.get("api"),
        fields.get("API"),
        fields.get("Api"),
        fields.get("Function"),
    ):
        text = str(value or "").strip()
        if text:
            return text[:512]
    text = str(event.get("target") or "").strip()
    if "!" in text or text.casefold().endswith(
        ("present", "thread", "process", "file", "memory")
    ):
        return text[:512]
    return ""


def _api_keys(value: str) -> tuple[str, ...]:
    normalized = str(value).strip().casefold()
    if not normalized:
        return ()
    normalized = normalized.replace("::", "!").replace(".", "!")
    parts = [part for part in normalized.split("!") if part]
    if not parts:
        return ()
    leaf = parts[-1]
    leaf_no_suffix = leaf[:-1] if len(leaf) > 1 and leaf[-1] in {"a", "w"} else leaf
    values = {normalized, leaf, leaf_no_suffix}
    if len(parts) >= 2:
        dll = parts[-2]
        dll = dll[:-4] if dll.endswith(".dll") else dll
        values.add(f"{dll}!{leaf}")
        values.add(f"{dll}!{leaf_no_suffix}")
    return tuple(sorted(value for value in values if value))


def _event_address_samples(event: Mapping[str, Any]) -> tuple[_AddressSample, ...]:
    fields = event.get("fields")
    fields = fields if isinstance(fields, Mapping) else {}
    values: list[object] = [
        event.get("address"),
        event.get("start_address"),
        event.get("instruction_pointer"),
        fields.get("Address"),
        fields.get("StartAddress"),
        fields.get("InstructionPointer"),
        fields.get("IP"),
    ]
    module_base = _address_value(event.get("module_base")) or _address_value(
        fields.get("ModuleBase")
    )
    module_size = _address_value(event.get("module_size")) or _address_value(
        fields.get("ModuleSize")
    )
    module_sha256 = _sha256_text(event.get("module_sha256")) or _sha256_text(
        fields.get("ModuleSha256")
    )
    addresses = tuple(dict.fromkeys(filter(None, (_address_value(value) for value in values))))[:16]
    return tuple(
        _AddressSample(address, module_base, module_size, module_sha256)
        for address in addresses
    )


def _runtime_modules(
    events: Sequence[tuple[int, Mapping[str, Any]]],
) -> tuple[_RuntimeModule, ...]:
    modules: list[_RuntimeModule] = []
    for _, event in events:
        if str(event.get("category") or "") != "module":
            continue
        if str(event.get("action") or "") != "module_loaded":
            continue
        fields = event.get("fields")
        fields = fields if isinstance(fields, Mapping) else {}
        base = _address_value(event.get("module_base")) or _address_value(
            fields.get("ModuleBase")
        )
        size = _address_value(event.get("module_size")) or _address_value(
            fields.get("ModuleSize")
        )
        digest = _sha256_text(event.get("module_sha256")) or _sha256_text(
            fields.get("ModuleSha256")
        )
        if base and size:
            modules.append(_RuntimeModule(base, size, digest))
    return tuple(sorted(modules, key=lambda item: item.base))[:4096]


def _select_module(
    sample: _AddressSample,
    modules: Sequence[_RuntimeModule],
) -> _RuntimeModule | None:
    if sample.module_base:
        return next((item for item in modules if item.base == sample.module_base), None)
    return next((item for item in modules if item.contains(sample.address)), None)


def _containing_function(
    starts: list[tuple[int, int, object]], address: int
) -> object | None:
    low, high = 0, len(starts)
    while low < high:
        middle = (low + high) // 2
        if starts[middle][0] <= address:
            low = middle + 1
        else:
            high = middle
    index = low - 1
    if index >= 0:
        start, end, function = starts[index]
        if start <= address < max(start + 1, end):
            return function
    return None


def _capture_mode(dynamic: Mapping[str, Any]) -> str:
    value = str(dynamic.get("capture_mode") or "unknown").casefold()
    return value if value in {"live", "replay", "none"} else "unknown"


def _target_binding(static_digest: str, dynamic_digest: str) -> str:
    if not static_digest or not dynamic_digest:
        return "missing"
    return "matched" if static_digest == dynamic_digest else "mismatch"


def _static_target_sha256(primary: object) -> str:
    direct = _value(primary, "target_sha256") or _value(primary, "sha256")
    digest = _sha256_text(direct)
    if digest:
        return digest
    evidence = _value(primary, "evidence")
    if not isinstance(evidence, (list, tuple)):
        return ""
    for item in evidence:
        identifier = _value(item, "id")
        if identifier != "file.sha256":
            continue
        digest = _sha256_text(_value(item, "value"))
        if digest:
            return digest
    return ""


def _static_image_base(primary: object) -> int:
    for name in ("decompilation", "disassembly"):
        document = _document(primary, name)
        base = _address_value(document.get("image_base"))
        if base:
            return base
    return 0


def _address_value(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if 0 < value <= 0xFFFFFFFFFFFFFFFF else 0
    if isinstance(value, str):
        text = value.strip()
        try:
            parsed = int(text, 0)
        except ValueError:
            match = _HEX_ADDRESS.search(text)
            parsed = int(match.group(1), 16) if match else 0
        return parsed if 0 < parsed <= 0xFFFFFFFFFFFFFFFF else 0
    return 0


def _sha256_text(value: object) -> str:
    return value if isinstance(value, str) and _SHA256.fullmatch(value) else ""


def _value(source: object, name: str) -> object:
    if isinstance(source, Mapping):
        return source.get(name)
    return getattr(source, name, None)


def _document(primary: object, name: str) -> dict[str, Any]:
    value = _value(primary, name)
    return value if isinstance(value, dict) else {}


def _document_digest(document: object) -> str:
    encoded = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
