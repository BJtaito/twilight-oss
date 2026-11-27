from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

import yaml
from yaml.events import AliasEvent


MAX_OPENAPI_BYTES = 16 * 1024 * 1024
MAX_OPENAPI_OPERATIONS = 10_000
MAX_DOCUMENT_NODES = 100_000
MAX_DOCUMENT_DEPTH = 80
MAX_LIST_ITEMS = 256
MAX_TEXT = 2_048

_METHODS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_PATH_PARAMETER = re.compile(r"\{([^{}]+)\}")
_SENSITIVE_PARAMETER = re.compile(
    r"(?:^|[-_.])(?:api[-_.]?key|auth|authorization|code|credential|csrf|jwt|"
    r"key|pass(?:word)?|secret|session|signature|token|xsrf)(?:$|[-_.])",
    re.IGNORECASE,
)
_TOKENISH_SEGMENT = re.compile(
    r"^(?:[A-Fa-f0-9]{24,}|[A-Za-z0-9_-]{32,}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})$"
)


class OpenApiAnalysisError(ValueError):
    """Raised when an input is not a bounded supported OpenAPI document."""


class _BoundedSafeLoader(yaml.SafeLoader):
    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._twilight_nodes = 0
        self._twilight_depth = 0

    def compose_node(self, parent, index):
        if self.check_event(AliasEvent):
            raise OpenApiAnalysisError(
                "YAML Alias는 확장 크기를 안전하게 제한할 수 없어 지원하지 않습니다."
            )
        self._twilight_nodes += 1
        if self._twilight_nodes > MAX_DOCUMENT_NODES:
            raise OpenApiAnalysisError("OpenAPI YAML Node 수가 분석 한도를 넘습니다.")
        self._twilight_depth += 1
        if self._twilight_depth > MAX_DOCUMENT_DEPTH:
            raise OpenApiAnalysisError("OpenAPI YAML 중첩 깊이가 분석 한도를 넘습니다.")
        try:
            return super().compose_node(parent, index)
        finally:
            self._twilight_depth -= 1


@dataclass(frozen=True, slots=True)
class OpenApiParameter:
    name: str
    location: str
    required: bool
    schema_type: str
    schema_format: str
    sensitive_name: bool


@dataclass(frozen=True, slots=True)
class OpenApiSecurityScheme:
    name: str
    type: str
    scheme: str
    location: str
    parameter_name: str
    oauth_flows: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class OpenApiOperation:
    index: int
    method: str
    path: str
    operation_id: str
    tags: tuple[str, ...]
    deprecated: bool
    security_state: str
    security_schemes: tuple[str, ...]
    servers: tuple[str, ...]
    parameters: tuple[OpenApiParameter, ...]
    request_content_types: tuple[str, ...]
    response_codes: tuple[str, ...]
    response_content_types: tuple[str, ...]
    missing_path_parameters: tuple[str, ...]
    non_required_path_parameters: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class OpenApiReviewCandidate:
    id: str
    title: str
    severity: str
    confidence: str
    fact: str
    interpretation: str
    uncertainty: str
    operation_indexes: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class OpenApiAnalysisResult:
    schema_version: str
    source_sha256: str
    source_size: int
    source_format: str
    specification: str
    specification_version: str
    operation_count: int
    source_operation_count: int
    truncated: bool
    malformed_operation_count: int
    servers: tuple[str, ...]
    security_schemes: tuple[OpenApiSecurityScheme, ...]
    operations: tuple[OpenApiOperation, ...]
    review_candidates: tuple[OpenApiReviewCandidate, ...]
    references: dict[str, int]
    counts: dict[str, int]
    redaction: dict[str, object]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyze_openapi(
    path: str | Path,
    *,
    max_operations: int = 5_000,
) -> OpenApiAnalysisResult:
    """Analyze OpenAPI/Swagger structure without resolving external references."""

    if not 1 <= max_operations <= MAX_OPENAPI_OPERATIONS:
        raise ValueError(
            f"max_operations must be from 1 to {MAX_OPENAPI_OPERATIONS}"
        )
    target = Path(path)
    try:
        if target.stat().st_size > MAX_OPENAPI_BYTES:
            raise OpenApiAnalysisError(
                f"OpenAPI 파일이 {MAX_OPENAPI_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
            )
        with target.open("rb") as stream:
            raw = stream.read(MAX_OPENAPI_BYTES + 1)
    except OpenApiAnalysisError:
        raise
    except OSError as exc:
        raise OpenApiAnalysisError(f"OpenAPI 파일을 읽을 수 없습니다: {exc}") from exc
    if len(raw) > MAX_OPENAPI_BYTES:
        raise OpenApiAnalysisError(
            f"OpenAPI 파일이 {MAX_OPENAPI_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise OpenApiAnalysisError(f"유효한 UTF-8 OpenAPI 문서가 아닙니다: {exc}") from exc
    document, source_format = _load_document(text)
    if not isinstance(document, Mapping):
        raise OpenApiAnalysisError("OpenAPI 문서 Root는 Object여야 합니다.")

    specification, version = _specification(document)
    paths = document.get("paths")
    if not isinstance(paths, Mapping):
        raise OpenApiAnalysisError("OpenAPI paths Object가 없습니다.")

    global_security = (
        document.get("security") if "security" in document else None
    )
    global_servers = _global_servers(document, specification)
    security_schemes = _security_schemes(document, specification)
    raw_operations: list[tuple[str, str, Mapping[str, object], Mapping[str, object]]] = []
    malformed = 0
    for raw_path in sorted(paths, key=lambda value: str(value)):
        path = _text(raw_path)
        path_item = _resolved_mapping(document, paths.get(raw_path))
        if not path or path_item is None:
            malformed += 1
            continue
        for method in _METHODS:
            if method not in path_item:
                continue
            operation = _resolved_mapping(document, path_item.get(method))
            if operation is None:
                malformed += 1
                continue
            raw_operations.append((path, method, path_item, operation))

    selected = raw_operations[:max_operations]
    operations = tuple(
        _operation(
            index,
            document,
            specification,
            path,
            method,
            path_item,
            operation,
            global_security,
            global_servers,
        )
        for index, (path, method, path_item, operation) in enumerate(selected)
    )
    references = _reference_counts(document)
    candidates = _review_candidates(operations, security_schemes, references)
    servers = tuple(
        dict.fromkeys(
            server
            for operation in operations
            for server in operation.servers
        )
    )
    counts = {
        "public_operations": sum(
            item.security_state in {"public", "optional"} for item in operations
        ),
        "optional_security_operations": sum(
            item.security_state == "optional" for item in operations
        ),
        "security_unspecified_operations": sum(
            item.security_state == "unspecified" for item in operations
        ),
        "secured_operations": sum(
            item.security_state == "required" for item in operations
        ),
        "write_operations": sum(
            item.method in _WRITE_METHODS for item in operations
        ),
        "sensitive_parameters": sum(
            parameter.sensitive_name
            for item in operations
            for parameter in item.parameters
        ),
        "review_candidates": len(candidates),
    }
    return OpenApiAnalysisResult(
        schema_version="1.0",
        source_sha256=hashlib.sha256(raw).hexdigest(),
        source_size=len(raw),
        source_format=source_format,
        specification=specification,
        specification_version=version,
        operation_count=len(operations),
        source_operation_count=len(raw_operations),
        truncated=len(raw_operations) > max_operations,
        malformed_operation_count=malformed,
        servers=servers,
        security_schemes=security_schemes,
        operations=operations,
        review_candidates=candidates,
        references=references,
        counts=counts,
        redaction={
            "values_retained": False,
            "examples_retained": False,
            "defaults_retained": False,
            "enum_values_retained": False,
            "external_references_loaded": False,
            "server_query_values_retained": False,
            "ignored_fields": [
                "example",
                "examples",
                "default",
                "enum values",
                "descriptions",
                "vendor extensions",
            ],
        },
        limitations=(
            "OpenAPI·Swagger 계약 구조만 분석하며 Endpoint에 어떤 요청도 보내지 않았습니다.",
            "Example·Default·Enum 값과 Description은 결과에 저장하지 않습니다.",
            "외부 $ref는 Network·File 여부와 관계없이 열지 않고 개수만 기록합니다.",
            "YAML Alias는 확장형 입력을 차단하기 위해 지원하지 않습니다.",
            "Schema의 모든 제약과 실제 Server 구현·권한·Business Logic 일치는 검증하지 않습니다.",
            "인증 미지정·Header 부재·Parameter 위치는 수동 검토 후보이며 취약점을 확정하지 않습니다.",
        ),
    )


def _load_document(text: str) -> tuple[Mapping[str, object], str]:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            value = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise OpenApiAnalysisError(f"유효한 OpenAPI JSON이 아닙니다: {exc}") from exc
        return value, "json"
    try:
        value = yaml.load(text, Loader=_BoundedSafeLoader)
    except OpenApiAnalysisError:
        raise
    except (yaml.YAMLError, RecursionError) as exc:
        raise OpenApiAnalysisError(f"유효한 OpenAPI YAML이 아닙니다: {exc}") from exc
    return value, "yaml"


def _specification(document: Mapping[str, object]) -> tuple[str, str]:
    openapi = _text(document.get("openapi"), 64)
    if openapi.startswith("3."):
        return "openapi", openapi
    swagger = _text(document.get("swagger"), 64)
    if swagger == "2.0":
        return "swagger", swagger
    raise OpenApiAnalysisError("지원하는 OpenAPI 3.x 또는 Swagger 2.0 문서가 아닙니다.")


def _operation(
    index: int,
    document: Mapping[str, object],
    specification: str,
    path: str,
    method: str,
    path_item: Mapping[str, object],
    operation: Mapping[str, object],
    global_security: object,
    global_servers: tuple[str, ...],
) -> OpenApiOperation:
    path_parameters = _parameter_rows(document, path_item.get("parameters"))
    operation_parameters = _parameter_rows(document, operation.get("parameters"))
    merged: dict[tuple[str, str], OpenApiParameter] = {
        (item.name, item.location): item for item in path_parameters
    }
    for item in operation_parameters:
        merged[(item.name, item.location)] = item
    parameters = tuple(
        sorted(merged.values(), key=lambda item: (item.location, item.name))
    )
    template_names = tuple(
        dict.fromkeys(_PATH_PARAMETER.findall(path))
    )
    declared_path = {
        item.name: item for item in parameters if item.location == "path"
    }
    missing_path = tuple(
        name for name in template_names if name not in declared_path
    )
    non_required_path = tuple(
        name
        for name, parameter in declared_path.items()
        if name in template_names and not parameter.required
    )

    security_value = (
        operation.get("security")
        if "security" in operation
        else global_security
    )
    security_state, security_names = _security(security_value)
    servers = _operation_servers(
        operation,
        path_item,
        global_servers,
        specification,
    )
    request_content = _request_content_types(
        document,
        specification,
        operation,
        parameters,
    )
    response_codes, response_content = _responses(
        document,
        specification,
        operation,
    )
    tags = operation.get("tags")
    tags = tags if isinstance(tags, list) else []
    return OpenApiOperation(
        index=index,
        method=method.upper(),
        path=_redacted_path(path),
        operation_id=_text(operation.get("operationId"), 256),
        tags=tuple(
            dict.fromkeys(
                _text(value, 128) for value in tags[:MAX_LIST_ITEMS] if _text(value, 128)
            )
        ),
        deprecated=bool(operation.get("deprecated")),
        security_state=security_state,
        security_schemes=security_names,
        servers=servers,
        parameters=parameters,
        request_content_types=request_content,
        response_codes=response_codes,
        response_content_types=response_content,
        missing_path_parameters=missing_path,
        non_required_path_parameters=non_required_path,
    )


def _parameter_rows(
    document: Mapping[str, object],
    value: object,
) -> tuple[OpenApiParameter, ...]:
    if not isinstance(value, list):
        return ()
    rows: list[OpenApiParameter] = []
    for raw in value[:MAX_LIST_ITEMS]:
        item = _resolved_mapping(document, raw)
        if item is None:
            continue
        name = _text(item.get("name"), 256)
        location = _text(item.get("in"), 32).lower()
        if not name or location not in {
            "path",
            "query",
            "header",
            "cookie",
            "body",
            "formdata",
        }:
            continue
        schema = _resolved_mapping(document, item.get("schema")) or item
        rows.append(
            OpenApiParameter(
                name=name,
                location=location,
                required=bool(item.get("required")),
                schema_type=_text(schema.get("type"), 64).lower(),
                schema_format=_text(schema.get("format"), 64).lower(),
                sensitive_name=bool(_SENSITIVE_PARAMETER.search(name)),
            )
        )
    return tuple(rows)


def _security(value: object) -> tuple[str, tuple[str, ...]]:
    if value is None:
        return "unspecified", ()
    if value == []:
        return "public", ()
    if not isinstance(value, list):
        return "unspecified", ()
    names: list[str] = []
    anonymous_alternative = False
    for requirement in value[:MAX_LIST_ITEMS]:
        if isinstance(requirement, Mapping):
            if not requirement:
                anonymous_alternative = True
            names.extend(
                _text(name, 256)
                for name in requirement
                if _text(name, 256)
            )
    unique_names = tuple(dict.fromkeys(names))
    if anonymous_alternative and unique_names:
        return "optional", unique_names
    return ("required", unique_names) if unique_names else ("public", ())


def _security_schemes(
    document: Mapping[str, object],
    specification: str,
) -> tuple[OpenApiSecurityScheme, ...]:
    if specification == "openapi":
        components = document.get("components")
        components = components if isinstance(components, Mapping) else {}
        source = components.get("securitySchemes")
    else:
        source = document.get("securityDefinitions")
    if not isinstance(source, Mapping):
        return ()
    rows = []
    for raw_name in sorted(source, key=lambda value: str(value))[:MAX_LIST_ITEMS]:
        name = _text(raw_name, 256)
        item = _resolved_mapping(document, source.get(raw_name))
        if not name or item is None:
            continue
        flows = item.get("flows")
        flow_names = (
            tuple(
                _text(value, 64)
                for value in flows
                if _text(value, 64)
            )
            if isinstance(flows, Mapping)
            else ()
        )
        if specification == "swagger" and not flow_names:
            swagger_flow = _text(item.get("flow"), 64)
            flow_names = (swagger_flow,) if swagger_flow else ()
        rows.append(
            OpenApiSecurityScheme(
                name=name,
                type=_text(item.get("type"), 64),
                scheme=_text(item.get("scheme"), 64).lower(),
                location=_text(item.get("in"), 32).lower(),
                parameter_name=_text(item.get("name"), 256),
                oauth_flows=flow_names,
            )
        )
    return tuple(rows)


def _global_servers(
    document: Mapping[str, object],
    specification: str,
) -> tuple[str, ...]:
    if specification == "openapi":
        return _server_rows(document.get("servers"))
    host = _text(document.get("host"), 512)
    base_path = _text(document.get("basePath"), 1_024) or "/"
    schemes = document.get("schemes")
    schemes = schemes if isinstance(schemes, list) else []
    return tuple(
        value
        for value in (
            _redacted_server_url(
                f"{_text(scheme, 16).lower()}://{host}{base_path}"
            )
            for scheme in schemes[:16]
            if _text(scheme, 16).lower() in {"http", "https"} and host
        )
        if value
    )


def _operation_servers(
    operation: Mapping[str, object],
    path_item: Mapping[str, object],
    global_servers: tuple[str, ...],
    specification: str,
) -> tuple[str, ...]:
    if specification != "openapi":
        return global_servers
    if "servers" in operation:
        return _server_rows(operation.get("servers"))
    if "servers" in path_item:
        return _server_rows(path_item.get("servers"))
    return global_servers


def _server_rows(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    rows = []
    for raw in value[:MAX_LIST_ITEMS]:
        if not isinstance(raw, Mapping):
            continue
        server = _redacted_server_url(_text(raw.get("url")))
        if server:
            rows.append(server)
    return tuple(dict.fromkeys(rows))


def _request_content_types(
    document: Mapping[str, object],
    specification: str,
    operation: Mapping[str, object],
    parameters: tuple[OpenApiParameter, ...],
) -> tuple[str, ...]:
    if specification == "openapi":
        request_body = _resolved_mapping(document, operation.get("requestBody"))
        if request_body is None:
            return ()
        content = request_body.get("content")
        if not isinstance(content, Mapping):
            return ()
        return tuple(
            _text(value, 256)
            for value in content
            if _text(value, 256)
        )[:MAX_LIST_ITEMS]
    consumes = (
        operation.get("consumes")
        if "consumes" in operation
        else document.get("consumes")
    )
    consumes = consumes if isinstance(consumes, list) else []
    if not any(
        item.location in {"body", "formdata"} for item in parameters
    ):
        return ()
    return tuple(
        _text(value, 256)
        for value in consumes[:MAX_LIST_ITEMS]
        if _text(value, 256)
    )


def _responses(
    document: Mapping[str, object],
    specification: str,
    operation: Mapping[str, object],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    responses = operation.get("responses")
    if not isinstance(responses, Mapping):
        return (), ()
    codes: list[str] = []
    content_types: list[str] = []
    produces = (
        operation.get("produces")
        if "produces" in operation
        else document.get("produces")
    )
    produces = produces if isinstance(produces, list) else []
    for raw_code in list(responses)[:MAX_LIST_ITEMS]:
        code = _text(str(raw_code), 32)
        if not code:
            continue
        codes.append(code)
        response = _resolved_mapping(document, responses.get(raw_code))
        if specification == "openapi" and response is not None:
            content = response.get("content")
            if isinstance(content, Mapping):
                content_types.extend(
                    _text(value, 256)
                    for value in content
                    if _text(value, 256)
                )
    if specification == "swagger" and codes:
        content_types.extend(
            _text(value, 256)
            for value in produces[:MAX_LIST_ITEMS]
            if _text(value, 256)
        )
    return tuple(codes), tuple(dict.fromkeys(content_types))


def _review_candidates(
    operations: tuple[OpenApiOperation, ...],
    schemes: tuple[OpenApiSecurityScheme, ...],
    references: Mapping[str, int],
) -> tuple[OpenApiReviewCandidate, ...]:
    groups: dict[str, list[int]] = {}

    def add(key: str, operation: OpenApiOperation) -> None:
        groups.setdefault(key, []).append(operation.index)

    operation_ids: dict[str, list[OpenApiOperation]] = {}
    for operation in operations:
        if operation.operation_id:
            operation_ids.setdefault(operation.operation_id, []).append(operation)
        if (
            operation.method in _WRITE_METHODS
            and operation.security_state != "required"
        ):
            add("write-without-security", operation)
        elif operation.security_state != "required":
            add("public-or-unspecified", operation)
        if any(
            parameter.sensitive_name
            and parameter.location in {"query", "cookie"}
            for parameter in operation.parameters
        ):
            add("sensitive-url-parameter", operation)
        if operation.missing_path_parameters:
            add("missing-path-parameter", operation)
        if operation.non_required_path_parameters:
            add("optional-path-parameter", operation)
        if not operation.response_codes:
            add("missing-responses", operation)
        elif not any(
            re.fullmatch(r"2\d\d|2XX", code.upper())
            for code in operation.response_codes
        ):
            add("missing-success-response", operation)
        if (
            operation.security_schemes
            and any(server.startswith("http://") for server in operation.servers)
        ):
            add("cleartext-secured-server", operation)
    for duplicates in operation_ids.values():
        if len(duplicates) > 1:
            for operation in duplicates:
                add("duplicate-operation-id", operation)

    query_key_names = {
        scheme.name
        for scheme in schemes
        if scheme.type.lower() == "apikey" and scheme.location == "query"
    }
    if query_key_names:
        for operation in operations:
            if query_key_names.intersection(operation.security_schemes):
                add("query-api-key", operation)
    declared_scheme_names = {scheme.name for scheme in schemes}
    for operation in operations:
        if any(
            name not in declared_scheme_names
            for name in operation.security_schemes
        ):
            add("undefined-security-scheme", operation)

    definitions = {
        "cleartext-secured-server": (
            "인증 요구 Operation의 평문 HTTP Server",
            "high",
            "high",
            "인증 Scheme이 필요한 Operation에 http:// Server가 명시됐습니다.",
            "Credential이나 Session 자료가 암호화되지 않은 전송 구간에 노출될 수 있습니다.",
            "상위 TLS Proxy·Tunnel과 배포 환경별 Server override는 계약만으로 확인할 수 없습니다.",
        ),
        "write-without-security": (
            "변경형 Operation의 인증 요구 미확인",
            "medium",
            "high",
            "POST·PUT·PATCH·DELETE Operation에서 유효한 Security 요구를 확인하지 못했습니다.",
            "실제 Server의 인증·권한 Middleware 적용 여부를 우선 대조할 후보입니다.",
            "계약 생략 또는 의도된 공개 Endpoint일 수 있어 무단 변경 가능성을 확정하지 않습니다.",
        ),
        "query-api-key": (
            "Query Parameter API Key Scheme",
            "medium",
            "high",
            "Query에 API Key를 전달하는 Security Scheme이 Operation에 적용됐습니다.",
            "URL은 Browser History·Proxy·Referer 등 여러 위치에 남을 수 있어 전달 방식을 검토해야 합니다.",
            "실제 배포 환경에서 Header 방식으로 override하는지는 확인하지 못했습니다.",
        ),
        "undefined-security-scheme": (
            "정의되지 않은 Security Scheme 참조",
            "medium",
            "high",
            "Operation Security 요구가 components.securitySchemes 또는 securityDefinitions에 없는 이름을 참조합니다.",
            "문서 생성·Client·검증 도구가 인증 요구를 일관되게 적용하지 못할 수 있습니다.",
            "외부 $ref나 문서 병합 단계에서 Scheme이 제공될 수 있습니다.",
        ),
        "sensitive-url-parameter": (
            "민감 이름의 Query·Cookie Parameter",
            "medium",
            "medium",
            "Token·Key·Password 등 민감 이름의 Query 또는 Cookie Parameter가 선언됐습니다.",
            "값의 전송·보관 위치와 Log 마스킹 정책을 수동 검토할 후보입니다.",
            "Parameter 이름만으로 실제 값의 민감도나 노출을 확정할 수 없습니다.",
        ),
        "missing-path-parameter": (
            "Path Template Parameter 선언 누락",
            "low",
            "high",
            "Path의 {parameter}와 일치하는 in:path Parameter 선언을 확인하지 못했습니다.",
            "Client 생성·검증과 실제 Routing 간 계약 불일치가 생길 수 있습니다.",
            "상위 Path Item 또는 외부 $ref에 선언됐으나 분석 경계 밖일 수 있습니다.",
        ),
        "optional-path-parameter": (
            "Path Parameter required 속성 불일치",
            "low",
            "high",
            "Path Template Parameter가 required=true로 선언되지 않았습니다.",
            "OpenAPI 계약 검사와 Client 생성 결과가 불안정할 수 있습니다.",
            "실제 Router의 입력 요구는 확인하지 않았습니다.",
        ),
        "duplicate-operation-id": (
            "중복 Operation ID",
            "low",
            "high",
            "둘 이상의 Operation이 같은 operationId를 사용합니다.",
            "SDK 생성·문서 연결·테스트 식별자가 충돌할 수 있습니다.",
            "사용 중인 Generator가 별도 이름 규칙으로 충돌을 회피할 수 있습니다.",
        ),
        "missing-responses": (
            "Response 계약 누락",
            "low",
            "high",
            "Operation에 해석 가능한 responses Object가 없습니다.",
            "Client·테스트가 정상·오류 응답 경계를 검증하기 어렵습니다.",
            "외부 $ref 또는 별도 문서에 계약이 있을 수 있습니다.",
        ),
        "missing-success-response": (
            "명시적 2xx Response 미확인",
            "low",
            "medium",
            "Operation responses에 명시적인 2xx 또는 2XX 응답을 확인하지 못했습니다.",
            "정상 결과 계약과 Client 처리 경계를 수동 확인할 후보입니다.",
            "default 응답이나 실제 Server 동작이 정상 결과를 포함할 수 있습니다.",
        ),
        "public-or-unspecified": (
            "인증 요구가 없거나 미지정된 Operation",
            "info",
            "high",
            "Operation의 유효 Security 상태가 public 또는 unspecified입니다.",
            "의도된 공개 Surface인지 실제 배포 인증과 일치하는지 분류할 후보입니다.",
            "인증 요구가 없다는 사실만으로 취약점을 의미하지 않습니다.",
        ),
    }
    candidates: list[OpenApiReviewCandidate] = []
    for key, definition in definitions.items():
        indexes = tuple(dict.fromkeys(groups.get(key, ())))
        if not indexes:
            continue
        title, severity, confidence, fact, interpretation, uncertainty = definition
        candidates.append(
            OpenApiReviewCandidate(
                id=f"openapi.{key.replace('-', '_')}",
                title=title,
                severity=severity,
                confidence=confidence,
                fact=(
                    f"{fact} 해당 Operation: "
                    f"{', '.join(str(value) for value in indexes[:32])}"
                    + (" 외" if len(indexes) > 32 else "")
                ),
                interpretation=interpretation,
                uncertainty=uncertainty,
                operation_indexes=indexes,
            )
        )
    if references.get("external", 0):
        candidates.append(
            OpenApiReviewCandidate(
                id="openapi.external_references_unresolved",
                title="분석하지 않은 외부 $ref",
                severity="info",
                confidence="high",
                fact=f"외부 $ref {references['external']}개를 식별했지만 열지 않았습니다.",
                interpretation="외부 계약을 별도로 확보해 누락된 인증·입력·응답 구조를 검토해야 합니다.",
                uncertainty="외부 대상의 내용과 가용성·신뢰성은 확인하지 않았습니다.",
                operation_indexes=(),
            )
        )
    return tuple(candidates)


def _reference_counts(value: object) -> dict[str, int]:
    local = 0
    external = 0
    stack = [value]
    visited = 0
    while stack and visited < MAX_DOCUMENT_NODES:
        current = stack.pop()
        visited += 1
        if isinstance(current, Mapping):
            reference = current.get("$ref")
            if isinstance(reference, str):
                if reference.startswith("#/"):
                    local += 1
                else:
                    external += 1
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return {"local": local, "external": external}


def _resolved_mapping(
    document: Mapping[str, object],
    value: object,
    *,
    max_depth: int = 8,
) -> Mapping[str, object] | None:
    current = value
    seen: set[str] = set()
    for _ in range(max_depth):
        if not isinstance(current, Mapping):
            return None
        reference = current.get("$ref")
        if not isinstance(reference, str):
            return current
        if not reference.startswith("#/") or reference in seen:
            return None
        seen.add(reference)
        current = _json_pointer(document, reference)
    return None


def _json_pointer(document: object, reference: str) -> object:
    current = document
    for raw in reference[2:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            if index >= len(current):
                return None
            current = current[index]
        else:
            return None
    return current


def _redacted_server_url(value: str) -> str:
    if not value:
        return ""
    if value.startswith("/"):
        return _redacted_path(value.split("?", 1)[0].split("#", 1)[0])
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return "<unsupported-server-url>"
        host = parsed.hostname.lower()
        port = parsed.port
    except (TypeError, ValueError, UnicodeError):
        return "<unsupported-server-url>"
    display_host = f"[{host}]" if ":" in host else host
    default_port = (
        parsed.scheme.lower() == "http" and port == 80
    ) or (
        parsed.scheme.lower() == "https" and port == 443
    )
    authority = display_host if port is None or default_port else f"{display_host}:{port}"
    names = []
    try:
        names = [
            name[:256]
            for name, _value in parse_qsl(
                parsed.query,
                keep_blank_values=True,
                max_num_fields=MAX_LIST_ITEMS,
            )
            if name
        ]
    except (ValueError, UnicodeError):
        pass
    query = "&".join(
        f"{quote(name, safe='-._~')}=<redacted>" for name in names
    )
    return urlunsplit(
        (
            parsed.scheme.lower(),
            authority,
            _redacted_path(parsed.path or "/"),
            query,
            "",
        )
    )


def _redacted_path(value: str) -> str:
    path = value[:MAX_TEXT].split("?", 1)[0].split("#", 1)[0]
    pieces = path.split("/")
    redacted = [
        "<redacted-segment>" if _TOKENISH_SEGMENT.fullmatch(piece) else piece
        for piece in pieces
    ]
    result = "/".join(redacted)
    return result if result.startswith("/") else "/" + result


def _text(value: object, limit: int = MAX_TEXT) -> str:
    return value[:limit] if isinstance(value, str) else ""
