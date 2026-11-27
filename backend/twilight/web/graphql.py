from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
import re
from typing import Any


MAX_GRAPHQL_BYTES = 16 * 1024 * 1024
MAX_GRAPHQL_TOKENS = 250_000
MAX_GRAPHQL_OPERATIONS = 10_000
MAX_GRAPHQL_TYPES = 10_000
MAX_GRAPHQL_FIELDS = 50_000
MAX_GRAPHQL_DEPTH = 128
MAX_TEXT = 512

_NAME_START = re.compile(r"[A-Za-z_]")
_NAME_CONTINUE = re.compile(r"[A-Za-z0-9_]")
_SENSITIVE_NAME = re.compile(
    r"(?:^|_)(?:admin|api_?key|auth|authorization|credential|csrf|jwt|"
    r"key|otp|pass(?:word)?|permission|private|role|secret|session|"
    r"signature|token|xsrf)(?:$|_)",
    re.IGNORECASE,
)
_AUTH_DIRECTIVE = re.compile(
    r"^(?:auth|authenticated|authorize|authorized|haspermission|hasrole|"
    r"hasscope|permission|permissions|requiresauth|requiresrole|"
    r"requiresscope)$",
    re.IGNORECASE,
)
_IMPORT_COMMENT = re.compile(r"(?m)^[ \t]*#\s*import\b")


class GraphqlAnalysisError(ValueError):
    """Raised when an input is not a bounded GraphQL contract document."""


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str
    value: str
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class GraphqlArgument:
    name: str
    type_ref: str
    required: bool
    has_default: bool
    sensitive_name: bool
    directives: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GraphqlType:
    name: str
    kind: str
    field_count: int
    implements: tuple[str, ...]
    directives: tuple[str, ...]
    sensitive_field_count: int


@dataclass(frozen=True, slots=True)
class GraphqlField:
    coordinate: str
    parent_type: str
    name: str
    type_ref: str
    arguments: tuple[GraphqlArgument, ...]
    directives: tuple[str, ...]
    deprecated: bool
    has_default: bool
    sensitive_name: bool
    root_operation: str
    authentication_directives: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GraphqlVariable:
    name: str
    type_ref: str
    required: bool
    has_default: bool
    sensitive_name: bool


@dataclass(frozen=True, slots=True)
class GraphqlOperation:
    index: int
    kind: str
    name: str
    anonymous: bool
    variables: tuple[GraphqlVariable, ...]
    directives: tuple[str, ...]
    top_level_fields: tuple[str, ...]
    introspection_fields: tuple[str, ...]
    literal_argument_count: int
    sensitive_literal_argument_count: int


@dataclass(frozen=True, slots=True)
class GraphqlReviewCandidate:
    id: str
    title: str
    severity: str
    confidence: str
    fact: str
    interpretation: str
    uncertainty: str
    operation_indexes: tuple[int, ...]
    field_coordinates: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GraphqlAnalysisResult:
    schema_version: str
    source_sha256: str
    source_size: int
    source_kind: str
    definition_count: int
    operation_count: int
    source_operation_count: int
    type_count: int
    field_count: int
    fragment_count: int
    truncated: bool
    root_types: dict[str, str]
    types: tuple[GraphqlType, ...]
    fields: tuple[GraphqlField, ...]
    operations: tuple[GraphqlOperation, ...]
    review_candidates: tuple[GraphqlReviewCandidate, ...]
    counts: dict[str, int]
    references: dict[str, int]
    redaction: dict[str, object]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class _MutableType:
    name: str
    kind: str
    implements: list[str]
    directives: list[str]
    fields: list[GraphqlField]


@dataclass(slots=True)
class _SelectionSummary:
    top_level_fields: list[str]
    introspection_fields: list[str]
    literal_argument_count: int = 0
    sensitive_literal_argument_count: int = 0


def analyze_graphql(
    path: str | Path,
    *,
    max_operations: int = 5_000,
    max_types: int = 5_000,
    max_fields: int = 25_000,
) -> GraphqlAnalysisResult:
    """Analyze GraphQL SDL and executable documents without executing requests."""

    if not 1 <= max_operations <= MAX_GRAPHQL_OPERATIONS:
        raise ValueError(
            f"max_operations must be from 1 to {MAX_GRAPHQL_OPERATIONS}"
        )
    if not 1 <= max_types <= MAX_GRAPHQL_TYPES:
        raise ValueError(f"max_types must be from 1 to {MAX_GRAPHQL_TYPES}")
    if not 1 <= max_fields <= MAX_GRAPHQL_FIELDS:
        raise ValueError(f"max_fields must be from 1 to {MAX_GRAPHQL_FIELDS}")

    target = Path(path)
    try:
        if target.stat().st_size > MAX_GRAPHQL_BYTES:
            raise GraphqlAnalysisError(
                f"GraphQL 파일이 {MAX_GRAPHQL_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
            )
        with target.open("rb") as stream:
            raw = stream.read(MAX_GRAPHQL_BYTES + 1)
    except GraphqlAnalysisError:
        raise
    except OSError as exc:
        raise GraphqlAnalysisError(f"GraphQL 파일을 읽을 수 없습니다: {exc}") from exc
    if len(raw) > MAX_GRAPHQL_BYTES:
        raise GraphqlAnalysisError(
            f"GraphQL 파일이 {MAX_GRAPHQL_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise GraphqlAnalysisError(
            f"유효한 UTF-8 GraphQL 문서가 아닙니다: {exc}"
        ) from exc

    tokens = _tokenize(text)
    parser = _Parser(
        tokens,
        max_operations=max_operations,
        max_types=max_types,
        max_fields=max_fields,
    )
    parser.parse()
    if parser.definition_count == 0:
        raise GraphqlAnalysisError("GraphQL Definition을 찾지 못했습니다.")

    root_types = (
        dict(parser.root_types)
        if parser.explicit_schema
        else {
            "query": "Query",
            "mutation": "Mutation",
            "subscription": "Subscription",
        }
    )
    fields = tuple(
        _with_root_operation(field, root_types, parser.types)
        for field in parser.fields
    )
    types = tuple(
        GraphqlType(
            name=item.name,
            kind=item.kind,
            field_count=len(item.fields),
            implements=tuple(dict.fromkeys(item.implements)),
            directives=tuple(dict.fromkeys(item.directives)),
            sensitive_field_count=sum(
                field.sensitive_name
                or any(argument.sensitive_name for argument in field.arguments)
                for field in item.fields
            ),
        )
        for item in parser.types.values()
    )
    candidates = _review_candidates(types, fields, tuple(parser.operations))
    has_schema = bool(types)
    has_operations = bool(parser.source_operation_count)
    source_kind = (
        "mixed"
        if has_schema and has_operations
        else "schema"
        if has_schema
        else "operations"
    )
    counts = {
        "query_operations": sum(
            item.kind == "query" for item in parser.operations
        ),
        "mutation_operations": sum(
            item.kind == "mutation" for item in parser.operations
        ),
        "subscription_operations": sum(
            item.kind == "subscription" for item in parser.operations
        ),
        "anonymous_operations": sum(item.anonymous for item in parser.operations),
        "operations_with_literal_arguments": sum(
            item.literal_argument_count > 0 for item in parser.operations
        ),
        "sensitive_literal_arguments": sum(
            item.sensitive_literal_argument_count for item in parser.operations
        ),
        "root_query_fields": sum(
            item.root_operation == "query" for item in fields
        ),
        "root_mutation_fields": sum(
            item.root_operation == "mutation" for item in fields
        ),
        "root_subscription_fields": sum(
            item.root_operation == "subscription" for item in fields
        ),
        "sensitive_schema_fields": sum(
            item.sensitive_name
            or any(argument.sensitive_name for argument in item.arguments)
            for item in fields
        ),
        "review_candidates": len(candidates),
    }
    truncated = (
        parser.source_operation_count > max_operations
        or parser.source_type_count > max_types
        or parser.source_field_count > max_fields
    )
    return GraphqlAnalysisResult(
        schema_version="1.0",
        source_sha256=hashlib.sha256(raw).hexdigest(),
        source_size=len(raw),
        source_kind=source_kind,
        definition_count=parser.definition_count,
        operation_count=len(parser.operations),
        source_operation_count=parser.source_operation_count,
        type_count=len(types),
        field_count=len(fields),
        fragment_count=parser.fragment_count,
        truncated=truncated,
        root_types=root_types,
        types=types,
        fields=fields,
        operations=tuple(parser.operations),
        review_candidates=candidates,
        counts=counts,
        references={
            "external_import_comments": len(_IMPORT_COMMENT.findall(text)),
            "external_imports_loaded": 0,
        },
        redaction={
            "values_retained": False,
            "string_literals_retained": False,
            "numeric_literals_retained": False,
            "argument_values_retained": False,
            "variable_default_values_retained": False,
            "directive_argument_values_retained": False,
            "external_imports_loaded": False,
            "ignored_values": [
                "string literals",
                "numeric literals",
                "argument values",
                "variable defaults",
                "directive arguments",
                "schema default values",
            ],
        },
        limitations=(
            "GraphQL SDL·Operation 구조만 분석하며 Endpoint에 어떤 요청도 보내지 않았습니다.",
            "Argument Literal·Variable Default·Directive Argument·Schema Default 값은 결과에 저장하지 않습니다.",
            "#import 주석은 외부 Network·File 여부와 관계없이 열지 않고 개수만 기록합니다.",
            "Fragment 사용을 Operation별로 확장하거나 Schema Resolver·Authorization 구현을 검증하지 않습니다.",
            "인증 Directive 이름은 일반적인 명명 규칙에 대한 휴리스틱이며 실제 권한 적용을 확정하지 않습니다.",
            "Custom Scalar 의미, Validation Rule, Runtime Business Logic과 Introspection 설정은 확인하지 않습니다.",
            "검토 후보가 없다는 사실은 GraphQL API의 안전을 의미하지 않습니다.",
        ),
    )


class _Parser:
    def __init__(
        self,
        tokens: tuple[_Token, ...],
        *,
        max_operations: int,
        max_types: int,
        max_fields: int,
    ) -> None:
        self.tokens = tokens
        self.position = 0
        self.max_operations = max_operations
        self.max_types = max_types
        self.max_fields = max_fields
        self.definition_count = 0
        self.source_operation_count = 0
        self.source_type_count = 0
        self.source_field_count = 0
        self.fragment_count = 0
        self.root_types: dict[str, str] = {}
        self.explicit_schema = False
        self.types: dict[str, _MutableType] = {}
        self.fields: list[GraphqlField] = []
        self.operations: list[GraphqlOperation] = []
        self.depth = 0

    def parse(self) -> None:
        while not self._at("EOF"):
            while self._at("STRING"):
                self.position += 1
            if self._at("EOF"):
                break
            self.definition_count += 1
            extension = self._take_name("extend")
            if self._at_punct("{"):
                self._parse_operation("query", shorthand=True)
                continue
            keyword = self._expect("NAME").value
            if keyword == "schema":
                self._parse_schema()
            elif keyword in {"type", "interface", "input"}:
                self._parse_object_type(keyword, extension)
            elif keyword == "enum":
                self._parse_enum(extension)
            elif keyword == "scalar":
                self._parse_scalar(extension)
            elif keyword == "union":
                self._parse_union(extension)
            elif keyword == "directive":
                self._parse_directive_definition()
            elif keyword in {"query", "mutation", "subscription"}:
                self._parse_operation(keyword, shorthand=False)
            elif keyword == "fragment":
                self._parse_fragment()
            else:
                self._error(f"지원하지 않는 GraphQL Definition '{keyword}'")

    def _parse_schema(self) -> None:
        self.explicit_schema = True
        self._parse_directives()
        self._expect_punct("{")
        while not self._take_punct("}"):
            operation = self._expect("NAME").value
            if operation not in {"query", "mutation", "subscription"}:
                self._error("Schema Root Operation 이름이 올바르지 않습니다.")
            self._expect_punct(":")
            self.root_types[operation] = self._expect("NAME").value[:MAX_TEXT]

    def _parse_object_type(self, kind: str, extension: bool) -> None:
        name = self._expect("NAME").value[:MAX_TEXT]
        implements: list[str] = []
        if self._take_name("implements"):
            self._take_punct("&")
            while self._at("NAME"):
                implements.append(self._expect("NAME").value[:MAX_TEXT])
                if not self._take_punct("&"):
                    break
        directives = list(self._parse_directives())
        self.source_type_count += not extension
        mutable = self.types.get(name)
        retained = mutable is not None or len(self.types) < self.max_types
        if mutable is None and retained:
            mutable = _MutableType(name, kind, [], [], [])
            self.types[name] = mutable
        if mutable is not None:
            mutable.implements.extend(implements)
            mutable.directives.extend(directives)
        if not self._take_punct("{"):
            return
        while not self._take_punct("}"):
            if self._at("STRING"):
                self.position += 1
            field = self._parse_field_definition(name, kind)
            self.source_field_count += 1
            if mutable is not None and len(self.fields) < self.max_fields:
                mutable.fields.append(field)
                self.fields.append(field)

    def _parse_field_definition(
        self,
        parent_type: str,
        parent_kind: str,
    ) -> GraphqlField:
        name = self._expect("NAME").value[:MAX_TEXT]
        arguments = (
            self._parse_argument_definitions()
            if self._at_punct("(")
            else ()
        )
        self._expect_punct(":")
        type_ref = self._parse_type_ref()
        has_default = False
        if parent_kind == "input" and self._take_punct("="):
            has_default = True
            self._skip_value()
        directives = self._parse_directives()
        return GraphqlField(
            coordinate=f"{parent_type}.{name}",
            parent_type=parent_type,
            name=name,
            type_ref=type_ref,
            arguments=arguments,
            directives=directives,
            deprecated="deprecated" in {value.lower() for value in directives},
            has_default=has_default,
            sensitive_name=bool(_SENSITIVE_NAME.search(name)),
            root_operation="",
            authentication_directives=tuple(
                value for value in directives if _AUTH_DIRECTIVE.match(value)
            ),
        )

    def _parse_argument_definitions(self) -> tuple[GraphqlArgument, ...]:
        rows: list[GraphqlArgument] = []
        self._expect_punct("(")
        while not self._take_punct(")"):
            if self._at("STRING"):
                self.position += 1
            name = self._expect("NAME").value[:MAX_TEXT]
            self._expect_punct(":")
            type_ref = self._parse_type_ref()
            has_default = self._take_punct("=")
            if has_default:
                self._skip_value()
            directives = self._parse_directives()
            rows.append(
                GraphqlArgument(
                    name=name,
                    type_ref=type_ref,
                    required=type_ref.endswith("!"),
                    has_default=has_default,
                    sensitive_name=bool(_SENSITIVE_NAME.search(name)),
                    directives=directives,
                )
            )
        return tuple(rows)

    def _parse_enum(self, extension: bool) -> None:
        name = self._expect("NAME").value[:MAX_TEXT]
        directives = list(self._parse_directives())
        self.source_type_count += not extension
        mutable = self.types.get(name)
        if mutable is None and len(self.types) < self.max_types:
            mutable = _MutableType(name, "enum", [], [], [])
            self.types[name] = mutable
        if mutable is not None:
            mutable.directives.extend(directives)
        if not self._take_punct("{"):
            return
        while not self._take_punct("}"):
            if self._at("STRING"):
                self.position += 1
            self._expect("NAME")
            self._parse_directives()
            self.source_field_count += 1

    def _parse_scalar(self, extension: bool) -> None:
        name = self._expect("NAME").value[:MAX_TEXT]
        directives = list(self._parse_directives())
        self.source_type_count += not extension
        if name not in self.types and len(self.types) < self.max_types:
            self.types[name] = _MutableType(name, "scalar", [], directives, [])

    def _parse_union(self, extension: bool) -> None:
        name = self._expect("NAME").value[:MAX_TEXT]
        directives = list(self._parse_directives())
        self.source_type_count += not extension
        mutable = self.types.get(name)
        if mutable is None and len(self.types) < self.max_types:
            mutable = _MutableType(name, "union", [], [], [])
            self.types[name] = mutable
        if mutable is not None:
            mutable.directives.extend(directives)
        if not self._take_punct("="):
            return
        self._take_punct("|")
        while self._at("NAME"):
            member = self._expect("NAME").value[:MAX_TEXT]
            if mutable is not None:
                mutable.implements.append(member)
            if not self._take_punct("|"):
                break

    def _parse_directive_definition(self) -> None:
        self._expect_punct("@")
        self._expect("NAME")
        if self._at_punct("("):
            self._parse_argument_definitions()
        self._take_name("repeatable")
        if not self._take_name("on"):
            self._error("Directive Definition에 'on'이 없습니다.")
        self._take_punct("|")
        self._expect("NAME")
        while self._take_punct("|"):
            self._expect("NAME")

    def _parse_operation(self, kind: str, *, shorthand: bool) -> None:
        self.source_operation_count += 1
        retained = len(self.operations) < self.max_operations
        name = ""
        variables: tuple[GraphqlVariable, ...] = ()
        directives: tuple[str, ...] = ()
        if not shorthand:
            if self._at("NAME"):
                name = self._expect("NAME").value[:MAX_TEXT]
            if self._at_punct("("):
                variables = self._parse_variable_definitions()
            directives = self._parse_directives()
        summary = self._parse_selection_set(1)
        if retained:
            index = len(self.operations)
            self.operations.append(
                GraphqlOperation(
                    index=index,
                    kind=kind,
                    name=name,
                    anonymous=not name,
                    variables=variables,
                    directives=directives,
                    top_level_fields=tuple(
                        dict.fromkeys(summary.top_level_fields)
                    ),
                    introspection_fields=tuple(
                        dict.fromkeys(summary.introspection_fields)
                    ),
                    literal_argument_count=summary.literal_argument_count,
                    sensitive_literal_argument_count=(
                        summary.sensitive_literal_argument_count
                    ),
                )
            )

    def _parse_variable_definitions(self) -> tuple[GraphqlVariable, ...]:
        variables: list[GraphqlVariable] = []
        self._expect_punct("(")
        while not self._take_punct(")"):
            self._expect_punct("$")
            name = self._expect("NAME").value[:MAX_TEXT]
            self._expect_punct(":")
            type_ref = self._parse_type_ref()
            has_default = self._take_punct("=")
            if has_default:
                self._skip_value()
            self._parse_directives()
            variables.append(
                GraphqlVariable(
                    name=name,
                    type_ref=type_ref,
                    required=type_ref.endswith("!"),
                    has_default=has_default,
                    sensitive_name=bool(_SENSITIVE_NAME.search(name)),
                )
            )
        return tuple(variables)

    def _parse_fragment(self) -> None:
        self.fragment_count += 1
        self._expect("NAME")
        if not self._take_name("on"):
            self._error("Fragment Type Condition이 없습니다.")
        self._expect("NAME")
        self._parse_directives()
        self._parse_selection_set(1)

    def _parse_selection_set(self, depth: int) -> _SelectionSummary:
        if depth > MAX_GRAPHQL_DEPTH:
            self._error("GraphQL Selection 중첩 깊이가 분석 한도를 넘습니다.")
        self._expect_punct("{")
        summary = _SelectionSummary([], [])
        while not self._take_punct("}"):
            if self._take_punct("..."):
                if self._take_name("on"):
                    self._expect("NAME")
                elif self._at("NAME"):
                    self._expect("NAME")
                self._parse_directives()
                if self._at_punct("{"):
                    child = self._parse_selection_set(depth + 1)
                    self._merge_selection(summary, child)
                continue
            first = self._expect("NAME").value
            field_name = first
            if self._take_punct(":"):
                field_name = self._expect("NAME").value
            if depth == 1:
                summary.top_level_fields.append(field_name[:MAX_TEXT])
            if field_name.startswith("__"):
                summary.introspection_fields.append(field_name[:MAX_TEXT])
            if self._take_punct("("):
                while not self._take_punct(")"):
                    argument_name = self._expect("NAME").value
                    self._expect_punct(":")
                    literal = not self._at_punct("$")
                    nested_sensitive = self._skip_value()
                    if literal:
                        summary.literal_argument_count += 1
                        if _SENSITIVE_NAME.search(argument_name):
                            summary.sensitive_literal_argument_count += 1
                        summary.sensitive_literal_argument_count += (
                            nested_sensitive
                        )
            self._parse_directives()
            if self._at_punct("{"):
                child = self._parse_selection_set(depth + 1)
                self._merge_selection(summary, child)
        return summary

    @staticmethod
    def _merge_selection(
        target: _SelectionSummary,
        source: _SelectionSummary,
    ) -> None:
        target.introspection_fields.extend(source.introspection_fields)
        target.literal_argument_count += source.literal_argument_count
        target.sensitive_literal_argument_count += (
            source.sensitive_literal_argument_count
        )

    def _parse_type_ref(self) -> str:
        if self._take_punct("["):
            value = f"[{self._parse_type_ref()}]"
            self._expect_punct("]")
        else:
            value = self._expect("NAME").value[:MAX_TEXT]
        if self._take_punct("!"):
            value += "!"
        return value[:MAX_TEXT]

    def _parse_directives(self) -> tuple[str, ...]:
        names: list[str] = []
        while self._take_punct("@"):
            names.append(self._expect("NAME").value[:MAX_TEXT])
            if self._take_punct("("):
                while not self._take_punct(")"):
                    self._expect("NAME")
                    self._expect_punct(":")
                    self._skip_value()
        return tuple(dict.fromkeys(names))

    def _skip_value(self) -> int:
        if self._take_punct("$"):
            self._expect("NAME")
            return 0
        if self._take_punct("["):
            self._enter_depth()
            sensitive = 0
            try:
                while not self._take_punct("]"):
                    sensitive += self._skip_value()
            finally:
                self.depth -= 1
            return sensitive
        if self._take_punct("{"):
            self._enter_depth()
            sensitive = 0
            try:
                while not self._take_punct("}"):
                    field_name = self._expect("NAME").value
                    self._expect_punct(":")
                    sensitive += bool(_SENSITIVE_NAME.search(field_name))
                    sensitive += self._skip_value()
            finally:
                self.depth -= 1
            return sensitive
        if self._at("NAME") or self._at("STRING") or self._at("NUMBER"):
            self.position += 1
            return 0
        self._error("GraphQL Value가 올바르지 않습니다.")
        return 0

    def _enter_depth(self) -> None:
        self.depth += 1
        if self.depth > MAX_GRAPHQL_DEPTH:
            self._error("GraphQL Value 중첩 깊이가 분석 한도를 넘습니다.")

    def _take_name(self, value: str) -> bool:
        if self._at("NAME") and self.tokens[self.position].value == value:
            self.position += 1
            return True
        return False

    def _at(self, kind: str) -> bool:
        return self.tokens[self.position].kind == kind

    def _at_punct(self, value: str) -> bool:
        token = self.tokens[self.position]
        return token.kind == "PUNCT" and token.value == value

    def _take_punct(self, value: str) -> bool:
        if self._at_punct(value):
            self.position += 1
            return True
        return False

    def _expect(self, kind: str) -> _Token:
        token = self.tokens[self.position]
        if token.kind != kind:
            self._error(f"{kind} Token이 필요합니다.")
        self.position += 1
        return token

    def _expect_punct(self, value: str) -> None:
        if not self._take_punct(value):
            self._error(f"'{value}' Token이 필요합니다.")

    def _error(self, message: str) -> None:
        token = self.tokens[min(self.position, len(self.tokens) - 1)]
        raise GraphqlAnalysisError(
            f"{message} (line {token.line}, column {token.column})"
        )


def _with_root_operation(
    field: GraphqlField,
    root_types: dict[str, str],
    types: dict[str, _MutableType],
) -> GraphqlField:
    root_operation = next(
        (
            operation
            for operation, type_name in root_types.items()
            if type_name == field.parent_type
        ),
        "",
    )
    parent_directives = (
        types[field.parent_type].directives
        if field.parent_type in types
        else []
    )
    auth = tuple(
        dict.fromkeys(
            value
            for value in (*parent_directives, *field.directives)
            if _AUTH_DIRECTIVE.match(value)
        )
    )
    return GraphqlField(
        coordinate=field.coordinate,
        parent_type=field.parent_type,
        name=field.name,
        type_ref=field.type_ref,
        arguments=field.arguments,
        directives=field.directives,
        deprecated=field.deprecated,
        has_default=field.has_default,
        sensitive_name=field.sensitive_name,
        root_operation=root_operation,
        authentication_directives=auth,
    )


def _review_candidates(
    types: tuple[GraphqlType, ...],
    fields: tuple[GraphqlField, ...],
    operations: tuple[GraphqlOperation, ...],
) -> tuple[GraphqlReviewCandidate, ...]:
    del types
    candidates: list[GraphqlReviewCandidate] = []

    anonymous = tuple(item.index for item in operations if item.anonymous)
    if anonymous:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.anonymous_operation",
                "이름 없는 GraphQL Operation",
                "info",
                "high",
                f"이름 없는 Operation {len(anonymous)}개가 선언되어 있습니다.",
                "관찰·허용 목록·Persisted Query 정책과 연결하기 어려울 수 있어 식별 이름을 검토할 가치가 있습니다.",
                "이름 없는 Operation 자체는 취약점이 아니며 Client 정책에 따라 정상일 수 있습니다.",
                anonymous,
                (),
            )
        )

    mutations = tuple(item.index for item in operations if item.kind == "mutation")
    if mutations:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.mutation_operation",
                "상태 변경 GraphQL Operation",
                "medium",
                "high",
                f"Mutation Operation {len(mutations)}개가 선언되어 있습니다.",
                "권한·입력 검증·재실행 안전성을 우선 확인할 상태 변경 표면입니다.",
                "문서 구조만으로 Resolver의 실제 권한과 Side Effect는 확인할 수 없습니다.",
                mutations,
                (),
            )
        )

    subscriptions = tuple(
        item.index for item in operations if item.kind == "subscription"
    )
    if subscriptions:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.subscription_operation",
                "지속 연결 Subscription Operation",
                "medium",
                "high",
                f"Subscription Operation {len(subscriptions)}개가 선언되어 있습니다.",
                "연결 인증 유지·Topic 권한·자원 제한을 수동 검토할 표면입니다.",
                "전송 Protocol과 Server 연결 정책은 문서에서 확인할 수 없습니다.",
                subscriptions,
                (),
            )
        )

    introspection = tuple(
        item.index for item in operations if item.introspection_fields
    )
    if introspection:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.introspection_operation",
                "Introspection Field 사용",
                "low",
                "high",
                f"Operation {len(introspection)}개가 __schema 또는 __type 계열 Field를 선택합니다.",
                "운영 환경의 Introspection 공개 정책과 일치하는지 확인할 후보입니다.",
                "Introspection 공개는 운영 정책에 따라 정상일 수 있으며 노출만으로 취약점을 확정하지 않습니다.",
                introspection,
                (),
            )
        )

    literal_ops = tuple(
        item.index
        for item in operations
        if item.sensitive_literal_argument_count
    )
    sensitive_literal_count = sum(
        item.sensitive_literal_argument_count for item in operations
    )
    if literal_ops:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.sensitive_literal_argument",
                "민감 이름 Argument의 Literal 값",
                "high",
                "high",
                f"Operation {len(literal_ops)}개에 민감 이름의 Literal Argument {sensitive_literal_count}개가 있으며 값은 저장하지 않았습니다.",
                "Token·Password 계열 값이 Source·History에 고정됐을 가능성을 별도 비밀 검사로 확인할 후보입니다.",
                "이름 기반 휴리스틱이며 실제 값의 의미·유효성은 보존하거나 확인하지 않았습니다.",
                literal_ops,
                (),
            )
        )

    default_ops = tuple(
        item.index
        for item in operations
        if any(variable.has_default for variable in item.variables)
    )
    if default_ops:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.variable_default",
                "Operation Variable Default",
                "low",
                "high",
                f"Operation {len(default_ops)}개가 Variable Default를 선언하며 값은 저장하지 않았습니다.",
                "환경·권한에 따라 달라져야 할 입력이 문서에 고정됐는지 수동 검토할 후보입니다.",
                "Default 값은 비밀 경계를 위해 보존하지 않아 내용의 위험도를 판단하지 않았습니다.",
                default_ops,
                (),
            )
        )

    mutation_fields = tuple(
        item.coordinate
        for item in fields
        if item.root_operation == "mutation"
        and not item.authentication_directives
    )
    if mutation_fields:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.mutation_without_auth_directive",
                "인증 Directive가 보이지 않는 Mutation Field",
                "medium",
                "medium",
                f"Mutation Root Field {len(mutation_fields)}개에 인식 가능한 인증 Directive가 보이지 않습니다.",
                "Resolver 또는 Gateway 외부에서 권한을 적용하는지 우선 대조할 계약 후보입니다.",
                "Custom Directive 이름이나 Code 기반 권한은 인식하지 못하므로 인증 부재를 확정하지 않습니다.",
                (),
                mutation_fields,
            )
        )

    subscription_fields = tuple(
        item.coordinate
        for item in fields
        if item.root_operation == "subscription"
        and not item.authentication_directives
    )
    if subscription_fields:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.subscription_without_auth_directive",
                "인증 Directive가 보이지 않는 Subscription Field",
                "medium",
                "medium",
                f"Subscription Root Field {len(subscription_fields)}개에 인식 가능한 인증 Directive가 보이지 않습니다.",
                "구독 시작과 이벤트 전달 시점의 권한 적용을 대조할 계약 후보입니다.",
                "Gateway·Resolver 권한이나 Custom Directive는 문서만으로 확인할 수 없습니다.",
                (),
                subscription_fields,
            )
        )

    sensitive_fields = tuple(
        item.coordinate
        for item in fields
        if item.sensitive_name
        or any(argument.sensitive_name for argument in item.arguments)
    )
    if sensitive_fields:
        candidates.append(
            GraphqlReviewCandidate(
                "graphql.sensitive_schema_surface",
                "민감 이름의 Field·Argument 표면",
                "medium",
                "medium",
                f"민감 이름을 가진 Schema Field·Argument 좌표 {len(sensitive_fields)}개를 찾았습니다.",
                "비밀·Credential·권한 관련 입력과 출력의 Masking·Authorization을 우선 검토할 표면입니다.",
                "이름 기반 휴리스틱이며 실제 Data Classification을 확정하지 않습니다.",
                (),
                sensitive_fields,
            )
        )
    return tuple(candidates)


def _tokenize(text: str) -> tuple[_Token, ...]:
    tokens: list[_Token] = []
    index = 0
    line = 1
    column = 1
    length = len(text)

    def advance(value: str) -> None:
        nonlocal line, column
        newlines = value.count("\n")
        if newlines:
            line += newlines
            column = len(value.rsplit("\n", 1)[-1]) + 1
        else:
            column += len(value)

    def add(kind: str, value: str, token_line: int, token_column: int) -> None:
        if len(tokens) >= MAX_GRAPHQL_TOKENS:
            raise GraphqlAnalysisError(
                "GraphQL Token 수가 분석 한도를 넘습니다."
            )
        tokens.append(_Token(kind, value, token_line, token_column))

    while index < length:
        character = text[index]
        if character in " \t\r\n,\ufeff":
            advance(character)
            index += 1
            continue
        if character == "#":
            end = text.find("\n", index)
            end = length if end < 0 else end
            advance(text[index:end])
            index = end
            continue
        token_line, token_column = line, column
        if text.startswith('"""', index):
            end = text.find('"""', index + 3)
            if end < 0:
                raise GraphqlAnalysisError(
                    f"종료되지 않은 GraphQL Block String입니다. (line {line}, column {column})"
                )
            end += 3
            raw = text[index:end]
            add("STRING", "", token_line, token_column)
            advance(raw)
            index = end
            continue
        if character == '"':
            cursor = index + 1
            escaped = False
            while cursor < length:
                value = text[cursor]
                if value in "\r\n" and not escaped:
                    raise GraphqlAnalysisError(
                        f"GraphQL String에 줄바꿈이 있습니다. (line {line}, column {column})"
                    )
                if value == '"' and not escaped:
                    cursor += 1
                    break
                if value == "\\" and not escaped:
                    escaped = True
                else:
                    escaped = False
                cursor += 1
            else:
                raise GraphqlAnalysisError(
                    f"종료되지 않은 GraphQL String입니다. (line {line}, column {column})"
                )
            raw = text[index:cursor]
            add("STRING", "", token_line, token_column)
            advance(raw)
            index = cursor
            continue
        if text.startswith("...", index):
            add("PUNCT", "...", token_line, token_column)
            advance("...")
            index += 3
            continue
        if character in "!$&():=@[]{|}":
            add("PUNCT", character, token_line, token_column)
            advance(character)
            index += 1
            continue
        if character == "-" or character.isdigit():
            cursor = index + 1
            while cursor < length and text[cursor] in "0123456789.eE+-":
                cursor += 1
            raw = text[index:cursor]
            add("NUMBER", "", token_line, token_column)
            advance(raw)
            index = cursor
            continue
        if _NAME_START.fullmatch(character):
            cursor = index + 1
            while (
                cursor < length
                and _NAME_CONTINUE.fullmatch(text[cursor])
            ):
                cursor += 1
            raw = text[index:cursor]
            add("NAME", raw, token_line, token_column)
            advance(raw)
            index = cursor
            continue
        raise GraphqlAnalysisError(
            f"지원하지 않는 GraphQL 문자입니다. (line {line}, column {column})"
        )
    tokens.append(_Token("EOF", "", line, column))
    return tuple(tokens)
