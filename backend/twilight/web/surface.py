from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit


_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}


@dataclass(frozen=True, slots=True)
class SurfaceNode:
    id: str
    url: str
    label: str
    kind: str
    method: str | None = None
    status: int | None = None
    observed: bool = False
    depth: int | None = None
    content_type: str | None = None
    discovered_by: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SurfaceEdge:
    source_id: str
    target_id: str
    relation: str


@dataclass(frozen=True, slots=True)
class SurfaceFinding:
    id: str
    node_id: str
    title: str
    severity: str
    confidence: str
    score: float | None
    source: str
    template_id: str | None = None
    cwe_ids: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    evidence: str | None = None


@dataclass(slots=True)
class SurfaceMap:
    schema_version: str = "1.0"
    root_url: str = ""
    nodes: list[SurfaceNode] = field(default_factory=list)
    edges: list[SurfaceEdge] = field(default_factory=list)
    findings: list[SurfaceFinding] = field(default_factory=list)
    crawl: dict[str, int] | None = None
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SurfaceMapBuilder:
    def __init__(self, root_url: str) -> None:
        self.root_url = _normalized_endpoint(root_url)
        self._nodes: dict[str, SurfaceNode] = {}
        self._edges: dict[tuple[str, str, str], SurfaceEdge] = {}
        self._findings: dict[str, SurfaceFinding] = {}
        self._crawler_used = False
        self._root_id = ""
        self._root_id = self.add_endpoint(self.root_url, kind="origin", discovered_by="quick-triage")

    def add_endpoint(
        self,
        url: str,
        *,
        kind: str = "endpoint",
        method: str | None = None,
        status: int | None = None,
        observed: bool = False,
        depth: int | None = None,
        content_type: str | None = None,
        discovered_by: str,
    ) -> str:
        normalized = _normalized_endpoint(url)
        method_value = method.upper() if isinstance(method, str) and method else None
        node_id = _stable_id("node", method_value or "", normalized)
        existing = self._nodes.get(node_id)
        sources = set(existing.discovered_by if existing else ())
        sources.add(discovered_by)
        self._nodes[node_id] = SurfaceNode(
            id=node_id,
            url=normalized,
            label=_endpoint_label(normalized, method_value),
            kind=existing.kind if existing and existing.kind == "origin" else kind,
            method=method_value or (existing.method if existing else None),
            status=status if status is not None else (existing.status if existing else None),
            observed=observed or (existing.observed if existing else False),
            depth=_minimum_depth(depth, existing.depth if existing else None),
            content_type=content_type or (existing.content_type if existing else None),
            discovered_by=tuple(sorted(sources)),
        )
        return node_id

    @property
    def root_id(self) -> str:
        return self._root_id

    def add_relation(self, source_id: str, target_id: str, relation: str) -> None:
        if source_id not in self._nodes or target_id not in self._nodes:
            raise KeyError("surface edge endpoints must exist before adding a relation")
        edge = SurfaceEdge(source_id, target_id, relation)
        self._edges[(source_id, target_id, relation)] = edge

    def mark_crawled(self) -> None:
        self._crawler_used = True

    def add_nuclei_records(self, document: Any) -> None:
        if not isinstance(document, list):
            return
        for record in document:
            if not isinstance(record, dict):
                continue
            url = _record_url(record)
            if url is None or not _same_origin(self.root_url, url):
                continue
            node_id = self.add_endpoint(
                url,
                method=_record_method(record),
                discovered_by="projectdiscovery.nuclei",
            )
            if node_id != self._root_id:
                self.add_relation(self._root_id, node_id, "observed")
            info = record.get("info") if isinstance(record.get("info"), dict) else {}
            template_id = _string(record.get("template-id") or record.get("template_id"))
            title = _string(info.get("name")) or template_id or "Nuclei match"
            severity = (_string(info.get("severity")) or "unknown").lower()
            if severity not in _SEVERITIES:
                severity = "unknown"
            classification = info.get("classification")
            if not isinstance(classification, dict):
                classification = record.get("classification")
            if not isinstance(classification, dict):
                classification = {}
            score = _score(classification.get("cvss-score", classification.get("cvss_score")))
            cwe_ids = _identifiers(classification, "cwe-id", "cwe_id")
            cve_ids = _identifiers(classification, "cve-id", "cve_id")
            finding_id = _stable_id("finding", node_id, template_id or title)
            self._findings[finding_id] = SurfaceFinding(
                id=finding_id,
                node_id=node_id,
                title=title,
                severity=severity,
                confidence="medium",
                score=score,
                source="projectdiscovery.nuclei",
                template_id=template_id,
                cwe_ids=cwe_ids,
                cve_ids=cve_ids,
                evidence=_evidence(record),
            )

    def build(self) -> SurfaceMap:
        return SurfaceMap(
            root_url=self.root_url,
            nodes=sorted(self._nodes.values(), key=lambda item: (item.url, item.method or "")),
            edges=sorted(
                self._edges.values(),
                key=lambda item: (item.source_id, item.target_id, item.relation),
            ),
            findings=sorted(
                self._findings.values(),
                key=lambda item: (item.node_id, item.severity, item.title),
            ),
            limitations=(
                [
                    "Crawler는 동일 Origin의 GET 탐색만 수행하며 Form을 제출하거나 JavaScript를 실행하지 않습니다.",
                    "Script src와 Form action은 후보 Node로 기록하지만 자동 요청하지 않습니다.",
                    "인증 영역, 사용자 동작 뒤 생성되는 Route와 JavaScript 동적 API 호출은 누락될 수 있습니다.",
                    "Nuclei match는 취약점 확정이 아니라 원본 요청·응답을 검증할 후보입니다.",
                ]
                if self._crawler_used
                else [
                    "현재 맵은 Quick Triage와 실행된 플러그인이 관찰한 URL만 포함합니다.",
                    "링크·Form·JavaScript 경로 전체를 확인하려면 제한형 Crawler를 선택해야 합니다.",
                    "Nuclei match는 취약점 확정이 아니라 원본 요청·응답을 검증할 후보입니다.",
                ]
            ),
        )


def build_surface_map(root_url: str, nuclei_documents: Iterable[Any] = ()) -> SurfaceMap:
    builder = SurfaceMapBuilder(root_url)
    for document in nuclei_documents:
        builder.add_nuclei_records(document)
    return builder.build()


def _normalized_endpoint(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"invalid HTTP(S) surface URL: {value}")
    host = parsed.hostname.lower()
    port = parsed.port
    default_port = (parsed.scheme.lower() == "http" and port == 80) or (
        parsed.scheme.lower() == "https" and port == 443
    )
    authority = host if port is None or default_port else f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), authority, path, parsed.query, ""))


def _same_origin(left: str, right: str) -> bool:
    a = urlsplit(left)
    b = urlsplit(_normalized_endpoint(right))
    return (a.scheme, a.hostname, a.port or _default_port(a.scheme)) == (
        b.scheme,
        b.hostname,
        b.port or _default_port(b.scheme),
    )


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _endpoint_label(url: str, method: str | None) -> str:
    parsed = urlsplit(url)
    label = parsed.path or "/"
    if parsed.query:
        label += "?" + parsed.query
    return f"{method} {label}" if method else label


def _stable_id(prefix: str, *values: str) -> str:
    payload = "\x00".join(values).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(payload).hexdigest()[:16]}"


def _record_url(record: dict[str, Any]) -> str | None:
    for key in ("matched-at", "matched_at", "url", "host"):
        value = _string(record.get(key))
        if value and urlsplit(value).scheme in {"http", "https"}:
            return value
    return None


def _record_method(record: dict[str, Any]) -> str | None:
    return _string(record.get("type")) if record.get("type") in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} else _string(record.get("method"))


def _identifiers(document: dict[str, Any], *keys: str) -> tuple[str, ...]:
    value: Any = None
    for key in keys:
        if key in document:
            value = document[key]
            break
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ()
    return tuple(sorted({item for item in value if isinstance(item, str) and item}))


def _score(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and 0 <= float(value) <= 10:
        return float(value)
    return None


def _evidence(record: dict[str, Any]) -> str | None:
    matcher = _string(record.get("matcher-name") or record.get("matcher_name"))
    extracted = record.get("extracted-results", record.get("extracted_results"))
    parts = []
    if matcher:
        parts.append(f"matcher={matcher}")
    if isinstance(extracted, list):
        safe = [item for item in extracted[:3] if isinstance(item, str)]
        if safe:
            parts.append("extracted=" + ", ".join(safe))
    return "; ".join(parts) or None


def _string(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _minimum_depth(left: int | None, right: int | None) -> int | None:
    values = [value for value in (left, right) if value is not None]
    return min(values) if values else None
