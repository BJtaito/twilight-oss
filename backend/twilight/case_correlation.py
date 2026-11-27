from __future__ import annotations

from collections import defaultdict
import ipaddress
import re
from typing import Any, Mapping
from urllib.parse import urlsplit


SCHEMA_VERSION = "1.0"
MAX_ANALYSES = 200
MAX_INDICATORS_PER_TYPE = 500
MAX_SHARED_INDICATORS = 1_000

_TYPES = ("sha256", "domains", "ips", "files", "registry", "attack_techniques")
_LABELS = {
    "sha256": "SHA-256",
    "domains": "Domain",
    "ips": "Public IP",
    "files": "File",
    "registry": "Registry",
    "attack_techniques": "ATT&CK candidate",
}
_WEIGHTS = {
    "sha256": 100,
    "domains": 35,
    "ips": 30,
    "files": 20,
    "registry": 22,
    "attack_techniques": 5,
}
_DOMAIN_PATTERN = re.compile(
    r"(?=^.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_COMMON_FILE_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\",
    "c:\\windows\\assembly\\",
)
_REGISTRY_ALIASES = {
    "hkey_current_user": "hkcu",
    "hkey_local_machine": "hklm",
    "hkey_classes_root": "hkcr",
    "hkey_users": "hku",
    "hkey_current_config": "hkcc",
}


def build_analysis_indicators(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Extract bounded, source-labelled correlation indicators from one result."""

    accumulator: dict[str, dict[str, set[str]]] = {
        indicator_type: defaultdict(set) for indicator_type in _TYPES
    }
    primary = _primary(document)

    for row in _rows(primary.get("evidence")):
        if str(row.get("id", "")).casefold() == "file.sha256":
            _add(accumulator, "sha256", row.get("value"), "quick-triage")

    target_path = str(primary.get("target_path", ""))
    if "://" in target_path:
        _add_network_value(accumulator, target_path, "target")

    for flow in _rows(document.get("network_evidence")):
        for value in _values(flow.get("domains")):
            _add(accumulator, "domains", value, "network-evidence.domain")
        for field in ("source", "destination"):
            _add_network_value(
                accumulator, flow.get(field), f"network-evidence.{field}"
            )
        for event in _rows(flow.get("related_events")):
            _add_network_value(
                accumulator, event.get("domain"), "network-evidence.event.domain"
            )
            for field in ("source", "destination"):
                _add_network_value(
                    accumulator,
                    event.get(field),
                    f"network-evidence.event.{field}",
                )

    packet = primary.get("packet_analysis")
    if isinstance(packet, Mapping):
        for row in _rows(packet.get("dns_queries")):
            _add(accumulator, "domains", row.get("name"), "packet.dns")
        for row in _rows(packet.get("http_observations")):
            _add_network_value(accumulator, row.get("host"), "packet.http")
        for row in _rows(packet.get("tls_observations")):
            _add_network_value(
                accumulator, row.get("server_name"), "packet.tls-sni"
            )
        for row in _rows(packet.get("flows")):
            for field in ("source", "destination"):
                _add_network_value(
                    accumulator, row.get(field), f"packet.flow.{field}"
                )

    dynamic = primary.get("dynamic_analysis")
    if isinstance(dynamic, Mapping):
        for event in _rows(dynamic.get("events")):
            _add_dynamic_target(
                accumulator,
                str(event.get("category", "")),
                event.get("target"),
                f"dynamic-event.{event.get('source', 'unknown')}",
            )
        behavior = dynamic.get("behavior_analysis")
        if isinstance(behavior, Mapping):
            for finding in _rows(behavior.get("findings")):
                _add(
                    accumulator,
                    "attack_techniques",
                    finding.get("technique_id"),
                    "dynamic-finding",
                )
                _add_dynamic_target(
                    accumulator,
                    str(finding.get("rule_id", "")),
                    finding.get("target"),
                    "dynamic-finding",
                )
            chain = behavior.get("attack_chain")
            if isinstance(chain, Mapping):
                for step in _rows(chain.get("steps")):
                    _add(
                        accumulator,
                        "attack_techniques",
                        step.get("technique_id"),
                        "attack-chain",
                    )
                    _add_dynamic_target(
                        accumulator,
                        str(step.get("category", step.get("title", ""))),
                        step.get("target"),
                        "attack-chain",
                    )

    return _finish(accumulator)


def build_case_correlation(document: Mapping[str, Any]) -> dict[str, Any]:
    """Build deterministic evidence links without changing the case document."""

    raw_analyses = document.get("analyses")
    if not isinstance(raw_analyses, list):
        raise ValueError("invalid investigation case document")
    snapshots = [row for row in raw_analyses if isinstance(row, Mapping)][:MAX_ANALYSES]
    indicator_maps: list[dict[str, dict[str, tuple[str, ...]]]] = []
    nodes: list[dict[str, Any]] = []
    occurrence_map: dict[tuple[str, str], list[int]] = defaultdict(list)

    for index, snapshot in enumerate(snapshots):
        analysis_id = _text(snapshot.get("analysis_id"), f"analysis-{index + 1}")
        indicators = _snapshot_indicators(snapshot)
        indicator_maps.append(indicators)
        for indicator_type, values in indicators.items():
            for value in values:
                occurrence_map[(indicator_type, value)].append(index)
        target = snapshot.get("target")
        target = target if isinstance(target, Mapping) else {}
        nodes.append(
            {
                "analysis_id": analysis_id,
                "sequence": index + 1,
                "target_name": _text(target.get("name")),
                "target_path": _text(target.get("path")),
                "target_sha256": _normalize("sha256", target.get("sha256")) or "",
                "indicator_count": sum(len(values) for values in indicators.values()),
            }
        )

    edges: list[dict[str, Any]] = []
    for left in range(len(snapshots)):
        for right in range(left + 1, len(snapshots)):
            shared: list[dict[str, Any]] = []
            material_count = 0
            score = 0
            for indicator_type in _TYPES:
                common = sorted(
                    set(indicator_maps[left][indicator_type])
                    & set(indicator_maps[right][indicator_type])
                )
                if not common:
                    continue
                if indicator_type != "attack_techniques":
                    material_count += len(common)
                for value in common:
                    weight = _effective_weight(
                        indicator_type,
                        len(occurrence_map[(indicator_type, value)]),
                        len(snapshots),
                    )
                    score += weight
                    shared.append(
                        {
                            "type": indicator_type,
                            "type_label": _LABELS[indicator_type],
                            "value": value,
                            "weight": weight,
                            "sources": {
                                nodes[left]["analysis_id"]: list(
                                    indicator_maps[left][indicator_type][value]
                                ),
                                nodes[right]["analysis_id"]: list(
                                    indicator_maps[right][indicator_type][value]
                                ),
                            },
                        }
                    )
            if not material_count:
                continue
            score = min(score, 100)
            if score < 15:
                continue
            shared.sort(key=lambda row: (-row["weight"], row["type"], row["value"]))
            strength = "strong" if score >= 70 else "moderate" if score >= 35 else "weak"
            source_id = nodes[left]["analysis_id"]
            target_id = nodes[right]["analysis_id"]
            edges.append(
                {
                    "id": f"link-{left + 1:03d}-{right + 1:03d}",
                    "source_analysis_id": source_id,
                    "target_analysis_id": target_id,
                    "score": score,
                    "strength": strength,
                    "shared_count": len(shared),
                    "material_shared_count": material_count,
                    "shared_indicators": shared,
                    "reason": _edge_reason(shared),
                    "malicious_confirmed": False,
                }
            )

    edges.sort(
        key=lambda row: (
            -row["score"],
            row["source_analysis_id"],
            row["target_analysis_id"],
        )
    )
    shared_rows = _shared_indicator_rows(occurrence_map, indicator_maps, nodes)
    clusters = _clusters(nodes, edges)
    strong_count = sum(row["strength"] == "strong" for row in edges)
    moderate_count = sum(row["strength"] == "moderate" for row in edges)
    limitations = [
        "연결 점수는 조사 우선순위이며 동일 행위자, 악성 파일 또는 침해를 확정하지 않습니다.",
        "ATT&CK 후보 일치만으로는 분석 사이 연결을 만들지 않습니다.",
        "localhost, 비공개·루프백 IP와 일반 Windows 시스템 경로는 상관 근거에서 제외합니다.",
        "수집기·실행 경로·시간대가 다르면 같은 활동도 관찰되지 않거나 다른 값으로 보일 수 있습니다.",
    ]
    if len(raw_analyses) > MAX_ANALYSES:
        limitations.append(
            f"처리량을 제한하기 위해 사건 저장 순서의 처음 {MAX_ANALYSES}개 분석만 평가했습니다."
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "model": "case-evidence-correlation",
        "summary": (
            f"분석 {len(nodes)}건에서 근거가 있는 연결 {len(edges)}건을 찾았습니다. "
            f"강한 연결 {strong_count}건, 중간 연결 {moderate_count}건입니다."
        ),
        "counts": {
            "analyses": len(nodes),
            "links": len(edges),
            "strong_links": strong_count,
            "moderate_links": moderate_count,
            "weak_links": len(edges) - strong_count - moderate_count,
            "shared_indicators": len(shared_rows),
            "clusters": len(clusters),
        },
        "nodes": nodes,
        "edges": edges,
        "shared_indicators": shared_rows,
        "clusters": clusters,
        "limitations": limitations,
    }


def snapshot_indicator_map(
    snapshot: Mapping[str, Any],
) -> dict[str, dict[str, tuple[str, ...]]]:
    """Return the normalized indicator/source map used by case correlation."""

    return _snapshot_indicators(snapshot)


def _snapshot_indicators(
    snapshot: Mapping[str, Any],
) -> dict[str, dict[str, tuple[str, ...]]]:
    accumulator: dict[str, dict[str, set[str]]] = {
        indicator_type: defaultdict(set) for indicator_type in _TYPES
    }
    raw = snapshot.get("indicators")
    if isinstance(raw, Mapping):
        for indicator_type in _TYPES:
            for row in _rows_or_values(raw.get(indicator_type)):
                if isinstance(row, Mapping):
                    value = row.get("value")
                    sources = _values(row.get("sources")) or ["case-snapshot"]
                else:
                    value = row
                    sources = ["case-snapshot"]
                for source in sources:
                    _add(accumulator, indicator_type, value, str(source))

    target = snapshot.get("target")
    if isinstance(target, Mapping):
        _add(accumulator, "sha256", target.get("sha256"), "case-target")
        _add_network_value(accumulator, target.get("path"), "case-target")
    for flow in _rows(snapshot.get("network_evidence")):
        for value in _values(flow.get("domains")):
            _add(accumulator, "domains", value, "legacy-network-evidence")
        for field in ("source", "destination"):
            _add_network_value(
                accumulator, flow.get(field), f"legacy-network-evidence.{field}"
            )
    finished = _finish(accumulator)
    return {
        indicator_type: {
            row["value"]: tuple(row["sources"]) for row in finished[indicator_type]
        }
        for indicator_type in _TYPES
    }


def _shared_indicator_rows(
    occurrences: Mapping[tuple[str, str], list[int]],
    maps: list[dict[str, dict[str, tuple[str, ...]]]],
    nodes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for (indicator_type, value), indices in occurrences.items():
        unique_indices = sorted(set(indices))
        if len(unique_indices) < 2:
            continue
        analysis_ids = [nodes[index]["analysis_id"] for index in unique_indices]
        sources = sorted(
            {
                source
                for index in unique_indices
                for source in maps[index][indicator_type].get(value, ())
            }
        )
        rows.append(
            {
                "type": indicator_type,
                "type_label": _LABELS[indicator_type],
                "value": value,
                "analysis_count": len(unique_indices),
                "analysis_ids": analysis_ids,
                "weight": _effective_weight(
                    indicator_type, len(unique_indices), len(nodes)
                ),
                "sources": sources,
                "standalone_link_allowed": indicator_type != "attack_techniques",
            }
        )
    rows.sort(
        key=lambda row: (-row["weight"], -row["analysis_count"], row["type"], row["value"])
    )
    return rows[:MAX_SHARED_INDICATORS]


def _clusters(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        left = edge["source_analysis_id"]
        right = edge["target_analysis_id"]
        adjacency[left].add(right)
        adjacency[right].add(left)
    seen: set[str] = set()
    clusters: list[dict[str, Any]] = []
    for node in nodes:
        start = node["analysis_id"]
        if start in seen or not adjacency.get(start):
            continue
        pending = [start]
        members: list[str] = []
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            members.append(current)
            pending.extend(sorted(adjacency[current] - seen, reverse=True))
        member_set = set(members)
        cluster_edges = [
            row
            for row in edges
            if row["source_analysis_id"] in member_set
            and row["target_analysis_id"] in member_set
        ]
        clusters.append(
            {
                "id": f"cluster-{len(clusters) + 1:03d}",
                "analysis_ids": sorted(members),
                "analysis_count": len(members),
                "link_count": len(cluster_edges),
                "max_score": max(row["score"] for row in cluster_edges),
            }
        )
    clusters.sort(key=lambda row: (-row["analysis_count"], -row["max_score"], row["id"]))
    return clusters


def _edge_reason(shared: list[dict[str, Any]]) -> str:
    preview = [
        f"{row['type_label']} {row['value']}"
        for row in shared
        if row["type"] != "attack_techniques"
    ][:3]
    technique_count = sum(row["type"] == "attack_techniques" for row in shared)
    reason = "; ".join(preview)
    if technique_count:
        reason += ("; " if reason else "") + f"ATT&CK 보조 근거 {technique_count}개"
    return reason


def _effective_weight(
    indicator_type: str, occurrence_count: int, analysis_count: int
) -> int:
    weight = _WEIGHTS[indicator_type]
    if (
        indicator_type not in {"sha256", "attack_techniques"}
        and analysis_count >= 4
        and occurrence_count / analysis_count >= 0.75
    ):
        return max(1, round(weight * 0.6))
    return weight


def _add_dynamic_target(
    accumulator: dict[str, dict[str, set[str]]],
    category: str,
    value: object,
    source: str,
) -> None:
    folded = category.casefold()
    text = str(value or "")
    if "registry" in folded or text.casefold().startswith(("hkcu", "hklm", "hkey_")):
        _add(accumulator, "registry", value, source)
    elif "file" in folded or _looks_like_windows_path(text):
        _add(accumulator, "files", value, source)
    elif any(token in folded for token in ("dns", "network", "connect", "socket")):
        _add_network_value(accumulator, value, source)


def _add_network_value(
    accumulator: dict[str, dict[str, set[str]]], value: object, source: str
) -> None:
    text = str(value or "").strip()
    if not text:
        return
    candidate = text
    try:
        parsed = urlsplit(text if "://" in text else "//" + text)
        if parsed.hostname:
            candidate = parsed.hostname
    except ValueError:
        pass
    try:
        address = ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        address = None
    if address is not None:
        if address.is_global:
            _add(accumulator, "ips", address.compressed, source)
        return
    normalized_ip = _normalize("ips", candidate)
    if normalized_ip:
        _add(accumulator, "ips", normalized_ip, source)
        return
    _add(accumulator, "domains", candidate, source)


def _add(
    accumulator: dict[str, dict[str, set[str]]],
    indicator_type: str,
    value: object,
    source: str,
) -> None:
    normalized = _normalize(indicator_type, value)
    if not normalized:
        return
    if len(accumulator[indicator_type]) >= MAX_INDICATORS_PER_TYPE:
        return
    accumulator[indicator_type][normalized].add(source or "unknown")


def _finish(
    accumulator: dict[str, dict[str, set[str]]]
) -> dict[str, list[dict[str, Any]]]:
    return {
        indicator_type: [
            {"value": value, "sources": sorted(sources)}
            for value, sources in sorted(accumulator[indicator_type].items())
        ]
        for indicator_type in _TYPES
    }


def _normalize(indicator_type: str, value: object) -> str | None:
    text = str(value or "").strip().strip("\"'")
    if not text:
        return None
    folded = text.casefold()
    if indicator_type == "sha256":
        return folded if _SHA256_PATTERN.fullmatch(folded) else None
    if indicator_type == "domains":
        folded = folded.rstrip(".")
        if folded == "localhost" or folded.endswith((".localhost", ".local", ".lan", ".home")):
            return None
        return folded if _DOMAIN_PATTERN.fullmatch(folded) else None
    if indicator_type == "ips":
        try:
            address = ipaddress.ip_address(folded.strip("[]"))
        except ValueError:
            return None
        return address.compressed if address.is_global else None
    if indicator_type == "files":
        normalized = folded.replace("/", "\\")
        while "\\\\" in normalized:
            normalized = normalized.replace("\\\\", "\\")
        if not _looks_like_windows_path(normalized):
            return None
        if normalized.startswith(_COMMON_FILE_PREFIXES):
            return None
        return normalized
    if indicator_type == "registry":
        normalized = folded.replace("/", "\\")
        head, separator, tail = normalized.partition("\\")
        head = _REGISTRY_ALIASES.get(head, head)
        normalized = head + (separator + tail if separator else "")
        if head not in {"hkcu", "hklm", "hkcr", "hku", "hkcc"}:
            return None
        return normalized if normalized.count("\\") >= 2 else None
    if indicator_type == "attack_techniques":
        return text.upper() if _TECHNIQUE_PATTERN.fullmatch(text) else None
    return None


def _looks_like_windows_path(value: str) -> bool:
    return bool(re.match(r"^[a-zA-Z]:[\\/]", value.strip()))


def _primary(document: Mapping[str, Any]) -> Mapping[str, Any]:
    value = document.get("primary")
    return value if isinstance(value, Mapping) else document


def _rows(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [row for row in value if isinstance(row, Mapping)]


def _rows_or_values(value: object) -> list[object]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _values(value: object) -> list[object]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _text(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default
