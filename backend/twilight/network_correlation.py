from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import ipaddress
from typing import Any, Iterable


@dataclass(frozen=True, slots=True)
class CorrelatedNetworkEvent:
    timestamp: float | None
    source_tool: str
    event_type: str
    source: str
    source_port: int | None
    destination: str
    destination_port: int | None
    domain: str
    alert: str
    alert_severity: int | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class CorrelatedNetworkEvidence:
    flow_key: str
    first_seen: float | None
    last_seen: float | None
    protocol: str
    source: str
    source_port: int | None
    destination: str
    destination_port: int | None
    domains: tuple[str, ...]
    event_types: tuple[str, ...]
    sources: tuple[str, ...]
    alerts: tuple[str, ...]
    conflicts: tuple[str, ...]
    confidence: str
    risk_score: int
    risk_level: str
    risk_reasons: tuple[str, ...]
    related_events: tuple[CorrelatedNetworkEvent, ...]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("domains", "event_types", "sources", "alerts", "conflicts", "risk_reasons"):
            data[key] = list(data[key])
        data["related_events"] = [item.to_dict() for item in self.related_events]
        return data


def correlate_network_outputs(
    outputs: Iterable[tuple[str, Any]], *, time_tolerance_seconds: float = 2.0
) -> tuple[CorrelatedNetworkEvidence, ...]:
    """Normalize and correlate TShark, Zeek and Suricata network records.

    Flow direction is canonicalized, while the first observed direction is retained
    for display. Records without a usable 5-tuple are intentionally excluded.
    """
    if not 0 <= time_tolerance_seconds <= 60:
        raise ValueError("time_tolerance_seconds is out of range")
    events: list[dict[str, Any]] = []
    for parser_id, document in outputs:
        if parser_id == "tshark":
            events.extend(_tshark_events(document))
        elif parser_id == "zeek":
            events.extend(_zeek_events(document))
        elif parser_id == "suricata":
            events.extend(_suricata_events(document))

    groups: dict[tuple[Any, ...], list[list[dict[str, Any]]]] = {}
    for event in events:
        key = _canonical_flow(event)
        buckets = groups.setdefault(key, [])
        timestamp = event["timestamp"]
        bucket = next(
            (item for item in buckets if _within_time(item, timestamp, time_tolerance_seconds)),
            None,
        )
        if bucket is None:
            bucket = []
            buckets.append(bucket)
        bucket.append(event)

    correlated: list[CorrelatedNetworkEvidence] = []
    for key, buckets in groups.items():
        for bucket in buckets:
            correlated.append(_build_evidence(key, bucket))
    return tuple(sorted(correlated, key=lambda item: (-item.risk_score, item.first_seen is None, item.first_seen or 0, item.flow_key)))


def _build_evidence(key: tuple[Any, ...], events: list[dict[str, Any]]) -> CorrelatedNetworkEvidence:
    first = events[0]
    timestamps = [item["timestamp"] for item in events if item["timestamp"] is not None]
    domains_by_type: dict[str, set[str]] = {}
    domains_by_source: dict[str, set[str]] = {}
    for item in events:
        if item["domain"]:
            domain = item["domain"].lower().rstrip(".")
            domains_by_type.setdefault(item["event_type"], set()).add(domain)
            domains_by_source.setdefault(item["source_tool"], set()).add(domain)
    domains = sorted(set().union(*domains_by_type.values()) if domains_by_type else set())
    conflicts: list[str] = []
    named_sets = [values for values in domains_by_source.values() if values]
    if len(named_sets) > 1 and not set.intersection(*named_sets):
        conflicts.append("DNS/HTTP/TLS domain values do not agree")
    sources = sorted({item["source_tool"] for item in events})
    confidence = "high" if len(sources) >= 3 else "medium" if len(sources) == 2 else "low"
    risk_score, risk_level, risk_reasons = _score_risk(events, domains, conflicts)
    related_events = tuple(
        CorrelatedNetworkEvent(
            timestamp=item["timestamp"], source_tool=item["source_tool"],
            event_type=item["event_type"], source=item["source"],
            source_port=item["source_port"], destination=item["destination"],
            destination_port=item["destination_port"], domain=item["domain"],
            alert=item["alert"], alert_severity=item["alert_severity"],
        )
        for item in sorted(
            events,
            key=lambda item: (
                item["timestamp"] is None, item["timestamp"] or 0,
                item["source_tool"], item["event_type"],
            ),
        )
    )
    return CorrelatedNetworkEvidence(
        flow_key="|".join("-" if value is None else str(value) for value in key),
        first_seen=min(timestamps) if timestamps else None,
        last_seen=max(timestamps) if timestamps else None,
        protocol=first["protocol"], source=first["source"], source_port=first["source_port"],
        destination=first["destination"], destination_port=first["destination_port"],
        domains=tuple(domains), event_types=tuple(sorted({item["event_type"] for item in events})),
        sources=tuple(sources), alerts=tuple(sorted({item["alert"] for item in events if item["alert"]})),
        conflicts=tuple(conflicts), confidence=confidence,
        risk_score=risk_score, risk_level=risk_level, risk_reasons=risk_reasons,
        related_events=related_events,
    )


def _score_risk(
    events: list[dict[str, Any]], domains: list[str], conflicts: list[str]
) -> tuple[int, str, tuple[str, ...]]:
    """Prioritize review without treating a tool alert as proof of compromise."""
    score = 0
    reasons: list[str] = []
    alert_events = [item for item in events if item["alert"]]
    if alert_events:
        severities = [item["alert_severity"] for item in alert_events if item["alert_severity"]]
        severity = min(severities) if severities else None
        alert_points = {1: 40, 2: 30, 3: 20}.get(severity, 15)
        score += alert_points
        label = f"severity {severity}" if severity is not None else "severity unavailable"
        reasons.append(f"Rule/notice alert candidate ({label}): +{alert_points}")
        if len(alert_events) > 1:
            extra = min(10, (len(alert_events) - 1) * 5)
            score += extra
            reasons.append(f"Multiple alert candidates ({len(alert_events)}): +{extra}")
    if conflicts:
        points = min(20, len(conflicts) * 12)
        score += points
        reasons.append(f"Conflicting tool observations ({len(conflicts)}): +{points}")
    event_types = {item["event_type"] for item in events}
    destination_ports = {item["destination_port"] for item in events if item["destination_port"]}
    if event_types.intersection({"tls", "ssl"}) and destination_ports and not destination_ports.intersection({443, 8443}):
        score += 8
        reasons.append("TLS observed on a non-standard destination port: +8")
    if "http" in event_types and destination_ports and not destination_ports.intersection({80, 8080, 8000, 8888}):
        score += 6
        reasons.append("HTTP observed on a non-standard destination port: +6")
    if any(_is_ip_literal(domain) for domain in domains):
        score += 8
        reasons.append("Host/SNI value is an IP literal: +8")
    score = min(100, score)
    level = "high" if score >= 60 else "medium" if score >= 30 else "low" if score else "informational"
    return score, level, tuple(reasons)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _within_time(events: list[dict[str, Any]], timestamp: float | None, tolerance: float) -> bool:
    known = [item["timestamp"] for item in events if item["timestamp"] is not None]
    return timestamp is None or not known or abs(timestamp - known[-1]) <= tolerance


def _canonical_flow(event: dict[str, Any]) -> tuple[Any, ...]:
    left = (event["source"], event["source_port"] or -1)
    right = (event["destination"], event["destination_port"] or -1)
    endpoints = sorted((left, right))
    return (event["protocol"], *endpoints[0], *endpoints[1])


def _event(tool: str, row: dict[str, Any], event_type: str, domain: Any = None,
           alert: Any = None, alert_severity: Any = None) -> dict[str, Any] | None:
    source = row.get("src_ip") or row.get("id.orig_h")
    destination = row.get("dest_ip") or row.get("id.resp_h")
    if not source or not destination:
        return None
    protocol = str(row.get("proto") or row.get("ip_proto") or "tcp").lower()
    return {"source_tool": tool, "timestamp": _timestamp(row.get("timestamp", row.get("ts"))),
            "protocol": protocol, "source": str(source), "source_port": _port(row.get("src_port", row.get("id.orig_p"))),
            "destination": str(destination), "destination_port": _port(row.get("dest_port", row.get("id.resp_p"))),
            "event_type": event_type, "domain": str(domain) if domain else "", "alert": str(alert) if alert else "",
            "alert_severity": _port(alert_severity)}


def _tshark_events(document: Any) -> list[dict[str, Any]]:
    result = []
    if not isinstance(document, list): return result
    for packet in document:
        layers = packet.get("_source", {}).get("layers", {}) if isinstance(packet, dict) else {}
        if not isinstance(layers, dict): continue
        flat = _flatten(layers)
        row = {"timestamp": flat.get("frame.time_epoch"), "src_ip": flat.get("ip.src") or flat.get("ipv6.src"),
               "dest_ip": flat.get("ip.dst") or flat.get("ipv6.dst"), "src_port": flat.get("tcp.srcport") or flat.get("udp.srcport"),
               "dest_port": flat.get("tcp.dstport") or flat.get("udp.dstport"), "proto": "udp" if flat.get("udp.srcport") else "tcp"}
        domain = flat.get("dns.qry.name") or flat.get("http.host") or flat.get("tls.handshake.extensions_server_name")
        kind = "dns" if flat.get("dns.qry.name") else "http" if flat.get("http.host") else "tls" if flat.get("tls.handshake.extensions_server_name") else "flow"
        item = _event("tshark", row, kind, domain)
        if item: result.append(item)
    return result


def _zeek_events(document: Any) -> list[dict[str, Any]]:
    result = []
    if not isinstance(document, dict): return result
    for name, domain_key in (("conn", None), ("dns", "query"), ("http", "host"), ("ssl", "server_name"), ("notice", None)):
        for row in document.get(name, []):
            if isinstance(row, dict):
                item = _event("zeek", row, name, row.get(domain_key) if domain_key else None, row.get("note") if name == "notice" else None)
                if item: result.append(item)
    return result


def _suricata_events(document: Any) -> list[dict[str, Any]]:
    result = []
    if not isinstance(document, list): return result
    for row in document:
        if not isinstance(row, dict): continue
        kind = str(row.get("event_type") or "flow")
        payload = row.get(kind) if isinstance(row.get(kind), dict) else {}
        domain = payload.get("rrname") or payload.get("query") or payload.get("hostname") or payload.get("sni")
        if not domain and kind == "alert":
            for related_kind in ("dns", "http", "tls"):
                related = row.get(related_kind)
                if isinstance(related, dict):
                    domain = related.get("rrname") or related.get("query") or related.get("hostname") or related.get("sni")
                    if domain:
                        break
        alert = payload.get("signature") if kind == "alert" else None
        item = _event("suricata", row, kind, domain, alert, payload.get("severity"))
        if item: result.append(item)
    return result


def _flatten(value: Any) -> dict[str, Any]:
    result: dict[str, Any] = {}
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if isinstance(child, (dict, list)): pending.append(child)
                elif key not in result: result[key] = child
        elif isinstance(item, list): pending.extend(item)
    return result


def _port(value: Any) -> int | None:
    try: return int(value)
    except (TypeError, ValueError): return None


def _timestamp(value: Any) -> float | None:
    try: return float(value)
    except (TypeError, ValueError):
        if not isinstance(value, str): return None
        try: return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError: return None
