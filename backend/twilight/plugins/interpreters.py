from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PluginInterpretation:
    summary: str
    facts: tuple[str, ...]
    cautions: tuple[str, ...]
    next_actions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def interpret_plugin_output(
    parser_id: str,
    document: Any,
) -> PluginInterpretation:
    if parser_id == "capa":
        return _interpret_capa(document)
    if parser_id == "diec":
        return _interpret_diec(document)
    if parser_id == "floss":
        return _interpret_floss(document)
    if parser_id == "nuclei":
        return _interpret_nuclei(document)
    if parser_id == "tshark":
        return _interpret_tshark(document)
    if parser_id == "zeek":
        return _interpret_zeek(document)
    if parser_id == "suricata":
        return _interpret_suricata(document)
    raise ValueError(f"unknown result parser: {parser_id}")


def _interpret_diec(document: Any) -> PluginInterpretation:
    if not isinstance(document, dict):
        return _invalid_document("DiE", "최상위 JSON이 Object가 아닙니다.")
    if not isinstance(document.get("detects"), list) and "type" not in document:
        return _invalid_document("DiE", "서명 분석 결과를 찾지 못했습니다.")

    formats: set[str] = set()
    entries: set[str] = set()
    pending = [document]
    budget = 256
    while pending and budget:
        node = pending.pop()
        budget -= 1
        if not isinstance(node, dict):
            continue
        if format_name := _diec_text(node.get("filetype")):
            formats.add(format_name)
        kind, name, version = (_diec_text(node.get(key)) for key in ("type", "name", "version"))
        if name:
            entries.add(" · ".join(value for value in (kind, name, version) if value))
        for key in ("values", "detects"):
            children = node.get(key)
            if isinstance(children, list):
                pending.extend(reversed(children[:max(0, budget - len(pending))]))

    facts = ([f"파일 형식: {', '.join(sorted(formats)[:8])}"] if formats else [])
    facts.extend(sorted(entries)[:24])
    return PluginInterpretation(
        summary="Detect It Easy 정적 파일 식별",
        facts=tuple(facts) or ("표시할 식별 단서가 없습니다.",),
        cautions=("서명 일치는 파일의 실제 동작이나 악성 여부를 확정하지 않습니다.",),
        next_actions=(),
    )


def _diec_text(value: object) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in value[:180]).strip() if isinstance(value, str) else ""


def _interpret_capa(document: Any) -> PluginInterpretation:
    if not isinstance(document, dict):
        return _invalid_document("capa", "최상위 JSON이 Object가 아닙니다.")
    rules = document.get("rules")
    if not isinstance(rules, dict):
        return _invalid_document("capa", "rules Object를 찾지 못했습니다.")

    namespaces: Counter[str] = Counter()
    attack_entries: set[str] = set()
    capability_names: list[str] = []
    for rule_name, rule_value in rules.items():
        if not isinstance(rule_name, str) or not isinstance(rule_value, dict):
            continue
        capability_names.append(rule_name)
        metadata = rule_value.get("meta")
        if not isinstance(metadata, dict):
            continue
        namespace = metadata.get("namespace")
        if isinstance(namespace, str) and namespace:
            namespaces[namespace.split("/", 1)[0]] += 1
        attack = metadata.get("attack", metadata.get("att&ck"))
        if isinstance(attack, list):
            for item in attack:
                normalized = _label_value(item)
                if normalized:
                    attack_entries.add(normalized)

    capability_names.sort()
    top_namespaces = ", ".join(
        f"{name} {count}개" for name, count in namespaces.most_common(5)
    )
    facts = [f"capa 규칙과 일치한 capability가 {len(capability_names)}개입니다."]
    if top_namespaces:
        facts.append(f"주요 namespace 분포: {top_namespaces}.")
    if attack_entries:
        facts.append(f"연결된 MITRE ATT&CK 항목은 {len(attack_entries)}개입니다.")
    if capability_names:
        facts.append(f"규칙 예시: {', '.join(capability_names[:8])}.")

    return PluginInterpretation(
        summary=f"capa가 정적 특징을 기반으로 {len(capability_names)}개의 capability를 식별했습니다.",
        facts=tuple(facts),
        cautions=(
            "규칙 일치는 코드에 해당 기능의 특징이 있다는 뜻이며 실제 실행이나 악성 의도를 단독으로 증명하지 않습니다.",
            "패킹·난독화된 파일은 정적 capability가 누락되거나 오해될 수 있습니다.",
        ),
        next_actions=(
            "중요 capability의 match 위치를 디컴파일러에서 직접 확인합니다.",
            "패킹 경고가 있다면 격리 환경에서 Unpacking 또는 동적 capa 결과를 비교합니다.",
        ),
    )


def _interpret_floss(document: Any) -> PluginInterpretation:
    if not isinstance(document, dict):
        return _invalid_document("FLOSS", "최상위 JSON이 Object가 아닙니다.")
    strings = document.get("strings")
    if not isinstance(strings, dict):
        return _invalid_document("FLOSS", "strings Object를 찾지 못했습니다.")

    categories = (
        ("static_strings", "일반 정적 문자열"),
        ("language_strings", "언어별 문자열"),
        ("stack_strings", "Stack 문자열"),
        ("tight_strings", "Tight 문자열"),
        ("decoded_strings", "복호화 문자열"),
    )
    counts: list[tuple[str, int]] = []
    total = 0
    for key, label in categories:
        values = strings.get(key)
        count = len(values) if isinstance(values, list) else 0
        counts.append((label, count))
        total += count

    obfuscated_count = sum(count for _, count in counts[2:])
    facts = [f"{label}: {count}개" for label, count in counts]
    facts.append(f"전체 문자열 Record: {total}개")
    if obfuscated_count:
        facts.append(f"Stack·Tight·복호화 문자열 합계: {obfuscated_count}개")

    return PluginInterpretation(
        summary=f"FLOSS가 {total}개의 문자열 Record를 분류했으며 그중 난독화 관련 유형은 {obfuscated_count}개입니다.",
        facts=tuple(facts),
        cautions=(
            "추출된 문자열은 실행 경로에서 실제 사용되지 않는 데이터나 라이브러리 문자열을 포함할 수 있습니다.",
            "복호화 문자열의 존재만으로 악성 동작을 확정할 수 없습니다.",
        ),
        next_actions=(
            "URL·도메인·파일 경로·명령어 후보를 Import와 호출 함수에 교차 연결합니다.",
            "Stack·Tight·복호화 문자열의 함수 주소를 디컴파일러에서 확인합니다.",
        ),
    )


def _interpret_nuclei(document: Any) -> PluginInterpretation:
    if not isinstance(document, list):
        return _invalid_document("Nuclei", "최상위 JSONL Record 목록을 찾지 못했습니다.")

    severity_order = ("critical", "high", "medium", "low", "info", "unknown")
    severities: Counter[str] = Counter()
    template_ids: set[str] = set()
    cve_ids: set[str] = set()
    examples: list[str] = []
    valid_records = 0
    for item in document:
        if not isinstance(item, dict):
            continue
        valid_records += 1
        template_id = item.get("template-id") or item.get("template_id")
        if isinstance(template_id, str) and template_id:
            template_ids.add(template_id)
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        severity = info.get("severity")
        normalized_severity = severity.lower() if isinstance(severity, str) else "unknown"
        if normalized_severity not in severity_order:
            normalized_severity = "unknown"
        severities[normalized_severity] += 1
        name = info.get("name")
        if isinstance(name, str) and name and name not in examples:
            examples.append(name)
        classification = info.get("classification")
        if not isinstance(classification, dict):
            classification = item.get("classification")
        if isinstance(classification, dict):
            values = classification.get("cve-id", classification.get("cve_id", []))
            if isinstance(values, str):
                values = [values]
            if isinstance(values, list):
                cve_ids.update(value for value in values if isinstance(value, str) and value)

    distribution = ", ".join(
        f"{name} {severities[name]}개" for name in severity_order if severities[name]
    )
    facts = [f"Nuclei JSONL Template match Record: {valid_records}개"]
    facts.append(f"고유 Template ID: {len(template_ids)}개")
    if distribution:
        facts.append(f"Severity 분포: {distribution}.")
    if cve_ids:
        facts.append(f"연결된 CVE ID: {', '.join(sorted(cve_ids)[:10])}.")
    if examples:
        facts.append(f"Match 예시: {', '.join(examples[:8])}.")

    if valid_records:
        summary = (
            f"Nuclei가 {len(template_ids)}개 Template에서 {valid_records}개의 Match를 보고했습니다. "
            "이는 취약점 확정이 아니라 검증할 후보입니다."
        )
    else:
        summary = "Nuclei Template match가 없었지만 현재 Template과 실행 범위에서 미탐지됐다는 의미입니다."
    return PluginInterpretation(
        summary=summary,
        facts=tuple(facts),
        cautions=(
            "Template match는 오탐일 수 있으므로 요청·응답 근거와 제품 버전을 수동 검증해야 합니다.",
            "기본 Adapter는 OAST, Headless, Code, Fuzz Template을 사용하지 않고 속도와 동시성을 제한합니다.",
            "Match가 없더라도 인증 영역·Business Logic·새 취약점의 안전을 보장하지 않습니다.",
        ),
        next_actions=(
            "높은 Severity부터 원본 stdout.log의 matched-at, matcher와 증거를 확인합니다.",
            "승인된 범위 안에서 재현 가능한 항목만 별도 Finding으로 확정합니다.",
        ),
    )


def _interpret_tshark(document: Any) -> PluginInterpretation:
    if not isinstance(document, list):
        return _invalid_document("TShark", "최상위 JSON Packet 목록을 찾지 못했습니다.")

    protocols: Counter[str] = Counter()
    endpoints: Counter[str] = Counter()
    dns_names: set[str] = set()
    http_hosts: set[str] = set()
    http_methods: Counter[str] = Counter()
    tls_sni: set[str] = set()
    valid_packets = 0
    for packet in document:
        if not isinstance(packet, dict):
            continue
        source = packet.get("_source")
        layers = source.get("layers") if isinstance(source, dict) else None
        if not isinstance(layers, dict):
            continue
        valid_packets += 1
        for value in _tshark_field_values(layers, "frame.protocols"):
            protocols.update(item for item in value.split(":") if item)
        for key in ("ip.src", "ip.dst", "ipv6.src", "ipv6.dst"):
            endpoints.update(_tshark_field_values(layers, key))
        dns_names.update(_tshark_field_values(layers, "dns.qry.name"))
        http_hosts.update(_tshark_field_values(layers, "http.host"))
        http_methods.update(_tshark_field_values(layers, "http.request.method"))
        tls_sni.update(_tshark_field_values(layers, "tls.handshake.extensions_server_name"))

    facts = [f"해석한 Packet: {valid_packets}개"]
    if protocols:
        facts.append("주요 Protocol: " + ", ".join(
            f"{name} {count}개" for name, count in protocols.most_common(10)
        ) + ".")
    if endpoints:
        facts.append(f"관찰된 IP Endpoint: {len(endpoints)}개.")
    if dns_names:
        facts.append(f"DNS 질의 이름: {', '.join(sorted(dns_names)[:10])}.")
    if http_hosts or http_methods:
        methods = ", ".join(f"{name} {count}개" for name, count in http_methods.most_common())
        hosts = ", ".join(sorted(http_hosts)[:10])
        facts.append(f"HTTP 요청: Method [{methods or '-'}], Host [{hosts or '-'}].")
    if tls_sni:
        facts.append(f"TLS SNI: {', '.join(sorted(tls_sni)[:10])}.")

    return PluginInterpretation(
        summary=(f"TShark가 오프라인 캡처에서 {valid_packets}개 Packet과 "
                 f"{len(protocols)}개 Protocol 계층을 해석했습니다."),
        facts=tuple(facts),
        cautions=(
            "출력은 최대 10,000개 Packet으로 제한되므로 더 큰 캡처는 일부만 요약됩니다.",
            "암호화된 Payload와 누락된 Packet은 복호화하거나 복원하지 않으며 관찰된 Metadata만 보고합니다.",
            "Protocol 해석 결과만으로 침해나 정상 여부를 확정할 수 없습니다.",
        ),
        next_actions=(
            "의심 Endpoint·DNS·SNI를 Network Timeline과 대조합니다.",
            "필요한 Flow는 원본 stdout.log와 Wireshark에서 Display Filter로 재검증합니다.",
        ),
    )


def _tshark_values(value: Any) -> tuple[str, ...]:
    values: list[str] = []
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str) and item:
            values.append(item)
        elif isinstance(item, list):
            pending.extend(reversed(item))
        elif isinstance(item, dict):
            pending.extend(reversed(tuple(item.values())))
    return tuple(values)


def _tshark_field_values(document: Any, field_name: str) -> tuple[str, ...]:
    found: list[str] = []
    pending = [document]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if key == field_name:
                    found.extend(_tshark_values(value))
                elif isinstance(value, (dict, list)):
                    pending.append(value)
        elif isinstance(item, list):
            pending.extend(reversed(item))
    return tuple(found)


def _interpret_zeek(document: Any) -> PluginInterpretation:
    if not isinstance(document, dict):
        return _invalid_document("Zeek", "최상위 JSON Log Object를 찾지 못했습니다.")

    logs = {name: rows for name, rows in document.items() if isinstance(name, str) and isinstance(rows, list)}
    connections = logs.get("conn", [])
    dns = logs.get("dns", [])
    http = logs.get("http", [])
    ssl = logs.get("ssl", [])
    notices = logs.get("notice", [])
    files = logs.get("files", [])

    endpoints: set[str] = set()
    services: Counter[str] = Counter()
    dns_names: set[str] = set()
    http_hosts: set[str] = set()
    http_methods: Counter[str] = Counter()
    tls_servers: set[str] = set()
    notice_types: Counter[str] = Counter()
    for row in connections:
        if not isinstance(row, dict):
            continue
        endpoints.update(str(row[key]) for key in ("id.orig_h", "id.resp_h") if row.get(key))
        if row.get("service"):
            services[str(row["service"])] += 1
    for row in dns:
        if isinstance(row, dict) and row.get("query"):
            dns_names.add(str(row["query"]))
    for row in http:
        if not isinstance(row, dict):
            continue
        if row.get("host"):
            http_hosts.add(str(row["host"]))
        if row.get("method"):
            http_methods[str(row["method"])] += 1
    for row in ssl:
        if isinstance(row, dict) and row.get("server_name"):
            tls_servers.add(str(row["server_name"]))
    for row in notices:
        if isinstance(row, dict) and row.get("note"):
            notice_types[str(row["note"])] += 1

    record_count = sum(len(rows) for rows in logs.values())
    facts = [f"Zeek JSON Log: {len(logs)}종, Record {record_count}개.", f"연결 Record: {len(connections)}개."]
    if endpoints:
        facts.append(f"관찰된 IP Endpoint: {len(endpoints)}개.")
    if services:
        facts.append("Service 분포: " + ", ".join(f"{name} {count}개" for name, count in services.most_common(10)) + ".")
    if dns_names:
        facts.append(f"DNS 질의 이름: {', '.join(sorted(dns_names)[:10])}.")
    if http_hosts or http_methods:
        methods = ", ".join(f"{name} {count}개" for name, count in http_methods.most_common())
        facts.append(f"HTTP 요청: Method [{methods or '-'}], Host [{', '.join(sorted(http_hosts)[:10]) or '-'}].")
    if tls_servers:
        facts.append(f"TLS Server Name: {', '.join(sorted(tls_servers)[:10])}.")
    if files:
        facts.append(f"전송 파일 관찰 Record: {len(files)}개.")
    if notice_types:
        facts.append("Notice: " + ", ".join(f"{name} {count}개" for name, count in notice_types.most_common(10)) + ".")

    return PluginInterpretation(
        summary=f"Zeek가 오프라인 캡처를 {len(logs)}종의 구조화 Log와 {record_count}개 Record로 분석했습니다.",
        facts=tuple(facts),
        cautions=(
            "Zeek Log는 관찰된 Metadata와 탐지 정책 결과이며 침해 여부를 단독으로 확정하지 않습니다.",
            "암호화된 Payload, 캡처 이전 상태, 누락 Packet은 복원하지 않습니다.",
            "Notice가 없더라도 현재 Script와 캡처 범위 밖의 위협이 없다는 뜻은 아닙니다.",
        ),
        next_actions=(
            "Notice·희소 Service·의심 DNS·TLS Server Name을 Network Timeline과 대조합니다.",
            "중요 연결은 conn.log의 uid로 dns·http·ssl·files Log를 교차 추적합니다.",
        ),
    )


def _interpret_suricata(document: Any) -> PluginInterpretation:
    if not isinstance(document, list):
        return _invalid_document("Suricata", "최상위 EVE JSON Record 목록을 찾지 못했습니다.")

    event_types: Counter[str] = Counter()
    endpoints: set[str] = set()
    alert_signatures: Counter[str] = Counter()
    alert_severities: Counter[str] = Counter()
    dns_names: set[str] = set()
    http_hosts: set[str] = set()
    http_methods: Counter[str] = Counter()
    tls_servers: set[str] = set()
    anomalies: Counter[str] = Counter()
    file_records = 0
    valid_records = 0
    for row in document:
        if not isinstance(row, dict):
            continue
        event_type = row.get("event_type")
        if not isinstance(event_type, str) or not event_type:
            continue
        valid_records += 1
        event_types[event_type] += 1
        endpoints.update(str(row[key]) for key in ("src_ip", "dest_ip") if row.get(key))
        payload = row.get(event_type)
        if event_type == "alert" and isinstance(payload, dict):
            if payload.get("signature"):
                alert_signatures[str(payload["signature"])] += 1
            if payload.get("severity") is not None:
                alert_severities[str(payload["severity"])] += 1
        elif event_type == "dns" and isinstance(payload, dict):
            name = payload.get("rrname") or payload.get("query")
            if name:
                dns_names.add(str(name))
        elif event_type == "http" and isinstance(payload, dict):
            if payload.get("hostname"):
                http_hosts.add(str(payload["hostname"]))
            if payload.get("http_method"):
                http_methods[str(payload["http_method"])] += 1
        elif event_type == "tls" and isinstance(payload, dict) and payload.get("sni"):
            tls_servers.add(str(payload["sni"]))
        elif event_type == "fileinfo":
            file_records += 1
        elif event_type == "anomaly" and isinstance(payload, dict):
            name = payload.get("event") or payload.get("type")
            if name:
                anomalies[str(name)] += 1

    facts = [f"Suricata EVE JSON Record: {valid_records}개."]
    if event_types:
        facts.append("Event 분포: " + ", ".join(f"{name} {count}개" for name, count in event_types.most_common()) + ".")
    if endpoints:
        facts.append(f"관찰된 IP Endpoint: {len(endpoints)}개.")
    if alert_signatures:
        facts.append("Alert 후보: " + ", ".join(f"{name} {count}개" for name, count in alert_signatures.most_common(10)) + ".")
    if alert_severities:
        facts.append("Alert Severity: " + ", ".join(f"{name} {count}개" for name, count in alert_severities.most_common()) + ".")
    if dns_names:
        facts.append(f"DNS 이름: {', '.join(sorted(dns_names)[:10])}.")
    if http_hosts or http_methods:
        methods = ", ".join(f"{name} {count}개" for name, count in http_methods.most_common())
        facts.append(f"HTTP 요청: Method [{methods or '-'}], Host [{', '.join(sorted(http_hosts)[:10]) or '-'}].")
    if tls_servers:
        facts.append(f"TLS SNI: {', '.join(sorted(tls_servers)[:10])}.")
    if file_records:
        facts.append(f"Fileinfo Record: {file_records}개.")
    if anomalies:
        facts.append("Anomaly: " + ", ".join(f"{name} {count}개" for name, count in anomalies.most_common(10)) + ".")

    return PluginInterpretation(
        summary=f"Suricata가 오프라인 캡처에서 {valid_records}개 EVE Event와 {sum(alert_signatures.values())}개 Alert 후보를 보고했습니다.",
        facts=tuple(facts),
        cautions=(
            "Alert는 적용된 Rule Set의 탐지 후보이며 실제 침해나 악성 행위를 단독으로 확정하지 않습니다.",
            "Alert가 없더라도 Rule Coverage, 암호화, 캡처 손실과 캡처 범위 밖의 위협이 없다는 뜻은 아닙니다.",
            "Severity는 Suricata Rule Metadata이며 TWILIGHT의 최종 위험도 판정이 아닙니다.",
        ),
        next_actions=(
            "Alert의 signature_id·flow_id·packet 정보를 Network Timeline과 원본 캡처에 대조합니다.",
            "사용한 Suricata Rule Set과 버전을 기록하고 높은 Severity 후보부터 수동 검증합니다.",
        ),
    )


def _invalid_document(tool_name: str, reason: str) -> PluginInterpretation:
    return PluginInterpretation(
        summary=f"{tool_name} 실행은 완료됐지만 알려진 결과 구조로 해석하지 못했습니다.",
        facts=(reason,),
        cautions=("도구 버전 변경 또는 부분 출력 가능성이 있으므로 원본 stdout.log를 확인해야 합니다.",),
        next_actions=("도구 버전과 JSON Schema를 확인한 뒤 Parser 호환성을 갱신합니다.",),
    )


def _label_value(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("id", "technique", "name", "value"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
    return None
