from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import PureWindowsPath
from typing import Any, Iterable, Mapping

from twilight.attack_chain import build_attack_chain


MAX_EVENTS = 10_000
MAX_PROCESSES = 2_000
MAX_FINDINGS = 500


_SEVERITY_SCORE = {
    "info": 0,
    "low": 10,
    "medium": 25,
    "high": 45,
    "critical": 65,
}

_ATTACK = {
    "T1003": ("OS Credential Dumping", "credential-access"),
    "T1055": ("Process Injection", "defense-evasion / privilege-escalation"),
    "T1055.012": ("Process Hollowing", "defense-evasion / privilege-escalation"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.003": ("Windows Command Shell", "execution"),
    "T1059.005": ("Visual Basic", "execution"),
    "T1059.007": ("JavaScript/JScript", "execution"),
    "T1218.005": ("Mshta", "defense-evasion"),
    "T1218.010": ("Regsvr32", "defense-evasion"),
    "T1218.011": ("Rundll32", "defense-evasion"),
    "T1543.003": ("Windows Service", "persistence / privilege-escalation"),
    "T1546.003": ("WMI Event Subscription", "persistence / privilege-escalation"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence / privilege-escalation"),
    "T1564.004": ("NTFS File Attributes", "defense-evasion"),
}

_GUID_FIELDS = (
    "ProcessGuid",
    "SourceProcessGuid",
    "TargetProcessGuid",
    "ParentProcessGuid",
)

_COLLECTOR_MARKERS = (
    "twilight_dynamic.ps1",
    "twilight_sysmon.exe",
    "microsoft-windows-sysmon",
)

_RUN_KEY_MARKERS = (
    r"\software\microsoft\windows\currentversion\run",
    r"\software\microsoft\windows\currentversion\runonce",
    r"\software\microsoft\windows\currentversion\runonceex",
)

_STARTUP_MARKERS = (
    r"\start menu\programs\startup",
)

_USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\users\\public\\",
    "\\programdata\\",
)

_SCRIPT_AND_PROXY_BINARIES = {
    "cmd.exe": ("T1059.003", "Windows 명령 셸 실행", "medium"),
    "mshta.exe": ("T1218.005", "MSHTA 프록시 실행", "high"),
    "regsvr32.exe": ("T1218.010", "Regsvr32 프록시 실행", "high"),
    "rundll32.exe": ("T1218.011", "Rundll32 프록시 실행", "high"),
}


def analyze_dynamic_behavior(document: Mapping[str, Any]) -> dict[str, Any]:
    """Build a bounded, explainable behavior view from untrusted telemetry.

    The result deliberately describes ATT&CK *candidates*, not confirmed malicious
    techniques. Every finding retains the source event indexes used by the rule.
    """

    events = [
        item
        for item in _mapping_rows(document.get("events"), MAX_EVENTS)
    ]
    processes = _build_process_index(document, events)
    links = _link_events(events, processes)
    findings = _evaluate_rules(events, links, processes)
    tree = _build_process_tree(processes, links, findings)
    score = _combined_score(finding["score"] for finding in findings)
    level = _risk_level(score)
    sysmon = document.get("sysmon")
    sysmon_completed = isinstance(sysmon, Mapping) and sysmon.get("status") == "completed"
    etw = document.get("etw")
    etw_status = etw.get("status") if isinstance(etw, Mapping) else None
    etw_completed = etw_status in {"completed", "completed_with_rejections"}
    precision_collector_completed = sysmon_completed or etw_completed
    confidence = "high" if precision_collector_completed else "low"
    if not events:
        confidence = "none"
    elif etw_status == "completed_with_rejections":
        confidence = "medium"
    elif not precision_collector_completed and any(
        row.get("source") in {"sysmon", "vm-agent-etw"} for row in events
    ):
        confidence = "medium"

    technique_counts = Counter(
        str(item["technique_id"])
        for item in findings
        if item.get("technique_id")
    )
    tactic_counts = Counter(
        tactic
        for item in findings
        for tactic in str(item.get("tactic", "")).split(" / ")
        if tactic
    )
    limitations = [
        "ATT&CK 연결은 관찰 행위와 규칙의 일치 후보이며 악성 판정이나 공격자 의도 확정이 아닙니다.",
        "위험 점수는 조사 우선순위용 휴리스틱이며 단독 차단 근거로 사용하면 안 됩니다.",
    ]
    if not precision_collector_completed:
        limitations.append(
            "Sysmon 또는 VM Agent ETW 정밀 수집이 완료되지 않아 짧은 프로세스와 세부 행위의 누락 가능성이 큽니다."
        )
    elif etw_status == "completed_with_rejections":
        limitations.append(
            "VM Agent ETW 원시 이벤트 일부가 형식 검증에서 제외되어 정밀 수집 신뢰도를 중간으로 낮췄습니다."
        )
    if not processes:
        limitations.append("프로세스 식별자가 없어 계보와 프로세스별 행위 연결을 만들지 못했습니다.")

    result = {
        "schema_version": "1.0",
        "engine": "twilight-dynamic-rules",
        "verdict": "review_required" if findings else "no_rule_match",
        "risk_score": score,
        "risk_level": level,
        "confidence": confidence,
        "summary": _summary(level, score, findings, tree, technique_counts),
        "process_count": len(tree),
        "root_process_keys": [row["key"] for row in tree if not row.get("parent_key")],
        "process_tree": tree,
        "findings": findings,
        "event_process_links": [
            {"event_index": index, "process_keys": process_keys}
            for index, process_keys in enumerate(links)
            if process_keys
        ],
        "technique_counts": dict(sorted(technique_counts.items())),
        "tactic_counts": dict(sorted(tactic_counts.items())),
        "scoring": {
            "method": "highest finding plus 20% of remaining finding weights, capped at 100",
            "severity_weights": dict(_SEVERITY_SCORE),
        },
        "limitations": limitations,
    }
    result["attack_chain"] = build_attack_chain(document, result)
    return result


def filter_events_for_process(
    document: Mapping[str, Any], process_key: str | None
) -> list[dict[str, Any]]:
    """Return timeline rows related to one selected process, preserving order."""

    events = _mapping_rows(document.get("events"), MAX_EVENTS)
    if not process_key:
        return events
    behavior = document.get("behavior_analysis")
    if not isinstance(behavior, Mapping):
        return []
    indexes: set[int] = set()
    for row in _mapping_rows(behavior.get("event_process_links"), MAX_EVENTS):
        keys = row.get("process_keys")
        if isinstance(keys, list) and process_key in keys:
            index = _integer(row.get("event_index"), -1)
            if 0 <= index < len(events):
                indexes.add(index)
    return [event for index, event in enumerate(events) if index in indexes]


def _build_process_index(
    document: Mapping[str, Any], events: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    processes: dict[str, dict[str, Any]] = {}
    pid_to_keys: dict[int, list[str]] = defaultdict(list)

    def merge(row: Mapping[str, Any], *, event_index: int | None = None) -> str | None:
        guid = _text(row.get("process_guid") or row.get("ProcessGuid"), 256)
        pid = _integer(row.get("pid") or row.get("ProcessId"))
        timestamp = _text(row.get("timestamp"), 128)
        key = guid or (f"pid:{pid}" if pid > 0 else "")
        if not key or len(processes) >= MAX_PROCESSES and key not in processes:
            return None
        current = processes.setdefault(
            key,
            {
                "key": key,
                "process_guid": guid,
                "pid": pid,
                "parent_process_guid": "",
                "parent_pid": 0,
                "name": "",
                "image": "",
                "command_line": "",
                "started_at": "",
                "ended_at": "",
                "source": "unknown",
                "creation_event_index": event_index,
            },
        )
        values = {
            "process_guid": guid,
            "pid": pid,
            "parent_process_guid": _text(
                row.get("parent_process_guid") or row.get("ParentProcessGuid"), 256
            ),
            "parent_pid": _integer(row.get("parent_pid") or row.get("ParentProcessId")),
            "name": _text(row.get("name") or row.get("process"), 512),
            "image": _text(row.get("image") or row.get("Image"), 4096),
            "command_line": _text(
                row.get("command_line") or row.get("CommandLine"), 4096
            ),
            "started_at": timestamp,
            "source": _text(row.get("source"), 64),
        }
        for field, value in values.items():
            if value not in (None, "", 0):
                current[field] = value
        if event_index is not None and current.get("creation_event_index") is None:
            current["creation_event_index"] = event_index
        if pid > 0 and key not in pid_to_keys[pid]:
            pid_to_keys[pid].append(key)
        return key

    for row in _mapping_rows(document.get("processes"), MAX_PROCESSES):
        merge(row)
    for event_index, event in enumerate(events):
        fields = event.get("fields") if isinstance(event.get("fields"), Mapping) else {}
        if event.get("action") == "process_created" or _integer(event.get("event_id")) == 1:
            merge(
                {
                    **fields,
                    "timestamp": event.get("timestamp"),
                    "source": event.get("source"),
                    "process": event.get("process"),
                    "pid": event.get("pid"),
                    "process_guid": event.get("process_guid"),
                    "parent_process_guid": event.get("parent_process_guid"),
                },
                event_index=event_index,
            )
        elif event.get("action") == "process_terminated" or _integer(event.get("event_id")) == 5:
            key = _process_key_for_event(event, pid_to_keys)
            if key and key in processes:
                processes[key]["ended_at"] = _text(event.get("timestamp"), 128)

    for row in processes.values():
        parent_guid = row.get("parent_process_guid")
        parent_key = parent_guid if parent_guid in processes else ""
        if not parent_key:
            parent_pid = _integer(row.get("parent_pid"))
            candidates = pid_to_keys.get(parent_pid, [])
            if len(candidates) == 1 and candidates[0] != row["key"]:
                parent_key = candidates[0]
        row["parent_key"] = parent_key
        if not row.get("name") and row.get("image"):
            row["name"] = PureWindowsPath(str(row["image"])).name
    return processes


def _link_events(
    events: list[dict[str, Any]], processes: Mapping[str, Mapping[str, Any]]
) -> list[list[str]]:
    pid_to_keys: dict[int, list[str]] = defaultdict(list)
    for key, process in processes.items():
        pid = _integer(process.get("pid"))
        if pid > 0:
            pid_to_keys[pid].append(key)
    links: list[list[str]] = []
    for event in events:
        related: list[str] = []
        fields = event.get("fields") if isinstance(event.get("fields"), Mapping) else {}
        for value in (
            event.get("process_guid"),
            event.get("parent_process_guid"),
            *(fields.get(name) for name in _GUID_FIELDS),
        ):
            key = _text(value, 256)
            if key and key in processes and key not in related:
                related.append(key)
        for value in (
            event.get("pid"),
            fields.get("ProcessId"),
            fields.get("SourceProcessId"),
            fields.get("TargetProcessId"),
            fields.get("ParentProcessId"),
        ):
            for key in pid_to_keys.get(_integer(value), []):
                if key not in related:
                    related.append(key)
        links.append(related[:8])
    return links


def _evaluate_rules(
    events: list[dict[str, Any]],
    links: list[list[str]],
    processes: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    identities: set[tuple[str, str, str]] = set()

    def add(
        rule_id: str,
        event_index: int,
        *,
        title: str,
        severity: str,
        reason: str,
        technique_id: str = "",
        confidence: str = "medium",
        target: str = "",
    ) -> None:
        if len(findings) >= MAX_FINDINGS:
            return
        process_key = links[event_index][0] if links[event_index] else ""
        identity = (rule_id, process_key, target.casefold())
        if identity in identities:
            return
        identities.add(identity)
        technique_name, tactic = _ATTACK.get(technique_id, ("", ""))
        process = processes.get(process_key, {})
        event = events[event_index]
        findings.append(
            {
                "id": f"dynamic-{len(findings) + 1:04d}",
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "score": _SEVERITY_SCORE[severity],
                "confidence": confidence,
                "reason": reason,
                "technique_id": technique_id,
                "technique_name": technique_name,
                "tactic": tactic,
                "process_key": process_key,
                "process": process.get("name") or event.get("process", ""),
                "pid": process.get("pid") or event.get("pid", 0),
                "target": target or _text(event.get("target"), 4096),
                "source": event.get("source", "unknown"),
                "event_id": _integer(event.get("event_id")),
                "record_id": _integer(event.get("record_id")),
                "evidence_event_indexes": [event_index],
            }
        )

    for index, event in enumerate(events):
        if _collector_event(event):
            continue
        event_id = _integer(event.get("event_id"))
        action = _text(event.get("action"), 128)
        target = _text(event.get("target"), 4096)
        fields = event.get("fields") if isinstance(event.get("fields"), Mapping) else {}
        process_name = _text(
            event.get("process") or PureWindowsPath(_text(fields.get("Image"))).name,
            512,
        ).casefold()
        command = _text(fields.get("CommandLine"), 4096)
        combined = f"{process_name} {command}".casefold()

        if event_id == 8 or action == "remote_thread_created":
            add(
                "process.remote_thread",
                index,
                title="원격 프로세스에 Thread 생성",
                severity="high",
                confidence="high",
                technique_id="T1055",
                target=target,
                reason="Sysmon CreateRemoteThread 관찰은 다른 프로세스 주소 공간에서 실행을 시작한 흔적일 수 있습니다.",
            )
        elif event_id == 25 or action == "process_tampering":
            tamper_type = _text(fields.get("Type"), 512)
            hollowing = "hollow" in tamper_type.casefold()
            add(
                "process.tampering",
                index,
                title="프로세스 변조 관찰",
                severity="high",
                confidence="high",
                technique_id="T1055.012" if hollowing else "T1055",
                target=target,
                reason=f"Sysmon ProcessTampering 이벤트가 기록됐습니다{': ' + tamper_type if tamper_type else ''}.",
            )
        elif event_id == 10 or action == "process_accessed":
            access = _integer(fields.get("GrantedAccess"))
            target_image = _text(fields.get("TargetImage") or target, 4096)
            if PureWindowsPath(target_image).name.casefold() == "lsass.exe" and access & 0x10:
                add(
                    "credential.lsass_access",
                    index,
                    title="LSASS 메모리 접근 후보",
                    severity="high",
                    technique_id="T1003",
                    target=target_image,
                    reason=f"LSASS에 PROCESS_VM_READ를 포함한 접근 권한 0x{access:x}이 요청됐습니다.",
                )
            elif access & 0x2 and access & 0x8 and access & 0x20:
                add(
                    "process.injection_access",
                    index,
                    title="프로세스 주입에 사용 가능한 접근 권한",
                    severity="medium",
                    technique_id="T1055",
                    target=target_image,
                    reason=f"CreateThread·VMOperation·VMWrite를 함께 포함한 접근 권한 0x{access:x}이 관찰됐습니다.",
                )

        if event_id in {19, 20, 21} or action in {
            "wmi_filter_created",
            "wmi_consumer_created",
            "wmi_binding_created",
        }:
            add(
                "persistence.wmi_subscription",
                index,
                title="WMI 영구 이벤트 구독 구성요소 생성",
                severity="high",
                confidence="high",
                technique_id="T1546.003",
                target=target,
                reason="WMI Filter·Consumer·Binding 생성은 이벤트 기반 지속성 구성요소와 일치합니다.",
            )

        path = target.casefold().replace("/", "\\")
        if event_id in {12, 13, 14} or event.get("category") == "registry":
            if any(
                marker + "\\" in path or path.endswith(marker)
                for marker in _RUN_KEY_MARKERS
            ):
                add(
                    "persistence.run_key",
                    index,
                    title="로그온 자동실행 Registry 변경",
                    severity="high",
                    confidence="high",
                    technique_id="T1547.001",
                    target=target,
                    reason="Run·RunOnce 계열 Registry 경로가 생성 또는 변경됐습니다.",
                )
            if "\\system\\currentcontrolset\\services\\" in path and (
                path.endswith(r"\imagepath") or "imagepath" in _text(fields.get("Details")).casefold()
            ):
                add(
                    "persistence.service",
                    index,
                    title="Windows Service 실행 경로 변경",
                    severity="high",
                    technique_id="T1543.003",
                    target=target,
                    reason="Service Registry의 ImagePath 생성 또는 변경이 관찰됐습니다.",
                )

        if event_id in {11, 26, 29} or event.get("category") == "file":
            if any(marker in path for marker in _STARTUP_MARKERS):
                add(
                    "persistence.startup_file",
                    index,
                    title="Startup 폴더 파일 변경",
                    severity="high",
                    technique_id="T1547.001",
                    target=target,
                    reason="사용자 로그온 시 실행되는 Startup 폴더 안의 파일이 변경됐습니다.",
                )
            if event_id == 15 or action == "alternate_stream_created":
                add(
                    "evasion.alternate_stream",
                    index,
                    title="NTFS Alternate Data Stream 생성",
                    severity="medium",
                    confidence="high",
                    technique_id="T1564.004",
                    target=target,
                    reason="파일의 기본 Data Stream이 아닌 Alternate Data Stream 생성이 기록됐습니다.",
                )
            if event_id == 29 and any(marker in path for marker in _USER_WRITABLE_MARKERS):
                add(
                    "payload.user_writable_executable",
                    index,
                    title="사용자 쓰기 가능 경로에 실행 파일 생성",
                    severity="medium",
                    target=target,
                    reason="AppData·Temp·ProgramData 계열 경로에 새 실행 가능 파일이 기록됐습니다.",
                )

        if event_id == 1 or action == "process_created":
            if "powershell" in process_name or "pwsh" in process_name:
                if any(marker in combined for marker in (" -enc ", " -encodedcommand ", "frombase64string")):
                    add(
                        "execution.encoded_powershell",
                        index,
                        title="인코딩 또는 메모리 변환을 사용한 PowerShell",
                        severity="high",
                        technique_id="T1059.001",
                        target=command,
                        reason="PowerShell 명령줄에서 EncodedCommand 또는 Base64 메모리 변환 표현이 관찰됐습니다.",
                    )
            proxy = _SCRIPT_AND_PROXY_BINARIES.get(process_name)
            if proxy:
                technique_id, title, severity = proxy
                add(
                    f"execution.{process_name}",
                    index,
                    title=title,
                    severity=severity,
                    technique_id=technique_id,
                    target=command,
                    reason=f"{process_name} 프로세스가 대상 계보에서 생성됐습니다. 정상 관리 작업 여부를 명령줄과 부모 프로세스로 확인해야 합니다.",
                )
            elif process_name in {"wscript.exe", "cscript.exe"}:
                script_technique = (
                    "T1059.005"
                    if any(suffix in combined for suffix in (".vbs", ".vbe"))
                    else "T1059.007"
                    if any(suffix in combined for suffix in (".js", ".jse"))
                    else ""
                )
                add(
                    "execution.windows_script_host",
                    index,
                    title="Windows Script Host 실행",
                    severity="medium" if script_technique else "low",
                    technique_id=script_technique,
                    target=command,
                    reason=(
                        "Windows Script Host가 대상 계보에서 Script를 실행했습니다."
                        if script_technique
                        else "Windows Script Host가 생성됐지만 Script 언어는 명령줄만으로 확정하지 못했습니다."
                    ),
                )

        if event_id == 7 or action == "image_loaded":
            signed = _text(fields.get("Signed"), 32).casefold()
            signature = _text(fields.get("SignatureStatus"), 128).casefold()
            name = PureWindowsPath(target).name.casefold()
            if (
                name not in {"sample.exe", "sample.dll"}
                and any(marker in path for marker in _USER_WRITABLE_MARKERS)
                and (signed in {"false", "0"} or signature not in {"", "valid"})
            ):
                add(
                    "module.unsigned_user_path",
                    index,
                    title="사용자 쓰기 가능 경로의 미서명 모듈 Load",
                    severity="medium",
                    target=target,
                    reason="사용자 쓰기 가능 경로에서 서명이 유효하다고 확인되지 않은 모듈이 Load됐습니다.",
                )

        if event_id == 22 or action == "dns_query":
            query = target.strip(".")
            longest_label = max((len(label) for label in query.split(".")), default=0)
            if len(query) >= 180 or longest_label >= 63:
                add(
                    "network.long_dns_query",
                    index,
                    title="비정상적으로 긴 DNS 질의",
                    severity="low",
                    target=query,
                    reason="매우 긴 Domain 또는 Label이 관찰됐습니다. 터널링 여부는 반복성·Entropy·응답과 함께 확인해야 합니다.",
                )

    findings.sort(
        key=lambda item: (
            -_SEVERITY_SCORE.get(str(item.get("severity")), 0),
            int(item["evidence_event_indexes"][0]),
            str(item.get("id")),
        )
    )
    return findings


def _build_process_tree(
    processes: Mapping[str, Mapping[str, Any]],
    links: list[list[str]],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    event_counts = Counter(key for related in links for key in related)
    findings_by_process: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        if finding.get("process_key"):
            findings_by_process[str(finding["process_key"])].append(finding)

    def depth(key: str) -> int:
        seen: set[str] = set()
        current = key
        value = 0
        while current in processes:
            parent = str(processes[current].get("parent_key") or "")
            if not parent or parent not in processes or parent in seen or parent == current:
                break
            seen.add(current)
            value += 1
            current = parent
            if value >= 32:
                break
        return value

    rows: list[dict[str, Any]] = []
    for key, process in processes.items():
        related_findings = findings_by_process.get(key, [])
        risk_score = _combined_score(item["score"] for item in related_findings)
        row = dict(process)
        row.update(
            {
                "depth": depth(key),
                "event_count": event_counts[key],
                "finding_count": len(related_findings),
                "finding_ids": [item["id"] for item in related_findings],
                "risk_score": risk_score,
                "risk_level": _risk_level(risk_score),
            }
        )
        rows.append(row)
    rows.sort(
        key=lambda row: (
            int(row.get("depth", 0)),
            str(row.get("started_at", "")),
            int(row.get("pid", 0)),
            str(row.get("key", "")),
        )
    )
    return rows


def _process_key_for_event(
    event: Mapping[str, Any], pid_to_keys: Mapping[int, list[str]]
) -> str:
    guid = _text(event.get("process_guid"), 256)
    if guid:
        return guid
    candidates = pid_to_keys.get(_integer(event.get("pid")), [])
    return candidates[-1] if candidates else ""


def _collector_event(event: Mapping[str, Any]) -> bool:
    if event.get("source") == "collector":
        return True
    fields = event.get("fields") if isinstance(event.get("fields"), Mapping) else {}
    text = " ".join(
        _text(value, 4096)
        for value in (
            event.get("process"),
            event.get("target"),
            event.get("detail"),
            fields.get("Image"),
            fields.get("CommandLine"),
        )
    ).casefold()
    return any(marker in text for marker in _COLLECTOR_MARKERS)


def _combined_score(values: Iterable[int]) -> int:
    scores = sorted((max(0, int(value)) for value in values if int(value) > 0), reverse=True)
    if not scores:
        return 0
    return min(100, round(scores[0] + sum(scores[1:]) * 0.2))


def _risk_level(score: int) -> str:
    if score >= 65:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "info"


def _summary(
    level: str,
    score: int,
    findings: list[dict[str, Any]],
    tree: list[dict[str, Any]],
    technique_counts: Counter[str],
) -> str:
    if not findings:
        return (
            f"프로세스 {len(tree)}개를 연결했지만 현재 규칙에 일치한 우선 조사 행위는 없습니다. "
            "관찰 누락 가능성이 있으므로 안전 판정으로 해석하면 안 됩니다."
        )
    techniques = ", ".join(technique_counts.keys()) or "ATT&CK 미연결"
    return (
        f"위험도 {level} {score}/100 · 프로세스 {len(tree)}개 · "
        f"우선 조사 근거 {len(findings)}개 · ATT&CK 후보 {techniques}."
    )


def _mapping_rows(value: object, limit: int) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value[:limit] if isinstance(item, Mapping)]


def _integer(value: Any, default: int = 0) -> int:
    try:
        text = str(value).strip()
        return int(text, 16) if text.casefold().startswith("0x") else int(text, 10)
    except (TypeError, ValueError):
        return default


def _text(value: Any, limit: int = 4096) -> str:
    return ("" if value is None else str(value))[:limit]
