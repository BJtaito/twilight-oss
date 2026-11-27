from __future__ import annotations

import os
import uuid
from pathlib import Path

from twilight.classifier import classify_file
from twilight.models import (
    AnalysisResult,
    Confidence,
    Evidence,
    Finding,
    Recommendation,
    Severity,
    utc_now,
)
from twilight.native import Scanner, get_scanner
from twilight.pe import explain_pe
from twilight.pe_metadata import (
    PeMetadataError,
    PePayloadRange,
    analyze_pe_metadata,
)
from twilight.disassembly import DisassemblyError, disassemble_pe
from twilight.anti_debug import analyze_anti_debug
from twilight.api_hash import analyze_api_hashes
from twilight.attack_surface import analyze_attack_surface
from twilight.pe_imports import (
    PeImportError,
    compute_imphash,
    parse_pe_imports,
    parse_tls_callbacks,
)
from twilight.pe_load_config import parse_pe_load_config
from twilight.control_flow import analyze_control_flow
from twilight.cross_references import build_cross_references
from twilight.pe_symbols import PeSymbolError, extract_pe_strings, parse_pe_exports
from twilight.string_analysis import analyze_strings
from twilight.review_queue import build_review_queue
from twilight.packet_analysis import PacketAnalysisError, analyze_packet_capture
from twilight.pe_runtime import PeRuntimeError, parse_runtime_functions
from twilight.function_roles import analyze_function_roles, apply_function_roles
from twilight.web.har import HarAnalysisError, analyze_har
from twilight.web.openapi import OpenApiAnalysisError, analyze_openapi
from twilight.web.graphql import GraphqlAnalysisError, analyze_graphql


def analyze_file(
    path: str | os.PathLike[str],
    *,
    scanner: Scanner | None = None,
    require_native: bool = False,
) -> AnalysisResult:
    """Perform read-only Quick Triage without executing the target."""

    started_at = utc_now()
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"analysis target is not a file: {target}")

    classification = classify_file(target)
    active_scanner = scanner or get_scanner(require_native=require_native)
    scan = active_scanner.scan_file(target)

    evidence = [
        Evidence("file.size", "quick-triage", "파일 크기", scan.file_size),
        Evidence("file.sha256", "quick-triage", "SHA-256", scan.sha256),
        Evidence("file.entropy", "quick-triage", "전체 엔트로피", round(scan.entropy, 6)),
        Evidence(
            "file.ascii_string_count",
            "quick-triage",
            "ASCII 문자열 묶음 수",
            scan.ascii_string_count,
        ),
        Evidence("file.kind", "classifier", "식별 형식", classification.kind),
    ]

    findings: list[Finding] = []
    limitations = (
        [
            "이 단계는 HAR를 재생하지 않는 오프라인 구조 분석입니다.",
            "요청·응답 본문과 Header·Cookie·Query 값은 결과에 저장하지 않습니다.",
            "탐지 결과가 없다는 사실은 Web Application의 안전을 의미하지 않습니다.",
        ]
        if classification.kind == "har"
        else [
            "이 단계는 OpenAPI·Swagger 계약을 실행하지 않는 오프라인 구조 분석입니다.",
            "Example·Default·Enum 값과 외부 $ref 내용은 결과에 저장하지 않습니다.",
            "탐지 결과가 없다는 사실은 API 구현의 안전을 의미하지 않습니다.",
        ]
        if classification.kind == "openapi"
        else [
            "이 단계는 GraphQL SDL·Operation을 실행하지 않는 오프라인 구조 분석입니다.",
            "Argument·Default·Directive 값과 외부 #import 내용은 결과에 저장하지 않습니다.",
            "탐지 결과가 없다는 사실은 GraphQL API의 안전을 의미하지 않습니다.",
        ]
        if classification.kind == "graphql"
        else [
            "이 단계는 파일을 실행하지 않는 정적 기본 분석입니다.",
            "함수 의미, 코드 흐름과 런타임 행위는 이 단계에서 확인하지 않았습니다.",
            "탐지 결과가 없다는 사실은 파일의 안전을 의미하지 않습니다.",
        ]
    )
    if scan.file_size >= 4096 and scan.entropy >= 7.2:
        findings.append(
            Finding(
                "high-entropy",
                "높은 전체 엔트로피",
                Severity.INFO,
                Confidence.MEDIUM,
                f"파일 전체 엔트로피가 {scan.entropy:.3f}/8.0으로 측정되었습니다.",
                "압축, 암호화 또는 패킹된 데이터가 많이 포함됐을 가능성이 있습니다.",
                "높은 엔트로피만으로 악성 여부나 패킹 여부를 확정할 수 없습니다.",
                ("file.entropy", "file.size"),
            )
        )

    pe_analyzer = getattr(active_scanner, "analyze_pe", None)
    pe_details_added = False
    disassembly = None
    imports = None
    anti_debugging = None
    api_hash_analysis = None
    pe_metadata = None
    pe_metadata_payload_ranges: tuple[PePayloadRange, ...] = ()
    pe_metadata_failed = False
    tls_callbacks = None
    control_flow = None
    cross_references = None
    exports = None
    strings = None
    string_analysis = None
    review_queue = None
    packet_analysis = None
    har_analysis = None
    openapi_analysis = None
    graphql_analysis = None
    runtime_functions = None
    function_roles = None
    if classification.kind == "har":
        try:
            har_result = analyze_har(target)
            har_analysis = har_result.to_dict()
            evidence.extend(
                (
                    Evidence(
                        "har.entry_count",
                        "offline-har",
                        "HAR Request·Response 수",
                        har_result.entry_count,
                    ),
                    Evidence(
                        "har.redirect_count",
                        "offline-har",
                        "HAR Redirect 수",
                        len(har_result.redirects),
                    ),
                    Evidence(
                        "har.review_candidate_count",
                        "offline-har",
                        "HAR 수동 검토 후보 수",
                        len(har_result.review_candidates),
                    ),
                    Evidence(
                        "har.redaction",
                        "offline-har",
                        "민감 값 보존",
                        "안 함 (Body·Header·Cookie·Query 값 제외)",
                    ),
                )
            )
            for candidate in har_result.review_candidates:
                findings.append(
                    Finding(
                        candidate.id,
                        candidate.title,
                        Severity(candidate.severity),
                        Confidence(candidate.confidence),
                        candidate.fact,
                        candidate.interpretation,
                        candidate.uncertainty,
                        (
                            "har.entry_count",
                            "har.review_candidate_count",
                            "har.redaction",
                        ),
                    )
                )
            limitations.extend(har_result.limitations)
            if har_result.truncated:
                limitations.append(
                    "HAR Entry 수가 분석 한도를 넘어 앞부분만 분석했습니다."
                )
            if har_result.malformed_entry_count:
                limitations.append(
                    f"구조가 불완전한 HAR Entry {har_result.malformed_entry_count}개를 건너뛰었습니다."
                )
        except (OSError, HarAnalysisError) as exc:
            limitations.append(f"오프라인 HAR 분석을 완료하지 못했습니다: {exc}")
    if classification.kind == "openapi":
        try:
            openapi_result = analyze_openapi(target)
            openapi_analysis = openapi_result.to_dict()
            evidence.extend(
                (
                    Evidence(
                        "openapi.operation_count",
                        "offline-openapi",
                        "OpenAPI Operation 수",
                        openapi_result.operation_count,
                    ),
                    Evidence(
                        "openapi.security_scheme_count",
                        "offline-openapi",
                        "OpenAPI Security Scheme 수",
                        len(openapi_result.security_schemes),
                    ),
                    Evidence(
                        "openapi.review_candidate_count",
                        "offline-openapi",
                        "OpenAPI 수동 검토 후보 수",
                        len(openapi_result.review_candidates),
                    ),
                    Evidence(
                        "openapi.external_reference_count",
                        "offline-openapi",
                        "열지 않은 외부 $ref 수",
                        openapi_result.references["external"],
                    ),
                    Evidence(
                        "openapi.redaction",
                        "offline-openapi",
                        "Example·Default·Enum 값 보존",
                        "안 함",
                    ),
                )
            )
            for candidate in openapi_result.review_candidates:
                findings.append(
                    Finding(
                        candidate.id,
                        candidate.title,
                        Severity(candidate.severity),
                        Confidence(candidate.confidence),
                        candidate.fact,
                        candidate.interpretation,
                        candidate.uncertainty,
                        (
                            "openapi.operation_count",
                            "openapi.review_candidate_count",
                            "openapi.redaction",
                        ),
                    )
                )
            limitations.extend(openapi_result.limitations)
            if openapi_result.truncated:
                limitations.append(
                    "OpenAPI Operation 수가 분석 한도를 넘어 앞부분만 분석했습니다."
                )
            if openapi_result.malformed_operation_count:
                limitations.append(
                    "구조가 불완전한 OpenAPI Path·Operation "
                    f"{openapi_result.malformed_operation_count}개를 건너뛰었습니다."
                )
        except (OSError, OpenApiAnalysisError) as exc:
            limitations.append(f"오프라인 OpenAPI 분석을 완료하지 못했습니다: {exc}")
    if classification.kind == "graphql":
        try:
            graphql_result = analyze_graphql(target)
            graphql_analysis = graphql_result.to_dict()
            evidence.extend(
                (
                    Evidence(
                        "graphql.definition_count",
                        "offline-graphql",
                        "GraphQL Definition 수",
                        graphql_result.definition_count,
                    ),
                    Evidence(
                        "graphql.type_count",
                        "offline-graphql",
                        "GraphQL Type 수",
                        graphql_result.type_count,
                    ),
                    Evidence(
                        "graphql.operation_count",
                        "offline-graphql",
                        "GraphQL Operation 수",
                        graphql_result.operation_count,
                    ),
                    Evidence(
                        "graphql.review_candidate_count",
                        "offline-graphql",
                        "GraphQL 수동 검토 후보 수",
                        len(graphql_result.review_candidates),
                    ),
                    Evidence(
                        "graphql.external_import_count",
                        "offline-graphql",
                        "열지 않은 외부 #import 수",
                        graphql_result.references["external_import_comments"],
                    ),
                    Evidence(
                        "graphql.redaction",
                        "offline-graphql",
                        "Argument·Default·Directive 값 보존",
                        "안 함",
                    ),
                )
            )
            for candidate in graphql_result.review_candidates:
                findings.append(
                    Finding(
                        candidate.id,
                        candidate.title,
                        Severity(candidate.severity),
                        Confidence(candidate.confidence),
                        candidate.fact,
                        candidate.interpretation,
                        candidate.uncertainty,
                        (
                            "graphql.definition_count",
                            "graphql.operation_count",
                            "graphql.review_candidate_count",
                            "graphql.redaction",
                        ),
                    )
                )
            limitations.extend(graphql_result.limitations)
            if graphql_result.truncated:
                limitations.append(
                    "GraphQL Type·Field·Operation 수가 분석 한도를 넘어 앞부분만 보존했습니다."
                )
        except (OSError, GraphqlAnalysisError) as exc:
            limitations.append(f"오프라인 GraphQL 분석을 완료하지 못했습니다: {exc}")
    if classification.family == "network-capture":
        try:
            packet_result = analyze_packet_capture(target)
            packet_analysis = packet_result.to_dict()
            evidence.extend(
                (
                    Evidence("pcap.packet_count", "offline-pcap", "Packet 수", packet_result.packet_count),
                    Evidence("pcap.flow_count", "offline-pcap", "Flow 수", len(packet_result.flows)),
                    Evidence("pcap.dns_query_count", "offline-pcap", "DNS Query 수", len(packet_result.dns_queries)),
                    Evidence("pcap.http_observation_count", "offline-pcap", "HTTP 관찰 수", len(packet_result.http_observations)),
                    Evidence("pcap.tls_observation_count", "offline-pcap", "TLS SNI 관찰 수", len(packet_result.tls_observations)),
                    Evidence("pcap.tls_server_observation_count", "offline-pcap", "TLS ServerHello 관찰 수", len(packet_result.tls_server_observations)),
                    Evidence("pcap.tls_certificate_count", "offline-pcap", "TLS 인증서 지문 수", len(packet_result.tls_certificates)),
                    Evidence("pcap.network_timeline_count", "offline-pcap", "Network Timeline 이벤트 수", len(packet_result.network_timeline)),
                )
            )
            limitations.extend(packet_result.limitations)
        except (OSError, PacketAnalysisError) as exc:
            limitations.append(f"오프라인 Packet 분석을 완료하지 못했습니다: {exc}")
    if classification.kind.startswith("pe"):
        if callable(pe_analyzer):
            try:
                pe_result = pe_analyzer(target)
                pe_evidence, pe_findings, pe_limitations = explain_pe(pe_result)
                evidence.extend(pe_evidence)
                findings.extend(pe_findings)
                limitations.extend(pe_limitations)
                pe_details_added = True
            except OSError as exc:
                limitations.append(
                    f"네이티브 PE 상세 분석을 완료하지 못했습니다: {exc}"
                )
        try:
            metadata_result = analyze_pe_metadata(target)
            pe_metadata = metadata_result.to_dict()
            pe_metadata_payload_ranges = metadata_result.payload_ranges
            evidence.extend(
                (
                    Evidence(
                        "pe.resource_count",
                        "python-pe-metadata",
                        "PE Resource 수",
                        len(metadata_result.resources),
                    ),
                    Evidence(
                        "pe.debug_entry_count",
                        "python-pe-metadata",
                        "PE Debug Entry 수",
                        len(metadata_result.debug_entries),
                    ),
                    Evidence(
                        "pe.rich_entry_count",
                        "python-pe-metadata",
                        "PE Rich Entry 수",
                        len(metadata_result.rich_header.get("entries", [])),
                    ),
                    Evidence(
                        "pe.certificate_count",
                        "python-pe-metadata",
                        "WIN_CERTIFICATE 수",
                        len(metadata_result.certificates),
                    ),
                    Evidence(
                        "pe.authenticode_status",
                        "python-pe-metadata",
                        "Authenticode 구조 상태",
                        metadata_result.authenticode.get(
                            "status",
                            "unknown",
                        ),
                    ),
                    Evidence(
                        "pe.metadata_redaction",
                        "python-pe-metadata",
                        "Resource·Debug·Certificate Payload 보존",
                        "안 함 (SHA-256·형식 Marker만 보존)",
                    ),
                )
            )
            for candidate in metadata_result.review_candidates:
                findings.append(
                    Finding(
                        candidate.id,
                        candidate.title,
                        Severity(candidate.severity),
                        Confidence(candidate.confidence),
                        candidate.fact,
                        candidate.interpretation,
                        candidate.uncertainty,
                        (
                            "pe.resource_count",
                            "pe.debug_entry_count",
                            "pe.certificate_count",
                            "pe.authenticode_status",
                            "pe.metadata_redaction",
                        ),
                    )
                )
            limitations.extend(metadata_result.limitations)
            limitations.extend(
                f"PE 출처 메타데이터 경고: {warning}"
                for warning in metadata_result.warnings
            )
        except (OSError, PeMetadataError) as exc:
            pe_metadata_failed = True
            limitations.append(
                f"PE Resource·Rich·Debug·Certificate 분석을 완료하지 못했습니다: {exc}"
            )
        try:
            disassembly_result = disassemble_pe(target)
            disassembly = disassembly_result.to_dict()
            limitations.extend(disassembly_result.limitations)
        except (OSError, DisassemblyError) as exc:
            limitations.append(f"내장 디스어셈블을 완료하지 못했습니다: {exc}")
        parsed_imports = ()
        try:
            parsed_imports = parse_pe_imports(target)
            imports = [item.to_dict() for item in parsed_imports]
            evidence.append(
                Evidence(
                    "pe.import_count",
                    "python-pe-imports",
                    "Import 함수 수",
                    len(parsed_imports),
                )
            )
            imphash = compute_imphash(parsed_imports)
            evidence.append(
                Evidence(
                    "pe.imphash",
                    "python-pe-imports",
                    "Import Hash (pefile 호환)",
                    imphash.md5 if imphash.md5 is not None else f"산출 안 함: {imphash.reason}",
                )
            )
            surface = analyze_attack_surface(parsed_imports)
            if surface.matches:
                evidence.append(
                    Evidence(
                        "pe.attack_surface",
                        "python-attack-surface",
                        "우선 검토 대상 위험 API (단서)",
                        [
                            {
                                "api": match.api,
                                "dll": match.dll,
                                "category": match.category,
                                "risk": match.risk,
                                "cwe": match.cwe,
                            }
                            for match in surface.matches
                        ],
                    )
                )
        except (OSError, PeImportError) as exc:
            limitations.append(f"PE Import Table을 완료하지 못했습니다: {exc}")
        parsed_tls_callbacks = ()
        try:
            parsed_tls_callbacks = parse_tls_callbacks(target)
            tls_callbacks = list(parsed_tls_callbacks)
            if parsed_tls_callbacks:
                evidence.append(
                    Evidence(
                        "pe.tls_callbacks",
                        "python-pe-metadata",
                        "TLS Callback VA",
                        [f"0x{value:x}" for value in parsed_tls_callbacks],
                    )
                )
        except (OSError, PeImportError) as exc:
            limitations.append(f"PE TLS Directory를 완료하지 못했습니다: {exc}")
        parsed_runtime_functions = ()
        try:
            parsed_runtime_functions = parse_runtime_functions(target)
            runtime_functions = [item.to_dict() for item in parsed_runtime_functions]
            evidence.append(
                Evidence(
                    "pe.runtime_function_count",
                    "python-pe-pdata",
                    "x64 Runtime Function 수",
                    len(parsed_runtime_functions),
                )
            )
        except (OSError, PeRuntimeError) as exc:
            limitations.append(f"PE .pdata 함수 매핑을 완료하지 못했습니다: {exc}")
        try:
            load_config = parse_pe_load_config(target)
            if load_config is not None and load_config.present:
                evidence.append(
                    Evidence(
                        "pe.mitigations",
                        "python-pe-load-config",
                        "Exploit 완화 (Load Config)",
                        {
                            "stack_cookie": load_config.stack_cookie,
                            "safe_seh": load_config.safe_seh,
                            "safe_seh_handler_count": load_config.se_handler_count,
                            "control_flow_guard": load_config.control_flow_guard,
                            "guard_cf_function_count": load_config.guard_cf_function_count,
                            "guard_flags": (
                                list(load_config.guard_flags.names)
                                if load_config.guard_flags
                                else []
                            ),
                        },
                    )
                )
        except OSError as exc:
            limitations.append(f"PE Load Config를 완료하지 못했습니다: {exc}")
        flow_result = analyze_control_flow(
            disassembly, parsed_tls_callbacks, parsed_runtime_functions
        )
        control_flow = flow_result.to_dict()
        limitations.extend(flow_result.limitations)
        parsed_exports = ()
        parsed_strings = ()
        try:
            parsed_exports = parse_pe_exports(target)
            exports = [item.to_dict() for item in parsed_exports]
            all_parsed_strings = (
                ()
                if pe_metadata_failed
                else extract_pe_strings(target)
            )
            if pe_metadata_failed:
                limitations.append(
                    "PE 메타데이터 Payload 제외 범위를 안전하게 계산하지 못해 "
                    "일반 문자열 추출을 건너뛰었습니다."
                )
            parsed_strings = tuple(
                item
                for item in all_parsed_strings
                if not _overlaps_pe_metadata_payload(
                    item.offset,
                    len(item.value.encode(item.encoding)),
                    pe_metadata_payload_ranges,
                )
            )
            strings = [item.to_dict() for item in parsed_strings]
            string_result = analyze_strings(parsed_strings)
            string_analysis = string_result.to_dict()
            limitations.extend(string_result.limitations)
            evidence.extend(
                (
                    Evidence("pe.export_count", "python-pe-symbols", "Export 수", len(parsed_exports)),
                    Evidence("pe.string_count", "python-pe-symbols", "정적 문자열 수", len(parsed_strings)),
                    Evidence(
                        "pe.metadata_payload_string_exclusion_count",
                        "python-pe-metadata",
                        "메타데이터 Payload에서 제외한 문자열 수",
                        len(all_parsed_strings) - len(parsed_strings),
                    ),
                )
            )
        except (OSError, PeSymbolError) as exc:
            limitations.append(f"PE Export·문자열 분석을 완료하지 못했습니다: {exc}")
        xref_result = build_cross_references(
            disassembly, parsed_imports, control_flow, parsed_exports, parsed_strings
        )
        cross_references = xref_result.to_dict()
        limitations.extend(xref_result.limitations)
        api_hash_result = analyze_api_hashes(
            disassembly,
            control_flow,
            cross_references,
        )
        api_hash_analysis = api_hash_result.to_dict()
        limitations.extend(api_hash_result.limitations)
        evidence.extend(
            (
                Evidence(
                    "pe.api_hash_match_count",
                    "python-api-hash",
                    "API Hash 사전 일치 후보 수",
                    api_hash_result.match_count,
                ),
                Evidence(
                    "pe.api_hash_dictionary_sha256",
                    "python-api-hash",
                    "API Hash 내장 사전 SHA-256",
                    api_hash_result.dictionary["sha256"],
                ),
            )
        )
        role_result = analyze_function_roles(control_flow, cross_references, string_analysis)
        function_roles = role_result.to_dict()
        apply_function_roles(control_flow, role_result)
        limitations.extend(role_result.limitations)
        review_result = build_review_queue(cross_references, string_analysis, control_flow)
        review_queue = review_result.to_dict()
        limitations.extend(review_result.limitations)
        try:
            anti_result = analyze_anti_debug(
                target,
                parsed_imports,
                disassembly,
                parsed_tls_callbacks,
            )
            anti_debugging = anti_result.to_dict()
            evidence.append(
                Evidence(
                    "pe.anti_debug_assessment",
                    "static-anti-debug",
                    "정적 안티 디버깅 평가",
                    {
                        "assessment": anti_result.assessment,
                        "indicator_count": anti_result.indicator_count,
                    },
                )
            )
            limitations.extend(anti_result.limitations)
        except OSError as exc:
            limitations.append(f"정적 안티 디버깅 분석을 완료하지 못했습니다: {exc}")

    recommendations = _recommendations(classification.family, classification.kind)
    architecture = f" {classification.architecture}" if classification.architecture else ""
    pe_summary = " C 네이티브 PE 구조 분석도 완료했습니다." if pe_details_added else ""
    summary = (
        f"{classification.kind}{architecture} 파일로 식별했습니다. "
        f"대상을 실행하지 않고 읽기 전용 Quick Triage를 완료했습니다.{pe_summary}"
    )

    return AnalysisResult(
        schema_version="1.0",
        analysis_id=str(uuid.uuid4()),
        target_path=str(target),
        target_name=target.name,
        started_at=started_at,
        finished_at=utc_now(),
        summary=summary,
        classification=classification,
        scanner_backend=active_scanner.backend_name,
        evidence=evidence,
        findings=findings,
        recommendations=recommendations,
        limitations=limitations,
        disassembly=disassembly,
        imports=imports,
        anti_debugging=anti_debugging,
        api_hash_analysis=api_hash_analysis,
        pe_metadata=pe_metadata,
        tls_callbacks=tls_callbacks,
        control_flow=control_flow,
        cross_references=cross_references,
        exports=exports,
        strings=strings,
        string_analysis=string_analysis,
        review_queue=review_queue,
        packet_analysis=packet_analysis,
        har_analysis=har_analysis,
        openapi_analysis=openapi_analysis,
        graphql_analysis=graphql_analysis,
        runtime_functions=runtime_functions,
        function_roles=function_roles,
    )


def _overlaps_pe_metadata_payload(
    offset: int,
    size: int,
    ranges: tuple[PePayloadRange, ...],
) -> bool:
    end = offset + size
    return any(
        offset < item.file_offset + item.size and item.file_offset < end
        for item in ranges
    )


def _recommendations(family: str, kind: str) -> list[Recommendation]:
    if kind == "graphql":
        return [
            Recommendation(
                "graphql-contract-review",
                "Schema·Operation 계약 대조",
                "Root Field·Variable·Directive 표면과 승인된 Client Operation을 오프라인으로 대조합니다.",
                "오프라인·비파괴",
            ),
            Recommendation(
                "manual-proxy",
                "Resolver 권한·입력 경계 수동 검증",
                "우선순위 Mutation·Subscription·민감 Field를 승인된 Proxy 환경에서 실제 권한 동작과 대조합니다.",
                "능동 요청·명시적 범위와 승인 필요",
            ),
        ]
    if kind == "openapi":
        return [
            Recommendation(
                "contract-har-compare",
                "관찰 Traffic과 계약 대조",
                "HAR의 Method·Path·상태와 OpenAPI 계약의 선언·인증 경계를 비교합니다.",
                "오프라인·비파괴",
            ),
            Recommendation(
                "manual-proxy",
                "인증·입력 경계 수동 검증",
                "우선순위 Operation을 승인된 Proxy 환경에서 실제 권한·검증 동작과 대조합니다.",
                "능동 요청·명시적 범위와 승인 필요",
            ),
        ]
    if kind == "har":
        return [
            Recommendation(
                "manual-proxy",
                "Request 흐름 수동 재현",
                "HAR에서 우선순위가 높은 인증·Redirect·CORS 흐름을 승인된 Proxy 환경에서 검증합니다.",
                "능동 요청·명시적 범위와 승인 필요",
            ),
            Recommendation(
                "openapi-review",
                "API 계약 대조",
                "OpenAPI·GraphQL 계약과 관찰된 Method·Path·상태를 대조합니다.",
                "오프라인 계약 분석 가능",
            ),
        ]
    if family == "network-capture":
        return [
            Recommendation("wireshark.tshark", "심층 Protocol 분석", "TCP Stream과 상세 Protocol Field를 해석합니다.", "오프라인·비파괴"),
            Recommendation("zeek.zeek", "Network Metadata 분석", "Connection·DNS·HTTP·TLS Log를 생성합니다.", "오프라인·비파괴"),
            Recommendation("oisf.suricata", "IDS Rule 검사", "설치된 Rule Set으로 Alert 후보를 확인합니다.", "오프라인·비파괴"),
        ]
    if kind.startswith("pe"):
        return [
            Recommendation("mandiant.capa", "기능 분석", "실행 파일이 수행할 수 있는 행위를 규칙으로 식별합니다.", "정적·비파괴"),
            Recommendation("mandiant.floss", "난독화 문자열 복원", "일반 문자열 분석에서 보이지 않는 문자열을 찾습니다.", "정적·비파괴"),
            Recommendation("ghidra", "디컴파일", "중요 함수와 코드 흐름을 심층 분석합니다.", "시간 소요·비파괴"),
        ]
    if kind == "elf":
        return [
            Recommendation("checksec", "보호 기법 확인", "포너블 분석에 필요한 ELF 보호 설정을 확인합니다.", "정적·비파괴"),
            Recommendation("ghidra", "디컴파일", "함수와 코드 흐름을 심층 분석합니다.", "시간 소요·비파괴"),
            Recommendation("pwn-workspace", "Pwn 작업공간", "WSL2에 GDB와 분석용 실행 환경을 준비합니다.", "실행 전 사용자 확인"),
        ]
    if family in {"archive", "document"}:
        return [
            Recommendation("extract", "포함 객체 추출", "내부 파일과 포함 객체를 분리해 각각 분석합니다.", "정적·비파괴"),
            Recommendation("yara", "YARA 규칙 검사", "알려진 패턴과 사용자 규칙을 대조합니다.", "정적·비파괴"),
        ]
    return [
        Recommendation("yara", "YARA 규칙 검사", "알려진 패턴과 사용자 규칙을 대조합니다.", "정적·비파괴"),
        Recommendation("strings", "문자열 상세 분석", "문자열 내용과 관련 IOC 후보를 추출합니다.", "정적·비파괴"),
    ]
