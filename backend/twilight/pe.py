from __future__ import annotations

from twilight.models import Confidence, Evidence, Finding, Severity
from twilight.native import NativePeResult, NativePeSection


IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

TW_PE_WARNING_TRUNCATED_SECTION = 0x00000001
TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS = 0x00000002
TW_PE_WARNING_OVERLAPPING_RAW_SECTIONS = 0x00000004
TW_PE_WARNING_ZERO_SECTIONS = 0x00000008
TW_PE_WARNING_INVALID_ALIGNMENT = 0x00000010
TW_PE_WARNING_INVALID_CERTIFICATE_TABLE = 0x00000020
TW_PE_WARNING_ENTROPY_SAMPLED = 0x00000040

_SUBSYSTEMS = {
    0: "unknown",
    1: "native",
    2: "windows-gui",
    3: "windows-console",
    7: "posix-console",
    9: "windows-ce-gui",
    10: "efi-application",
    11: "efi-boot-service-driver",
    12: "efi-runtime-driver",
    13: "efi-rom",
    14: "xbox",
    16: "windows-boot-application",
}

_WARNING_NAMES = {
    TW_PE_WARNING_TRUNCATED_SECTION: "파일 범위를 벗어나는 Section Raw Data",
    TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS: "Section 밖의 Entry Point",
    TW_PE_WARNING_OVERLAPPING_RAW_SECTIONS: "서로 겹치는 Section Raw Data",
    TW_PE_WARNING_ZERO_SECTIONS: "Section이 없는 PE",
    TW_PE_WARNING_INVALID_ALIGNMENT: "0으로 설정된 Section/File Alignment",
    TW_PE_WARNING_INVALID_CERTIFICATE_TABLE: "파일 범위를 벗어나는 인증서 테이블",
    TW_PE_WARNING_ENTROPY_SAMPLED: "Entropy를 일부 구간만 샘플링함(읽기 예산 초과)",
}


def explain_pe(result: NativePeResult) -> tuple[list[Evidence], list[Finding], list[str]]:
    sections = [_section_value(section) for section in result.sections]
    protections = {
        "aslr": bool(result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        "dep_nx": bool(result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        "control_flow_guard": bool(
            result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF
        ),
        "high_entropy_va": bool(
            result.dll_characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
        ),
    }
    warnings = [
        name for flag, name in _WARNING_NAMES.items() if result.warning_flags & flag
    ]
    evidence = [
        Evidence(
            "pe.format",
            "c-native-pe",
            "PE 형식",
            "PE32+" if result.optional_magic == 0x20B else "PE32",
        ),
        Evidence(
            "pe.entry_point_rva",
            "c-native-pe",
            "Entry Point RVA",
            f"0x{result.entry_point_rva:08x}",
        ),
        Evidence(
            "pe.image_base",
            "c-native-pe",
            "Image Base",
            f"0x{result.image_base:x}",
        ),
        Evidence(
            "pe.subsystem",
            "c-native-pe",
            "Subsystem",
            _SUBSYSTEMS.get(result.subsystem, f"unknown-{result.subsystem}"),
        ),
        Evidence("pe.protections", "c-native-pe", "선언된 보호 기법", protections),
        Evidence("pe.sections", "c-native-pe", "Section 구조", sections),
        Evidence("pe.overlay_size", "c-native-pe", "Overlay 크기", result.overlay_size),
        Evidence("pe.parser_warnings", "c-native-pe", "PE 구조 경고", warnings),
    ]

    findings: list[Finding] = []
    missing = [
        label
        for key, label in (
            ("aslr", "ASLR"),
            ("dep_nx", "DEP/NX"),
            ("control_flow_guard", "Control Flow Guard"),
        )
        if not protections[key]
    ]
    if missing:
        findings.append(
            Finding(
                "pe-missing-mitigations",
                "일부 현대적 보호 기법이 선언되지 않음",
                Severity.LOW,
                Confidence.HIGH,
                f"PE Optional Header에서 {', '.join(missing)} 플래그가 확인되지 않았습니다.",
                "해당 바이너리를 실행할 때 메모리 손상 취약점의 악용 난이도를 높이는 보호가 제한될 수 있습니다.",
                "플래그 부재만으로 취약점이나 악성 여부를 의미하지 않으며, 구형 도구체인·드라이버·특수 목적 바이너리일 수 있습니다.",
                ("pe.protections",),
            )
        )

    writable_executable = [
        section.name
        for section in result.sections
        if section.characteristics & IMAGE_SCN_MEM_WRITE
        and section.characteristics & IMAGE_SCN_MEM_EXECUTE
    ]
    if writable_executable:
        findings.append(
            Finding(
                "pe-writable-executable-sections",
                "쓰기와 실행이 동시에 가능한 Section",
                Severity.MEDIUM,
                Confidence.HIGH,
                f"다음 Section이 Writable+Executable로 선언되었습니다: {', '.join(writable_executable)}.",
                "코드가 실행 가능한 메모리에 쓰기를 허용하면 악용 완화가 약해지며, 패커나 자체 수정 코드에서도 나타날 수 있습니다.",
                "Section 권한만으로 실제 런타임 행위나 악성 의도를 확정할 수 없습니다.",
                ("pe.sections",),
            )
        )

    high_entropy = [
        section.name
        for section in result.sections
        if section.raw_size >= 1024 and section.entropy >= 7.2
    ]
    if high_entropy:
        findings.append(
            Finding(
                "pe-high-entropy-sections",
                "높은 엔트로피의 PE Section",
                Severity.INFO,
                Confidence.MEDIUM,
                f"다음 Section의 엔트로피가 7.2/8.0 이상입니다: {', '.join(high_entropy)}.",
                "압축·암호화·패킹된 데이터 또는 리소스가 포함됐을 가능성이 있습니다.",
                "엔트로피는 내용의 무작위성만 측정하며 패킹이나 악성 여부를 단독으로 판정하지 못합니다.",
                ("pe.sections",),
            )
        )

    if result.overlay_size > 0:
        findings.append(
            Finding(
                "pe-overlay",
                "PE Image 뒤의 추가 데이터",
                Severity.INFO,
                Confidence.HIGH,
                f"Section 및 유효한 인증서 테이블 뒤에 {result.overlay_size}바이트가 남아 있습니다.",
                "설치 데이터, 압축 Payload, 설정 또는 다른 첨부 데이터일 수 있어 별도 추출 분석 가치가 있습니다.",
                "Overlay는 정상 설치 프로그램과 자기 압축 파일에서도 흔하며 그 존재만으로 의심 파일을 의미하지 않습니다.",
                ("pe.overlay_size",),
            )
        )

    if warnings:
        findings.append(
            Finding(
                "pe-structural-warnings",
                "비정상적인 PE 구조",
                Severity.MEDIUM,
                Confidence.HIGH,
                "; ".join(warnings),
                "손상된 파일, 비표준 링커 출력 또는 분석 방해를 위한 Header 조작 가능성을 확인해야 합니다.",
                "정적 구조 경고는 Windows Loader의 실제 수용 여부를 대신하지 않으며 대상을 실행하지 않았습니다.",
                ("pe.parser_warnings",),
            )
        )

    limitations = [
        "Import 함수, Resource 내용, 서명 신뢰 체인과 디컴파일 결과는 이 PE 구조 단계에서 확인하지 않았습니다.",
        "Section 엔트로피와 권한은 정적 Header 기준이며 런타임 메모리 권한 변경은 반영하지 않습니다.",
    ]
    return evidence, findings, limitations


def _section_value(section: NativePeSection) -> dict[str, object]:
    return {
        "name": section.name,
        "virtual_address": f"0x{section.virtual_address:08x}",
        "virtual_size": section.virtual_size,
        "raw_offset": section.raw_offset,
        "raw_size": section.raw_size,
        "entropy": round(section.entropy, 6),
        "permissions": _section_permissions(section.characteristics),
        "characteristics": f"0x{section.characteristics:08x}",
        "truncated": section.is_truncated,
    }


def _section_permissions(characteristics: int) -> str:
    return "".join(
        (
            "R" if characteristics & IMAGE_SCN_MEM_READ else "-",
            "W" if characteristics & IMAGE_SCN_MEM_WRITE else "-",
            "X" if characteristics & IMAGE_SCN_MEM_EXECUTE else "-",
        )
    )
