from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class StringInsight:
    address: int
    value: str
    category: str
    risk: str
    interpretation: str
    uncertainty: str


@dataclass(frozen=True, slots=True)
class StringAnalysisResult:
    insights: tuple[StringInsight, ...]
    category_counts: dict[str, int]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "insights": [asdict(item) for item in self.insights],
            "category_counts": dict(self.category_counts),
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


def analyze_strings(
    strings: Iterable[Any], *, max_insights: int = 10_000
) -> StringAnalysisResult:
    if not 1 <= max_insights <= 100_000:
        raise ValueError("max_insights must be from 1 to 100000")
    insights: list[StringInsight] = []
    counts: dict[str, int] = {}
    for item in strings:
        record = item if isinstance(item, dict) else item.to_dict()
        value = str(record.get("value", "")).strip()
        if not value:
            continue
        classification = _classify(value)
        if classification is None:
            continue
        category, risk, interpretation, uncertainty = classification
        insights.append(
            StringInsight(
                int(record.get("address", 0)), value, category, risk,
                interpretation, uncertainty,
            )
        )
        counts[category] = counts.get(category, 0) + 1
        if len(insights) >= max_insights:
            return StringAnalysisResult(tuple(insights), counts, True, _LIMITATIONS)
    return StringAnalysisResult(tuple(insights), counts, False, _LIMITATIONS)


def _classify(value: str) -> tuple[str, str, str, str] | None:
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        try:
            parsed = urlsplit(value)
            if parsed.hostname:
                risk = "medium" if parsed.scheme == "http" else "low"
                return "url", risk, "외부 통신·다운로드·서비스 주소 후보입니다.", "문자열만으로 실제 네트워크 접근 여부를 확정할 수 없습니다."
        except ValueError:
            pass
    try:
        ipaddress.ip_address(value.strip("[]"))
        return "ip-address", "low", "네트워크 대상 또는 바인딩 주소 후보입니다.", "문서·예제·로컬 설정 값일 수도 있습니다."
    except ValueError:
        pass
    if lowered.startswith(("hkey_", "hkcu\\", "hklm\\", "hkcr\\", "hku\\")):
        return "registry", "medium", "Windows Registry 접근 대상 후보입니다.", "읽기·쓰기·지속성 목적은 호출 코드 확인이 필요합니다."
    if re.match(r"^[a-z]:\\", value, re.IGNORECASE) or value.startswith("\\\\"):
        return "file-path", "low", "Windows 파일 또는 네트워크 경로 후보입니다.", "정상 리소스 경로일 수 있으며 접근 행위는 확인되지 않았습니다."
    if "powershell" in lowered or re.search(r"\bpwsh(?:\.exe)?\b", lowered):
        return "powershell", "high", "PowerShell 실행 또는 명령 구성 후보입니다.", "실제 실행을 확정할 수 없으며 관리·설치 기능일 가능성도 있어 호출 흐름과 인자를 함께 확인해야 합니다."
    if re.search(r"(?:^|\s)(?:cmd(?:\.exe)?\s+/c|rundll32(?:\.exe)?|regsvr32(?:\.exe)?)(?:\s|$)", lowered):
        return "command-line", "high", "Windows 명령 실행 문자열 후보입니다.", "문자열 존재만으로 프로세스 실행을 확정할 수 없습니다."
    if re.search(r"\b(?:password|passwd|api[_-]?key|secret|token)\b", lowered):
        return "credential-term", "medium", "자격증명·비밀 값과 관련된 이름 후보입니다.", "실제 비밀 값이 아니라 UI 문구나 변수명일 수 있습니다."
    if "-----begin " in lowered and " key-----" in lowered:
        return "key-material", "high", "PEM 형식 Key Material 표식 후보입니다.", "공개키·테스트 데이터일 수 있으므로 전체 객체 확인이 필요합니다."
    return None


_LIMITATIONS = (
    "문자열 패턴 기반 후보 분류이며 실제 코드 실행·데이터 흐름을 증명하지 않습니다.",
    "난독화·암호화·런타임 생성 문자열은 정적 추출에서 누락될 수 있습니다.",
)
