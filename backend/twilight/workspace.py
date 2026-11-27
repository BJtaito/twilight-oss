from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from twilight.workspace_database import WorkspaceDatabase, WorkspaceDatabaseError


@dataclass(frozen=True, slots=True)
class WorkspaceSnapshot:
    root: str
    name: str
    history_count: int
    run_count: int
    case_count: int
    report_count: int
    dynamic_session_count: int
    fuzz_job_count: int
    directories: tuple[str, ...]
    database_path: str
    index_status: str
    index_count: int
    indexed_at: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class WorkspaceLayout:
    DIRECTORY_NAMES = (
        "history",
        "runs",
        "dynamic",
        "fuzzing",
        "cases",
        "reports",
        "exports",
        "annotations",
    )

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).expanduser().resolve()

    def initialize(self) -> WorkspaceSnapshot:
        self.root.mkdir(parents=True, exist_ok=True)
        for name in self.DIRECTORY_NAMES:
            (self.root / name).mkdir(exist_ok=True)
        metadata_path = self.root / "workspace.json"
        if not metadata_path.exists():
            document = {
                "schema_version": "1.0",
                "name": self.root.name or "TWILIGHT Workspace",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "purpose": "TWILIGHT analysis workspace",
                "directories": {
                    "history": "완료·실패·취소 분석 이력",
                    "runs": "외부 플러그인 실행별 원본 로그",
                    "dynamic": "Windows Sandbox·VM Agent 격리 실행 세션과 Telemetry",
                    "fuzzing": "실행과 분리된 Fuzzing Job·Corpus·Crash 기록",
                    "cases": "여러 분석을 묶은 사건 파일",
                    "reports": "HTML/PDF 조사 보고서",
                    "exports": "수동 내보내기 산출물",
                    "annotations": "파일 SHA-256별 함수 별칭과 코드 형광 마커",
                },
            }
            temporary = metadata_path.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.replace(temporary, metadata_path)
        try:
            WorkspaceDatabase(self.root).initialize()
        except (OSError, ValueError, WorkspaceDatabaseError):
            pass
        return self.snapshot()

    def snapshot(self) -> WorkspaceSnapshot:
        index = WorkspaceDatabase(self.root).inspect()
        return WorkspaceSnapshot(
            root=str(self.root),
            name=self._name(),
            history_count=_count(self.root / "history", "*.json"),
            run_count=_count_directories(self.root / "runs"),
            case_count=_count(self.root / "cases", "*.json"),
            report_count=_count(self.root / "reports", "*.html"),
            dynamic_session_count=_count_directories(self.root / "dynamic"),
            fuzz_job_count=_count_directories(self.root / "fuzzing"),
            directories=tuple(str(self.root / name) for name in self.DIRECTORY_NAMES),
            database_path=index.database_path,
            index_status=(
                "healthy"
                if index.healthy and index.fresh
                else "stale"
                if index.healthy
                else "missing"
                if not index.exists
                else "invalid"
            ),
            index_count=index.record_count,
            indexed_at=index.indexed_at,
        )

    def default_case_path(self, filename: str = "investigation.twilight-case.json") -> Path:
        return self.root / "cases" / filename

    def default_report_path(self, filename: str) -> Path:
        return self.root / "reports" / filename

    def default_export_path(self, filename: str) -> Path:
        return self.root / "exports" / filename

    def _name(self) -> str:
        try:
            document = json.loads((self.root / "workspace.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return self.root.name or "TWILIGHT Workspace"
        name = document.get("name") if isinstance(document, dict) else None
        return str(name) if name else self.root.name or "TWILIGHT Workspace"


def _count(root: Path, pattern: str) -> int:
    if not root.is_dir():
        return 0
    return sum(1 for path in root.glob(pattern) if path.is_file())


def _count_directories(root: Path) -> int:
    if not root.is_dir():
        return 0
    return sum(1 for path in root.iterdir() if path.is_dir())
