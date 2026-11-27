from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from twilight.application import AnalysisRequest, AnalysisOutput
from twilight.analysis_policy import snapshot_for_request
from twilight.history_comparison import (
    build_history_comparison,
    extract_target_sha256,
    no_baseline_comparison,
)
from twilight.recovery import build_failure_record
from twilight.evidence_schema import require_compatible_document
from twilight.serialization import restore_analysis_output


MAX_BASELINE_SCAN = 200
_TARGET_SHA256_PATTERN = re.compile(
    r'"target_sha256"\s*:\s*"([0-9a-fA-F]{64})"'
)


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    id: str
    target: str
    status: str
    created_at: str
    summary: str
    path: Path
    target_sha256: str = ""


class HistoryStore:
    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).expanduser().resolve() / "history"

    def record_success(
        self, request: AnalysisRequest, result: AnalysisOutput
    ) -> HistoryEntry:
        current_document = result.to_dict()
        target_sha256 = extract_target_sha256(current_document)
        baseline = self._find_baseline(target_sha256) if target_sha256 else None
        comparison = (
            build_history_comparison(
                baseline, current_document, target_sha256=target_sha256
            )
            if baseline is not None
            else no_baseline_comparison(current_document, target_sha256)
        )
        primary = getattr(result, "primary", result)
        primary.history_comparison = comparison
        document = {
            "schema_version": "1.0",
            "id": str(uuid.uuid4()),
            "target": request.target,
            "status": "completed",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "summary": result.summary,
            "target_sha256": target_sha256,
            "request": _request_snapshot(request),
            "result": result.to_dict(),
        }
        return self._write(document)

    def record_terminal(
        self,
        request: AnalysisRequest,
        *,
        status: str,
        summary: str,
        failure: Mapping[str, object] | None = None,
    ) -> HistoryEntry:
        if status not in {"cancelled", "failed"}:
            raise ValueError("terminal history status must be cancelled or failed")
        failure_document = (
            dict(failure)
            if isinstance(failure, Mapping)
            else build_failure_record(status=status, summary=summary)
        )
        document = {
            "schema_version": "1.0",
            "id": str(uuid.uuid4()),
            "target": request.target,
            "status": status,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "request": _request_snapshot(request),
            "failure": failure_document,
        }
        return self._write(document)

    def list(self, *, limit: int = 100) -> list[HistoryEntry]:
        if not self.root.exists():
            return []
        entries: list[HistoryEntry] = []
        for path in self.root.glob("*.json"):
            try:
                entries.append(self._entry(_read_history_document(path), path))
            except (OSError, ValueError):
                continue
        entries.sort(key=lambda item: item.created_at, reverse=True)
        return entries[: max(0, limit)]

    @staticmethod
    def load(entry: HistoryEntry) -> dict[str, Any]:
        return _read_history_document(entry.path)

    @staticmethod
    def restore(entry: HistoryEntry) -> AnalysisOutput:
        return HistoryStore.restore_document(HistoryStore.load(entry))

    @staticmethod
    def restore_document(document: dict[str, Any]) -> AnalysisOutput:
        """Restore the same snapshot that was loaded for display."""
        require_compatible_document(
            document,
            expected_families=("history-entry",),
        )
        result = document.get("result")
        if not isinstance(result, dict):
            raise ValueError(
                "history entry does not contain a completed analysis result"
            )
        return restore_analysis_output(result)

    def _write(self, document: dict[str, Any]) -> HistoryEntry:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.root / (
            f"{document['created_at'].replace(':', '')}-{document['id']}.json"
        )
        temporary = path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(temporary, path)
        return self._entry(document, path)

    def _find_baseline(self, target_sha256: str) -> dict[str, Any] | None:
        if not target_sha256 or not self.root.is_dir():
            return None
        paths = sorted(self.root.glob("*.json"), reverse=True)
        for path in paths[:MAX_BASELINE_SCAN]:
            digest_hint = self._digest_hint(path)
            if digest_hint and digest_hint != target_sha256:
                continue
            try:
                document = _read_history_document(path)
            except (OSError, ValueError):
                continue
            if (
                document.get("status") != "completed"
                or not isinstance(document.get("result"), dict)
            ):
                continue
            if extract_target_sha256(document) == target_sha256:
                return document
        return None

    @staticmethod
    def _digest_hint(path: Path) -> str:
        try:
            with path.open("r", encoding="utf-8") as stream:
                prefix = stream.read(16_384)
        except (OSError, UnicodeError):
            return ""
        match = _TARGET_SHA256_PATTERN.search(prefix)
        return match.group(1).casefold() if match else ""

    @staticmethod
    def _entry(document: dict[str, Any], path: Path) -> HistoryEntry:
        values = [
            document.get(key)
            for key in ("id", "target", "status", "created_at", "summary")
        ]
        if any(not isinstance(value, str) for value in values):
            raise ValueError("history metadata is invalid")
        if document["status"] not in ("completed", "failed", "cancelled"):
            raise ValueError("history status is invalid")
        return HistoryEntry(
            *values,
            path,
            target_sha256=extract_target_sha256(document),
        )


def _read_history_document(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except RecursionError as exc:
        raise ValueError("history document is nested too deeply") from exc
    if not isinstance(document, dict):
        raise ValueError("history document root must be an object")
    return document


def _request_snapshot(request: AnalysisRequest) -> dict[str, object]:
    policy = request.policy_snapshot or snapshot_for_request(request)
    return {
        "require_native": request.require_native,
        "map_site": request.map_site,
        "with_recommended": request.with_recommended,
        "plugin_ids": list(request.plugin_ids),
        "verify_authenticode_offline": request.verify_authenticode_offline,
        "approve_authenticode_trust": request.approve_authenticode_trust,
        "check_authenticode_revocation_online": (
            request.check_authenticode_revocation_online
        ),
        "approve_authenticode_network": request.approve_authenticode_network,
        "decompile_with_ghidra": request.decompile_with_ghidra,
        "ghidra_max_functions": request.ghidra_max_functions,
        "dynamic_sandbox": request.dynamic_sandbox,
        "dynamic_vm_agent": request.dynamic_vm_agent,
        "vm_agent_profile": (
            str(request.vm_agent_profile)
            if request.vm_agent_profile is not None
            else None
        ),
        "approve_dynamic_execution": request.approve_dynamic_execution,
        "dynamic_anti_debug_observation": (
            request.dynamic_anti_debug_observation
        ),
        "approve_dynamic_anti_debug_observation": (
            request.approve_dynamic_anti_debug_observation
        ),
        "dynamic_allow_network": request.dynamic_allow_network,
        "dynamic_duration_seconds": request.dynamic_duration_seconds,
        "dynamic_use_sysmon": request.dynamic_use_sysmon,
        "accept_sysmon_eula": request.accept_sysmon_eula,
        "sysmon_executable": (
            str(request.sysmon_executable)
            if request.sysmon_executable is not None
            else None
        ),
        "approve_network": request.approve_network,
        "allow_private_target": request.allow_private_target,
        "max_redirects": request.max_redirects,
        "crawl_max_pages": request.crawl_max_pages,
        "crawl_max_depth": request.crawl_max_depth,
        "approve_risk": request.approve_risk,
        "approve_isolated_execution": request.approve_isolated_execution,
        "analysis_policy": policy,
        "policy_digest": policy["policy_digest"],
        "run_configuration_digest": policy["run_configuration_digest"],
        "replay_requires_fresh_approval": True,
    }
