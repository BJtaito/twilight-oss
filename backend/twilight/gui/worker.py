from __future__ import annotations

from threading import Condition, Event

from PySide6.QtCore import QThread, Signal

from twilight import __version__
from twilight.application import AnalysisRequest, execute_analysis
from twilight.control import AnalysisCancelledError
from twilight.recovery import build_failure_record
from twilight.updates import check_for_updates, stage_latest_update


class AnalysisWorker(QThread):
    result_ready = Signal(object)
    failed = Signal(object)
    cancelled = Signal()
    progress_changed = Signal(int, str)

    def __init__(self, request: AnalysisRequest, parent=None) -> None:
        super().__init__(parent)
        self.request = request
        self._cancel_event = Event()
        self._pause_condition = Condition()
        self._paused = False
        self._last_progress = 0
        self._last_stage = "분석 준비"

    def request_cancel(self) -> None:
        self._cancel_event.set()
        self.request_resume()

    def request_pause(self) -> None:
        with self._pause_condition:
            self._paused = True

    def request_resume(self) -> None:
        with self._pause_condition:
            self._paused = False
            self._pause_condition.notify_all()

    def is_paused(self) -> bool:
        with self._pause_condition:
            return self._paused

    def _pause_checkpoint(self) -> None:
        with self._pause_condition:
            while self._paused and not self._cancel_event.is_set():
                self._pause_condition.wait(timeout=0.2)

    def _progress(self, percent: int, stage: str) -> None:
        self._last_progress = max(0, min(100, int(percent)))
        self._last_stage = str(stage)
        self.progress_changed.emit(self._last_progress, self._last_stage)

    def run(self) -> None:
        try:
            result = execute_analysis(
                self.request,
                progress=self._progress,
                cancelled=self._cancel_event.is_set,
                paused=self._pause_checkpoint,
            )
        except AnalysisCancelledError:
            self.cancelled.emit()
            return
        except Exception as exc:  # GUI boundary: preserve a bounded recovery record
            self.failed.emit(
                build_failure_record(
                    status="failed",
                    summary=str(exc),
                    error_type=type(exc).__name__,
                    stage=self._last_stage,
                    progress_percent=self._last_progress,
                )
            )
            return
        self.result_ready.emit(result)


class UpdateWorker(QThread):
    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        operation: str,
        *,
        destination=None,
        approve_network: bool,
        approve_download: bool = False,
        approve_package_trust: bool = False,
        approve_package_revocation_network: bool = False,
        expected_trust_policy_sha256: str | None = None,
        expected_release_metadata_sha256: str | None = None,
        stable_only: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        if operation not in {"check", "stage"}:
            raise ValueError("unknown Trusted Update operation")
        self.operation = operation
        self.destination = destination
        self.approve_network = approve_network
        self.approve_download = approve_download
        self.approve_package_trust = approve_package_trust
        self.approve_package_revocation_network = (
            approve_package_revocation_network
        )
        self.expected_trust_policy_sha256 = expected_trust_policy_sha256
        self.expected_release_metadata_sha256 = (
            expected_release_metadata_sha256
        )
        self.include_prerelease = False if stable_only else None

    def run(self) -> None:
        try:
            if self.operation == "check":
                document = check_for_updates(
                    __version__,
                    approve_network=self.approve_network,
                    include_prerelease=self.include_prerelease,
                )
            else:
                document = stage_latest_update(
                    __version__,
                    self.destination,
                    approve_network=self.approve_network,
                    approve_download=self.approve_download,
                    approve_package_trust=self.approve_package_trust,
                    approve_package_revocation_network=(
                        self.approve_package_revocation_network
                    ),
                    expected_trust_policy_sha256=(
                        self.expected_trust_policy_sha256
                    ),
                    expected_release_metadata_sha256=(
                        self.expected_release_metadata_sha256
                    ),
                    include_prerelease=self.include_prerelease,
                )
        except Exception as exc:  # GUI boundary: report without traceback
            self.failed.emit(str(exc))
            return
        self.result_ready.emit(document)
