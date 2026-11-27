from __future__ import annotations

from collections.abc import Callable


class AnalysisCancelledError(RuntimeError):
    """Raised when a cooperative analysis cancellation is requested."""


CancelCheck = Callable[[], bool]
ProgressCallback = Callable[[int, str], None]
PauseCheckpoint = Callable[[], None]


def check_cancel(cancelled: CancelCheck | None) -> None:
    if cancelled is not None and cancelled():
        raise AnalysisCancelledError("사용자가 분석 취소를 요청했습니다.")


def checkpoint(
    paused: PauseCheckpoint | None,
    cancelled: CancelCheck | None,
) -> None:
    check_cancel(cancelled)
    if paused is not None:
        paused()
    check_cancel(cancelled)


def report(progress: ProgressCallback | None, percent: int, stage: str) -> None:
    if progress is not None:
        progress(max(0, min(100, percent)), stage)
