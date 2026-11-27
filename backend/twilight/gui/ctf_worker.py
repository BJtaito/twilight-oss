from __future__ import annotations

from PySide6.QtCore import QThread, Signal

from twilight.ctf_agent import CtfCopilotAgent
from twilight.ctf_model import LocalCtfModelClient, LocalModelProfile
from twilight.ctf_solver import SolverDraft, run_solver_subprocess
from twilight.ctf_tools import CtfToolSession


class CtfCopilotWorker(QThread):
    """Run the local model and read-only Tool API away from the Qt UI thread."""

    event_ready = Signal(object)
    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        primary: object,
        profile: LocalModelProfile,
        question: str,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.primary = primary
        self.profile = profile
        self.question = question

    def run(self) -> None:
        try:
            tools = CtfToolSession(self.primary)
            model = LocalCtfModelClient(self.profile)
            result = CtfCopilotAgent(model, tools).run(
                self.question,
                event_callback=self.event_ready.emit,
            )
        except Exception as exc:  # GUI boundary: do not expose a traceback
            self.failed.emit(str(exc)[:2_000])
            return
        self.result_ready.emit(result)


class CtfSolverWorker(QThread):
    """Execute one explicitly approved Solver Draft outside the GUI process."""

    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        draft: SolverDraft,
        *,
        timeout_seconds: int = 10,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.draft = draft
        self.timeout_seconds = timeout_seconds

    def run(self) -> None:
        try:
            result = run_solver_subprocess(
                self.draft,
                timeout_seconds=self.timeout_seconds,
            )
        except Exception as exc:  # GUI boundary: do not expose a traceback
            self.failed.emit(str(exc)[:2_000])
            return
        self.result_ready.emit(result)
