from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class InputTestResult:
    name: str
    expected: Literal["accepted", "rejected"]
    actual: Literal["accepted", "rejected", "changed", "error"]
    detail: str = ""

    @property
    def passed(self) -> bool:
        return self.expected == self.actual
