import time
from dataclasses import dataclass, field
from typing import Dict
from contextlib import contextmanager


@dataclass
class LatencyReport:
    stage_times: Dict[str, float] = field(default_factory=dict)

    @property
    def total_ms(self) -> float:
        return sum(self.stage_times.values())

    def summary(self) -> str:
        lines = []
        for stage, ms in self.stage_times.items():
            lines.append(f"  {stage}: {ms:.3f} ms")
        lines.append(f"  TOTAL: {self.total_ms:.3f} ms")
        return "\n".join(lines)


class LatencyMonitor:

    def __init__(self):
        self._report = LatencyReport()

    @contextmanager
    def measure(self, stage_name: str):
        start = time.perf_counter()
        yield
        elapsed_ms = (time.perf_counter() - start) * 1000
        self._report.stage_times[stage_name] = elapsed_ms

    @property
    def report(self) -> LatencyReport:
        return self._report

    def reset(self):
        self._report = LatencyReport()
