"""Append-only JSONL audit log."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Any

from cloakagent.audit.events import AuditEvent, Stage
from cloakagent.core.types import BoundaryMode, MinimizationStrategy


class AuditLog:
    """Writes one JSON object per line, flushed immediately.

    Immediate flushing is deliberate. A crash mid-task must still leave a record
    of what crossed the boundary before it; a buffered log that loses the final
    events would lose exactly the ones worth having.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        run_id: str | None = None,
        boundary_mode: BoundaryMode = BoundaryMode.ENFORCED,
        strategy: MinimizationStrategy | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.boundary_mode = boundary_mode
        self.strategy = strategy
        self.task_id = "unassigned"
        self._fh = self.path.open("a", encoding="utf-8")
        self._counts: dict[Stage, int] = {}

    # -- lifecycle --------------------------------------------------------- #

    def begin_task(self, task_id: str, task: str, config: dict[str, Any]) -> None:
        self.task_id = task_id
        self.record(Stage.TASK_START, 0, {"task": task, "config": config})

    def end_task(self, *, success: bool, steps: int, reason: str = "") -> None:
        self.record(
            Stage.TASK_END,
            steps,
            {"success": success, "steps": steps, "reason": reason},
        )

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # -- recording --------------------------------------------------------- #

    def record(
        self,
        stage: Stage,
        step: int,
        data: dict[str, Any] | None = None,
        *,
        duration_ms: float | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            run_id=self.run_id,
            task_id=self.task_id,
            step=step,
            stage=stage,
            duration_ms=duration_ms,
            boundary_mode=self.boundary_mode,
            strategy=self.strategy,
            data=data or {},
        )
        self._fh.write(event.model_dump_json() + "\n")
        self._fh.flush()
        self._counts[stage] = self._counts.get(stage, 0) + 1
        return event

    @contextmanager
    def timed(
        self, stage: Stage, step: int, data: dict[str, Any] | None = None
    ) -> Iterator[dict[str, Any]]:
        """Record `stage` with its wall-clock duration.

        Yields a mutable dict the caller fills in during the block, so a stage can
        report results it only learns at the end. This is where the per-stage
        latency-overhead metric comes from -- no separate instrumentation.
        """
        payload = dict(data or {})
        started = time.perf_counter()
        try:
            yield payload
        finally:
            elapsed = (time.perf_counter() - started) * 1000.0
            self.record(stage, step, payload, duration_ms=elapsed)

    def count(self, stage: Stage) -> int:
        return self._counts.get(stage, 0)

    # -- reading ----------------------------------------------------------- #

    @staticmethod
    def read(path: Path | str) -> list[AuditEvent]:
        """Load events from a log file, skipping unparseable lines.

        Tolerant by design: a truncated final line from an interrupted run should
        not make the preceding events unreadable.
        """
        events: list[AuditEvent] = []
        p = Path(path)
        if not p.exists():
            return events
        with p.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(AuditEvent.model_validate(json.loads(line)))
                except Exception:
                    continue
        return events
