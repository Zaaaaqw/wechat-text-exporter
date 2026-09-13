"""Desktop entry point and a deterministic, headless synthetic wizard smoke."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event

from .export_job import ExportJob, ExportJobError, ExportRequest, ProgressEvent
from .discovery import DiscoveryResult
from .gui import DEFAULT_ROOT, GuiStep, WizardController, WizardWindow
from .manifest_models import ExportSummary
from .pipeline import PipelinePhase


class _DemoJob:
    """Explicit fixture adapter; never constructed by the production path."""

    last_delivery: Path | None = None
    last_snapshot: Path | None = None

    def run(self, request: ExportRequest, progress, cancel: Event) -> ExportSummary:
        for phase in PipelinePhase:
            if cancel.is_set():
                raise ExportJobError("CANCELLED")
            progress(ProgressEvent(phase, message_count=3 if phase in (
                PipelinePhase.PARSED, PipelinePhase.EXPORTED, PipelinePhase.VERIFIED
            ) else 0, completed_shards=1 if phase in (
                PipelinePhase.PARSED, PipelinePhase.EXPORTED, PipelinePhase.VERIFIED
            ) else 0))
        self.last_delivery = request.export_root / "demo-fixture"
        self.last_snapshot = request.snapshot_root
        at = datetime(2024, 1, 1, tzinfo=timezone(timedelta(hours=8)))
        return ExportSummary("4.1.13.63", "synthetic-demo", 1, 1, 3,
                             at, at + timedelta(seconds=2), successful_shards=("demo.db",))


def run_demo_fixture() -> int:
    """Exercise controller and five-step state sequence without Tk or source IO."""
    controller = WizardController(_DemoJob(), DEFAULT_ROOT, process_names=lambda: ())
    controller.state.next()
    controller.state.next()
    account = Path("synthetic-demo-account")
    controller.state.on_inspection(DiscoveryResult(
        Path("Weixin.exe"), "4.1.13.63", 0, account.name,
        account, account / "db_storage",
    ))
    controller.start()
    assert controller.worker is not None
    controller.worker.join(timeout=5)
    controller.drain_events()
    if controller.worker.is_alive() or controller.state.step is not GuiStep.REPORT:
        print("DEMO_FAILED")
        return 1
    print("DEMO_OK: five-step wizard, synthetic conversations=2, messages=3")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="本地微信文字聊天导出")
    parser.add_argument("--demo-fixture", action="store_true",
                        help="无窗口、无真实账号读取的合成向导自检")
    args = parser.parse_args(argv)
    if args.demo_fixture:
        return run_demo_fixture()
    # Default ExportJob has no real-machine-validated schema profile. Its
    # PROFILE_UNVALIDATED gate remains active until Task 16 supplies evidence.
    WizardWindow(WizardController(ExportJob())).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
