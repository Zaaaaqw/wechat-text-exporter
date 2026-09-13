"""Headless contracts for the five-step desktop wizard."""

from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Thread
import time
import os

import pytest

from wtx.export_job import ExportJobError, ProgressEvent
from wtx.discovery import DiscoveryResult
from wtx.manifest_models import ExportSummary
from wtx.messages import ShardDiagnostic
from wtx.pipeline import PipelinePhase
from wtx.gui import GuiStep, WizardState, WizardController, WizardWindow, DEFAULT_ROOT, environment_summary
from wtx.main import main


def _inspected(state: WizardState, account_root: Path) -> None:
    state.on_inspection(DiscoveryResult(
        Path("Weixin.exe"), "4.1.13.63", 7, "fixture-account",
        account_root, account_root / "db_storage",
    ))


def test_gui_accepts_411365_discovery_without_collapsing_version_label(tmp_path):
    state = WizardState()
    state.on_inspection(DiscoveryResult(
        Path("Weixin.exe"), "4.1.13.65", 65, "fixture-account",
        tmp_path, tmp_path / "db_storage",
    ))
    assert state.environment_ok
    assert state.detected_version == "4.1.13.65"
    assert "4.1.13.63、4.1.13.65" in state.render_text()


def test_step_order_buttons_and_manual_directory(tmp_path: Path) -> None:
    state = WizardState()
    assert [step.value for step in GuiStep] == [
        "environment", "account", "snapshot", "export", "report"
    ]
    assert state.step is GuiStep.ENVIRONMENT
    assert state.can_next and not state.can_start
    state.next()
    assert state.step is GuiStep.ACCOUNT
    assert not state.can_start
    with pytest.raises(ValueError):
        state.select_account(tmp_path)
    assert state.diagnostic_code == "DATABASE_STORAGE_NOT_FOUND"
    for role in ("contact", "message", "session"):
        (tmp_path / "db_storage" / role).mkdir(parents=True)
    state.select_account(tmp_path)
    assert state.manual_account_root == tmp_path
    _inspected(state, tmp_path)
    state.next()
    assert state.step is GuiStep.SNAPSHOT and state.can_start
    assert DEFAULT_ROOT == Path(r"D:\WeChatTextExporter")


def test_progress_wait_cancel_retry_and_private_render(tmp_path: Path) -> None:
    state = WizardState()
    state.next()
    state.next()
    _inspected(state, tmp_path)
    state.start()
    assert state.step is GuiStep.SNAPSHOT and state.running and not state.can_start
    state.on_progress(ProgressEvent(PipelinePhase.ACCESS_READY))
    assert state.waiting_for_exit and "微信" in state.status_text
    state.on_progress(ProgressEvent(PipelinePhase.SNAPSHOT_READY))
    assert state.step is GuiStep.EXPORT and not state.waiting_for_exit
    state.on_progress(ProgressEvent(PipelinePhase.PARSED, message_count=7, completed_shards=2))
    assert state.message_count == 7
    assert "已完成消息分片：2" in state.render_text()
    assert "✓ 解析消息分片" in state.render_text()
    assert "○ 生成校验清单" in state.render_text()
    state.cancel()
    assert state.cancelling and state.running
    (tmp_path / "snapshot.json").write_text("{}", encoding="utf-8")
    state.on_error(ExportJobError("CANCELLED"), snapshot_root=tmp_path)
    assert not state.running and state.can_retry_snapshot
    state.retry_from_snapshot()
    assert state.step is GuiStep.SNAPSHOT and state.running
    secret = "1234567890abcdef1234567890abcdef"
    state.on_error(ExportJobError("DECODE_FAILED", [ShardDiagnostic("x.db", "BAD", secret)]))
    assert secret not in state.render_text()
    assert "DECODE_FAILED" in state.render_text()


def test_summary_and_diagnostics_are_codes_only(tmp_path: Path) -> None:
    state = WizardState()
    state.next()
    state.next()
    _inspected(state, tmp_path)
    state.start()
    summary = ExportSummary(
        "4.1.13.63", "fixture", 1, 1, 3,
        datetime(2024, 1, 1, tzinfo=timezone.utc),
        datetime(2024, 1, 2, tzinfo=timezone.utc),
        (ShardDiagnostic("bad.db", "SHARD_BAD", "private body"),),
        ("main.db",),
    )
    state.on_success(summary, tmp_path)
    assert state.step is GuiStep.REPORT and not state.running
    report = state.render_text()
    assert "单聊：1" in report and "群聊：1" in report and "文字消息：3" in report
    assert "SHARD_BAD" in report and "private body" not in report
    assert "成功分片：1" in report
    assert "bad.db" in report
    assert state.can_open_results


def test_controller_background_job_and_close_are_nonblocking(tmp_path: Path) -> None:
    class FakeJob:
        last_delivery = None
        last_snapshot = None

        def run(self, request, progress, cancel):
            progress(ProgressEvent(PipelinePhase.ACCESS_READY))
            cancel.wait(2)
            raise ExportJobError("CANCELLED")

    controller = WizardController(FakeJob(), tmp_path)
    controller.state.next()
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.start()
    assert controller.worker is not None and controller.worker.is_alive()
    controller.request_close()
    assert controller.cancel_event.is_set()
    assert not controller.ready_to_close
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.ready_to_close
    assert controller.state.diagnostic_code == "CANCELLED"


def test_real_profile_gate_is_not_bypassed(tmp_path: Path) -> None:
    from wtx.export_job import ExportJob

    controller = WizardController(ExportJob(), tmp_path)
    controller.state.next()
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.start()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.state.diagnostic_code == "PROFILE_UNVALIDATED"
    assert not (tmp_path / "exports").exists()


def test_exit_wait_and_snapshot_retry(tmp_path: Path) -> None:
    controller = WizardController(object(), tmp_path, process_names=lambda: ())
    controller.state.next()
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.state.start()
    controller.state.on_progress(ProgressEvent(PipelinePhase.ACCESS_READY))
    waiter = Thread(target=controller._wait_for_exit, args=(Event(),))
    waiter.start()
    for _ in range(100):
        controller.drain_events()
        if controller.state.can_create_snapshot:
            break
        time.sleep(.01)
    assert controller.state.can_create_snapshot and waiter.is_alive()
    controller.create_snapshot()
    waiter.join(timeout=2)
    assert not waiter.is_alive()
    cancelled = Event()
    cancelled.set()
    with pytest.raises(ExportJobError) as failure:
        controller._wait_for_exit(cancelled)
    assert failure.value.code == "CANCELLED"
    state = controller.state
    state.step = GuiStep.SNAPSHOT
    state.on_error(ExportJobError("PARSE_FAILED"), snapshot_root=tmp_path)
    assert not state.can_retry_snapshot
    (tmp_path / "snapshot.json").write_text("{}", encoding="utf-8")
    assert state.can_retry_snapshot


def test_headless_demo_and_environment(capsys) -> None:
    assert main(["--demo-fixture"]) == 0
    assert "DEMO_OK" in capsys.readouterr().out
    assert "操作系统：" in environment_summary()
    assert "导出目录：" in WizardState().render_text()


def test_background_inspection_gates_start_and_masks_account(tmp_path: Path) -> None:
    from wtx.discovery import DiscoveryResult

    account = tmp_path / "account"
    account.mkdir()
    result = DiscoveryResult(Path("Weixin.exe"), "4.1.13.63", 7,
                             "private-account-id", account, account / "db_storage")
    controller = WizardController(object(), tmp_path, inspector=lambda _: result)
    controller.state.next()
    controller.state.next()
    assert not controller.state.can_start
    controller.scan()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.state.can_start
    assert "private-account-id" not in controller.state.render_text()
    assert "4.1.13.63" in controller.state.render_text()


def test_close_during_wait_for_exit_releases_worker(tmp_path: Path) -> None:
    class WaitJob:
        last_snapshot = None
        last_delivery = None

        def run(self, request, progress, cancel):
            progress(ProgressEvent(PipelinePhase.ACCESS_READY))
            request.wait_for_exit(cancel)
            raise AssertionError("cancellation did not stop wait")

    controller = WizardController(WaitJob(), tmp_path, process_names=lambda: ())
    controller.state.next()
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.start()
    for _ in range(100):
        controller.drain_events()
        if controller.state.can_create_snapshot:
            break
        time.sleep(.01)
    assert controller.state.can_create_snapshot
    controller.request_close()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.ready_to_close
    assert controller.state.diagnostic_code == "CANCELLED"


def test_preflight_identity_is_bound_to_export_request(tmp_path: Path) -> None:
    account = tmp_path / "account"
    result = DiscoveryResult(Path("Weixin.exe"), "4.1.13.63", 7,
                             "private-id", account, account / "db_storage")
    controller = WizardController(object(), tmp_path, inspector=lambda _: result)
    controller.scan()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    request = controller._request()
    assert request.expected_account_id == "private-id"
    assert request.expected_account_root == account
    assert "private-id" not in controller.state.render_text()


def test_invalid_manual_reselection_clears_prior_account_readiness(tmp_path: Path) -> None:
    account = tmp_path / "account"
    for role in ("contact", "message", "session"):
        (account / "db_storage" / role).mkdir(parents=True)
    state = WizardState()
    state.next()
    state.select_account(account)
    _inspected(state, account)
    state.next()
    assert state.can_start
    with pytest.raises(ValueError):
        state.select_account(tmp_path / "invalid")
    assert not state.can_start
    assert state.expected_account_id is None
    assert state.manual_account_root is None
    assert state.diagnostic_code == "DATABASE_STORAGE_NOT_FOUND"


def test_late_inspection_cannot_restore_invalid_reselection(tmp_path: Path) -> None:
    account = tmp_path / "account"
    for role in ("contact", "message", "session"):
        (account / "db_storage" / role).mkdir(parents=True)
    entered = Event()
    release = Event()
    result = DiscoveryResult(Path("Weixin.exe"), "4.1.13.63", 7,
                             "account", account, account / "db_storage")

    def inspect(_):
        entered.set()
        assert release.wait(3)
        return result

    controller = WizardController(object(), tmp_path, inspector=inspect)
    controller.state.next()
    controller.state.select_account(account)
    controller.scan()
    assert entered.wait(3)
    with pytest.raises(ValueError):
        controller.state.select_account(tmp_path / "invalid")
    assert not controller.can_scan
    release.set()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.can_scan
    controller.state.next()
    assert not controller.state.can_start
    assert controller.state.diagnostic_code == "DATABASE_STORAGE_NOT_FOUND"


def test_process_probe_failure_ends_wait_and_close(tmp_path: Path) -> None:
    from wtx.snapshot import SnapshotError

    class WaitJob:
        last_snapshot = None
        last_delivery = None

        def run(self, request, progress, cancel):
            progress(ProgressEvent(PipelinePhase.ACCESS_READY))
            request.wait_for_exit(cancel)
            raise AssertionError("probe failure should stop worker")

    def bad_probe():
        raise SnapshotError("PROCESS_CHECK_FAILED")

    controller = WizardController(WaitJob(), tmp_path, process_names=bad_probe)
    controller.state.next()
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.start()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    controller.request_close()
    assert controller.ready_to_close
    assert controller.state.diagnostic_code == "PROCESS_CHECK_FAILED"


def test_retry_gate_rejects_invalid_reselection_and_inspection(tmp_path: Path) -> None:
    account = tmp_path / "account"
    for role in ("contact", "message", "session"):
        (account / "db_storage" / role).mkdir(parents=True)
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "snapshot.json").write_text("{}", encoding="utf-8")
    state = WizardState()
    state.next()
    state.select_account(account)
    _inspected(state, account)
    state.next()
    state.on_error(ExportJobError("PARSE_FAILED"), snapshot_root=snapshot)
    assert state.can_retry_snapshot
    state.step = GuiStep.EXPORT
    assert state.can_retry_snapshot
    state.step = GuiStep.REPORT
    assert not state.can_retry_snapshot
    state.step = GuiStep.SNAPSHOT
    state.back()
    assert not state.can_retry_snapshot
    with pytest.raises(ValueError):
        state.select_account(tmp_path / "invalid")
    assert not state.can_retry_snapshot
    assert state.snapshot_root is None
    state.step = GuiStep.SNAPSHOT
    _inspected(state, account)
    state.inspecting = True
    assert not state.can_retry_snapshot


def test_rescan_discards_previous_account_snapshot(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "snapshot.json").write_text("{}", encoding="utf-8")
    controller = WizardController(object(), tmp_path, inspector=lambda _: DiscoveryResult(
        Path("Weixin.exe"), "4.1.13.63", 7, "new-account",
        tmp_path / "new-account", tmp_path / "new-account" / "db_storage"))
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.state.snapshot_root = snapshot
    controller.scan()
    assert controller.state.snapshot_root is None
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()


def test_retry_controller_requires_idle_worker_and_valid_failure(tmp_path: Path) -> None:
    class RetryJob:
        last_snapshot = None
        last_delivery = None

        def run(self, request, progress, cancel):
            raise ExportJobError("PARSE_FAILED")

    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "snapshot.json").write_text("{}", encoding="utf-8")
    controller = WizardController(RetryJob(), tmp_path)
    controller.state.next()
    controller.state.next()
    _inspected(controller.state, tmp_path)
    controller.state.on_error(ExportJobError("PARSE_FAILED"), snapshot_root=snapshot)
    assert controller.can_retry_snapshot
    blocker = Event()
    controller.worker = Thread(target=lambda: blocker.wait(3))
    controller.worker.start()
    try:
        assert not controller.can_retry_snapshot
        with pytest.raises(ValueError, match="WORKER_RUNNING"):
            controller.retry_from_snapshot()
    finally:
        blocker.set()
        controller.worker.join(timeout=3)
    assert controller.can_retry_snapshot
    controller.retry_from_snapshot()
    assert controller.worker is not None
    controller.worker.join(timeout=3)
    controller.drain_events()
    assert controller.state.diagnostic_code == "PARSE_FAILED"


def test_stale_retry_callback_reports_fixed_code_without_exception(tmp_path: Path) -> None:
    controller = WizardController(object(), tmp_path)
    window = object.__new__(WizardWindow)
    window.controller = controller
    window._render = lambda: None
    window._retry()
    assert controller.state.diagnostic_code == "SNAPSHOT_NOT_READY"
    assert "SNAPSHOT_NOT_READY" in controller.state.render_text()

    def bad_retry():
        raise ValueError("private/path/account")

    controller.retry_from_snapshot = bad_retry
    window._retry()
    assert controller.state.diagnostic_code == "DIAGNOSTIC_INVALID"
    assert "private/path/account" not in controller.state.render_text()
