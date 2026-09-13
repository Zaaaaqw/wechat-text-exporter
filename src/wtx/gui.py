"""Five-view, offline Tk wizard; all Tk mutations stay on the UI thread.

Only public diagnostic codes cross the worker/UI boundary.  The worker never
passes access material, message rows, or exception strings to a widget.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import queue
import re
import shutil
from threading import Event, Thread
from typing import Callable

from .discovery import DiscoveryError, DiscoveryResult, discover_current_account
from .discovery_sources import CurrentUserConfigSource, CurrentUserRegistrySource
from .discovery_sources import validate_account_root
from .discovery_windows import WindowsProcessSource
from .discovery_windows import SUPPORTED_WECHAT_VERSIONS
from .export_job import ExportJob, ExportJobError, ExportRequest, ProgressEvent
from .manifest_models import ExportSummary
from .pipeline import PipelinePhase
from .snapshot import SnapshotError, _default_process_names


DEFAULT_ROOT = Path(r"D:\WeChatTextExporter")
TARGET_VERSION = "4.1.13.63"
TARGET_VERSIONS = tuple(sorted(SUPPORTED_WECHAT_VERSIONS))
POLL_MS = 100
_PROCESS_NAMES = frozenset(("weixin.exe", "wechat.exe"))
_PUBLIC_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")


def _safe_code(value: str) -> str:
    return value if isinstance(value, str) and _PUBLIC_CODE.fullmatch(value) else "DIAGNOSTIC_INVALID"


def _safe_shard_name(value: str) -> str:
    """Render only a short database-relative name, never an absolute path."""
    if (not isinstance(value, str) or len(value) > 256 or "\\" in value
            or any(ord(char) < 32 for char in value)):
        return ""
    path = PurePosixPath(value)
    if (path.is_absolute() or Path(value).drive or ".." in path.parts
            or path.as_posix() in ("", ".")):
        return ""
    return path.as_posix()


class GuiStep(str, Enum):
    ENVIRONMENT = "environment"
    ACCOUNT = "account"
    SNAPSHOT = "snapshot"
    EXPORT = "export"
    REPORT = "report"


STEP_TITLES = {
    GuiStep.ENVIRONMENT: "1. 环境检查",
    GuiStep.ACCOUNT: "2. 账号与数据目录",
    GuiStep.SNAPSHOT: "3. 准备快照",
    GuiStep.EXPORT: "4. 解析与导出",
    GuiStep.REPORT: "5. 完成报告",
}

_PHASE_LABELS = {
    PipelinePhase.DISCOVERED: "已识别当前账号",
    PipelinePhase.ACCESS_READY: "访问配置已读取，请退出微信",
    PipelinePhase.SNAPSHOT_READY: "快照已复制并校验",
    PipelinePhase.DECODED: "数据库已验证",
    PipelinePhase.PARSED: "联系人、群聊和消息已解析并排序",
    PipelinePhase.EXPORTED: "CSV、JSON、HTML 已生成",
    PipelinePhase.VERIFIED: "校验清单已验证",
}
_EXPORT_TASKS = (
    ("复制快照", PipelinePhase.SNAPSHOT_READY),
    ("校验快照", PipelinePhase.SNAPSHOT_READY),
    ("验证数据库", PipelinePhase.DECODED),
    ("解析联系人", PipelinePhase.PARSED),
    ("解析群聊", PipelinePhase.PARSED),
    ("解析消息分片", PipelinePhase.PARSED),
    ("去重排序", PipelinePhase.PARSED),
    ("生成 CSV、JSON、HTML", PipelinePhase.EXPORTED),
    ("生成校验清单", PipelinePhase.VERIFIED),
)


@dataclass
class WizardState:
    """Window-free state model; only fixed strings and aggregate counts render."""

    step: GuiStep = GuiStep.ENVIRONMENT
    manual_account_root: Path | None = None
    running: bool = False
    cancelling: bool = False
    waiting_for_exit: bool = False
    exit_ready: bool = False
    phase: PipelinePhase | None = None
    message_count: int = 0
    completed_shards: int = 0
    diagnostic_code: str = ""
    diagnostic_codes: tuple[str, ...] = ()
    summary: ExportSummary | None = None
    delivery_root: Path | None = None
    snapshot_root: Path | None = None
    status_text: str = "请选择当前账号的数据目录后开始"
    environment_text: str = ""
    inspecting: bool = False
    environment_ok: bool = False
    detected_version: str = "待检测"
    account_fingerprint: str = "待识别"
    expected_account_id: str | None = field(default=None, repr=False)
    detected_account_root: Path | None = None

    @property
    def can_next(self) -> bool:
        return not self.running and not self.inspecting and self.step in (GuiStep.ENVIRONMENT, GuiStep.ACCOUNT)

    @property
    def can_back(self) -> bool:
        return not self.running and self.step in (GuiStep.ACCOUNT, GuiStep.SNAPSHOT)

    @property
    def can_start(self) -> bool:
        return (not self.running and not self.inspecting and self.environment_ok
                and self.expected_account_id is not None
                and self.detected_account_root is not None
                and self.step is GuiStep.SNAPSHOT)

    @property
    def can_retry_snapshot(self) -> bool:
        return (not self.running and not self.inspecting and self.environment_ok
                and self.expected_account_id is not None
                and self.detected_account_root is not None
                and self.step in (GuiStep.SNAPSHOT, GuiStep.EXPORT)
                and bool(self.diagnostic_code) and self.snapshot_root is not None
                and (self.snapshot_root / "snapshot.json").is_file())

    @property
    def can_create_snapshot(self) -> bool:
        return self.running and self.waiting_for_exit and self.exit_ready and not self.cancelling

    @property
    def can_open_results(self) -> bool:
        return self.step is GuiStep.REPORT and self.delivery_root is not None

    def next(self) -> None:
        if not self.can_next:
            raise ValueError("INVALID_STEP")
        self.step = GuiStep.ACCOUNT if self.step is GuiStep.ENVIRONMENT else GuiStep.SNAPSHOT

    def back(self) -> None:
        if not self.can_back:
            raise ValueError("INVALID_STEP")
        self.step = GuiStep.ENVIRONMENT if self.step is GuiStep.ACCOUNT else GuiStep.ACCOUNT

    def select_account(self, path: Path) -> None:
        path = Path(path)
        if self.running:
            raise ValueError("WORKER_RUNNING")
        self.inspecting = False
        self.environment_ok = False
        self.expected_account_id = None
        self.manual_account_root = None
        self.detected_account_root = None
        self.snapshot_root = None
        self.account_fingerprint = "待识别"
        if not validate_account_root(path):
            self.diagnostic_code = "DATABASE_STORAGE_NOT_FOUND"
            self.status_text = "所选目录缺少必需的 db_storage 结构"
            raise ValueError(self.diagnostic_code)
        self.manual_account_root = path
        self.diagnostic_code = ""
        self.status_text = "数据目录结构已确认；仍需核对当前登录账号"

    def on_inspection(self, result: DiscoveryResult) -> None:
        self.inspecting = False
        self.detected_version = result.version
        self.detected_account_root = result.account_root
        self.account_fingerprint = hashlib.sha256(
            result.account_id.encode("utf-8")
        ).hexdigest()[:10]
        matching_path = (self.manual_account_root is None or
                         self.manual_account_root.resolve() == result.account_root.resolve())
        self.environment_ok = result.version in SUPPORTED_WECHAT_VERSIONS and matching_path
        self.expected_account_id = result.account_id if self.environment_ok else None
        self.diagnostic_code = "" if self.environment_ok else (
            "ACCOUNT_MISMATCH" if not matching_path else "UNSUPPORTED_VERSION"
        )
        self.status_text = "当前账号和目录已确认" if self.environment_ok else "环境诊断：" + self.diagnostic_code

    def on_inspection_error(self, code: str, version: str = "待检测") -> None:
        self.inspecting = False
        self.environment_ok = False
        self.expected_account_id = None
        self.detected_account_root = None
        self.account_fingerprint = "待识别"
        self.detected_version = version
        self.diagnostic_code = _safe_code(code)
        self.status_text = "环境诊断：" + self.diagnostic_code

    def start(self) -> None:
        if not self.can_start:
            raise ValueError("INVALID_STEP")
        self.running = True
        self.cancelling = False
        self.waiting_for_exit = False
        self.exit_ready = False
        self.phase = None
        self.message_count = 0
        self.completed_shards = 0
        self.summary = None
        self.delivery_root = None
        self.diagnostic_code = ""
        self.diagnostic_codes = ()
        self.status_text = "正在检查配置"

    def on_progress(self, event: ProgressEvent) -> None:
        if not self.running:
            return
        self.phase = event.phase
        self.message_count = max(self.message_count, event.message_count)
        self.completed_shards = max(self.completed_shards, event.completed_shards)
        self.waiting_for_exit = event.phase is PipelinePhase.ACCESS_READY
        if not self.waiting_for_exit:
            self.exit_ready = False
        if event.phase in (PipelinePhase.SNAPSHOT_READY, PipelinePhase.DECODED,
                           PipelinePhase.PARSED, PipelinePhase.EXPORTED,
                           PipelinePhase.VERIFIED):
            self.step = GuiStep.EXPORT
        self.status_text = _PHASE_LABELS[event.phase]
        if event.resumed:
            self.status_text += "（已复用有效进度）"

    def on_exit_ready(self) -> None:
        if self.running and self.waiting_for_exit:
            self.exit_ready = True
            self.status_text = "微信已退出，请点击“创建快照”"

    def on_exit_waiting(self) -> None:
        if self.running and self.waiting_for_exit:
            self.exit_ready = False
            self.status_text = "微信重新运行；请退出后再创建快照"

    def cancel(self) -> None:
        if self.running:
            self.cancelling = True
            self.status_text = "正在取消并等待后台任务结束"

    def on_error(self, error: ExportJobError, *, snapshot_root: Path | None = None) -> None:
        self.running = False
        self.cancelling = False
        self.waiting_for_exit = False
        self.exit_ready = False
        self.diagnostic_code = _safe_code(error.code)
        self.diagnostic_codes = tuple(_safe_code(item.code) for item in error.diagnostics)
        self.snapshot_root = Path(snapshot_root) if snapshot_root is not None else None
        self.status_text = "任务停止：" + self.diagnostic_code

    def retry_from_snapshot(self) -> None:
        if not self.can_retry_snapshot:
            raise ValueError("SNAPSHOT_NOT_READY")
        self.step = GuiStep.SNAPSHOT
        self.start()
        self.status_text = "正在重新读取访问配置，并尝试复用已验证快照"

    def on_success(self, summary: ExportSummary, delivery_root: Path | None) -> None:
        self.summary = summary
        self.delivery_root = Path(delivery_root) if delivery_root is not None else None
        self.running = False
        self.cancelling = False
        self.waiting_for_exit = False
        self.exit_ready = False
        self.step = GuiStep.REPORT
        self.diagnostic_codes = tuple(_safe_code(item.code) for item in summary.diagnostics)
        self.status_text = "导出完成，校验通过"

    def render_text(self) -> str:
        lines = [STEP_TITLES[self.step], self.status_text,
                 "检测版本：" + self.detected_version]
        if self.step is GuiStep.ENVIRONMENT:
            lines.extend(("目标版本：" + "、".join(TARGET_VERSIONS),
                          "微信状态：" + ("已运行" if self.environment_ok else "待确认"),
                          "程序目录：" + str(DEFAULT_ROOT),
                          "导出目录：" + str(DEFAULT_ROOT / "exports"), self.environment_text))
        elif self.step is GuiStep.ACCOUNT:
            lines.append("当前账号摘要：" + self.account_fingerprint)
            path = self.manual_account_root or self.detected_account_root
            lines.append("数据目录：" + (str(path) if path else "待选择或自动识别"))
        elif self.step in (GuiStep.SNAPSHOT, GuiStep.EXPORT):
            lines.append("文字消息：" + str(self.message_count))
            lines.append("已完成消息分片：" + str(self.completed_shards))
            if self.step is GuiStep.SNAPSHOT:
                lines.append("读取访问配置后请自行退出微信；程序不会结束微信进程")
            else:
                achieved = tuple(PipelinePhase).index(self.phase) if self.phase else -1
                lines.extend(("✓ " if achieved >= tuple(PipelinePhase).index(phase) else "○ ") + label
                             for label, phase in _EXPORT_TASKS)
        elif self.summary is not None:
            item = self.summary
            omitted = tuple(diag for diag in item.diagnostics
                            if diag.code.startswith("SHARD_") or diag.code == "SCHEMA_UNSUPPORTED")
            lines.extend((
                "单聊：" + str(item.single_conversation_count),
                "群聊：" + str(item.group_conversation_count),
                "文字消息：" + str(item.total_message_count),
                "成功分片：" + str(len(item.successful_shards)),
                "最早：" + (item.earliest.isoformat() if item.earliest else "—"),
                "最晚：" + (item.latest.isoformat() if item.latest else "—"),
                "异常分片：" + str(len(omitted)),
                "输出目录：" + (str(self.delivery_root) if self.delivery_root else "—"),
            ))
        if self.diagnostic_code:
            lines.append("诊断：" + self.diagnostic_code)
        lines.extend("分片诊断：" + code for code in self.diagnostic_codes)
        if self.summary is not None:
            for item in self.summary.diagnostics:
                if not (item.code.startswith("SHARD_") or item.code == "SCHEMA_UNSUPPORTED"):
                    continue
                name = _safe_shard_name(item.relative_path)
                if name:
                    lines.append("遗漏项：" + name + " · " + _safe_code(item.code))
        return "\n".join(lines)


def environment_summary() -> str:
    """Only public machine metadata; a failed D-drive probe remains diagnostic."""
    try:
        free = shutil.disk_usage(DEFAULT_ROOT.anchor).free
        space = f"{free // (1024 ** 3)} GiB"
    except OSError:
        space = "待检测"
    return "操作系统：{}\nD 盘剩余空间：{}".format(
        platform.system() + " " + platform.release(), space
    )


def inspect_current_account(manual_account_root: Path | None) -> DiscoveryResult:
    """Metadata-only preflight; data and access material are not read here."""
    return discover_current_account(
        WindowsProcessSource(), CurrentUserConfigSource(),
        CurrentUserRegistrySource(), manual_path=manual_account_root,
    )


class WizardController:
    """One worker at a time; the Tk owner calls drain_events every 100 ms."""

    def __init__(
        self,
        job: ExportJob,
        root: Path = DEFAULT_ROOT,
        *,
        process_names: Callable[[], tuple[str, ...]] = _default_process_names,
        inspector: Callable[[Path | None], DiscoveryResult] = inspect_current_account,
    ) -> None:
        self.job = job
        self.root = Path(root)
        self.state = WizardState(environment_text=environment_summary())
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.cancel_event = Event()
        self._snapshot_release = Event()
        self.worker: Thread | None = None
        self.closing = False
        self._process_names = process_names
        self._inspector = inspector
        self._scan_sequence = 0

    @property
    def ready_to_close(self) -> bool:
        return self.closing and (self.worker is None or not self.worker.is_alive())

    @property
    def can_scan(self) -> bool:
        return (self.state.step in (GuiStep.ENVIRONMENT, GuiStep.ACCOUNT)
                and not self.state.running and not self.state.inspecting
                and (self.worker is None or not self.worker.is_alive()))

    @property
    def can_retry_snapshot(self) -> bool:
        return (self.state.can_retry_snapshot
                and (self.worker is None or not self.worker.is_alive()))

    def _wait_for_exit(self, cancel: Event) -> None:
        announced = False
        while not cancel.is_set():
            try:
                running = any(name.casefold() in _PROCESS_NAMES for name in self._process_names())
            except (OSError, SnapshotError):
                raise ExportJobError("PROCESS_CHECK_FAILED") from None
            if running and announced:
                announced = False
                self._snapshot_release.clear()
                self.events.put(("exit_waiting", None))
            elif not running and self._snapshot_release.is_set():
                return
            elif not running and not announced:
                announced = True
                self.events.put(("exit_ready", None))
            cancel.wait(0.25)
        raise ExportJobError("CANCELLED")

    def _request(self) -> ExportRequest:
        return ExportRequest(
            self.root / "work", self.root / "snapshots", self.root / "exports",
            manual_account_root=self.state.manual_account_root,
            wait_for_exit=self._wait_for_exit,
            expected_account_id=self.state.expected_account_id,
            expected_account_root=self.state.detected_account_root,
        )

    def scan(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            raise ValueError("WORKER_RUNNING")
        if self.state.running:
            raise ValueError("WORKER_RUNNING")
        self.state.inspecting = True
        self.state.environment_ok = False
        self.state.expected_account_id = None
        self.state.detected_account_root = None
        self.state.snapshot_root = None
        self.state.account_fingerprint = "待识别"
        self.state.detected_version = "待检测"
        self.state.status_text = "正在检查运行中的微信和当前账号目录"
        manual = self.state.manual_account_root
        self._scan_sequence += 1
        sequence = self._scan_sequence

        def work() -> None:
            try:
                result = self._inspector(manual)
                self.events.put(("inspection", (sequence, result)))
            except DiscoveryError as error:
                version = error.detail if error.code == "UNSUPPORTED_VERSION" else "待检测"
                self.events.put(("inspection_error", (sequence, error.code, version)))
            except Exception:
                self.events.put(("inspection_error", (sequence, "DISCOVERY_FAILED", "待检测")))

        self.worker = Thread(target=work, name="wtx-inspection-worker", daemon=False)
        self.worker.start()

    def start(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            raise ValueError("WORKER_RUNNING")
        self.state.start()
        self._launch_request()

    def _launch_request(self) -> None:
        self.cancel_event = Event()
        self._snapshot_release = Event()
        request = self._request()

        def work() -> None:
            try:
                summary = self.job.run(
                    request, lambda event: self.events.put(("progress", event)),
                    self.cancel_event,
                )
                self.events.put(("success", (summary, self.job.last_delivery, self.job.last_snapshot)))
            except ExportJobError as error:
                self.events.put(("error", (error, self.job.last_snapshot)))
            except Exception:
                self.events.put(("error", (ExportJobError("JOB_FAILED"), self.job.last_snapshot)))

        self.worker = Thread(target=work, name="wtx-export-worker", daemon=False)
        self.worker.start()

    def retry_from_snapshot(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            raise ValueError("WORKER_RUNNING")
        if not self.can_retry_snapshot:
            raise ValueError("SNAPSHOT_NOT_READY")
        self.state.retry_from_snapshot()
        self._launch_request()

    def cancel(self) -> None:
        self.state.cancel()
        self.cancel_event.set()

    def create_snapshot(self) -> None:
        if not self.state.can_create_snapshot:
            raise ValueError("SNAPSHOT_NOT_READY")
        self._snapshot_release.set()
        self.state.exit_ready = False
        self.state.status_text = "正在创建只读快照"

    def request_close(self) -> None:
        self.closing = True
        self.cancel()

    def drain_events(self) -> None:
        while True:
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "progress":
                self.state.on_progress(value)
            elif kind == "exit_ready":
                self.state.on_exit_ready()
            elif kind == "exit_waiting":
                self.state.on_exit_waiting()
            elif kind == "inspection":
                sequence, result = value
                if sequence == self._scan_sequence and self.state.inspecting:
                    self.state.on_inspection(result)
            elif kind == "inspection_error":
                sequence, code, version = value
                if sequence == self._scan_sequence and self.state.inspecting:
                    self.state.on_inspection_error(code, version)
            elif kind == "success":
                summary, delivery, snapshot = value
                self.state.snapshot_root = snapshot
                self.state.on_success(summary, delivery)
            else:
                error, snapshot = value
                self.state.on_error(error, snapshot_root=snapshot)


class WizardWindow:
    """Minimal Tk shell; no worker ever sees a widget or Tk variable."""

    def __init__(self, controller: WizardController) -> None:
        import tkinter as tk
        from tkinter import filedialog, ttk

        self.tk = tk
        self.filedialog = filedialog
        self.controller = controller
        self.root = tk.Tk()
        self.root.title("微信文字聊天导出 · 4.1.13.63 / 4.1.13.65")
        self.root.geometry("880x510")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        frame = ttk.Frame(self.root, padding=20)
        frame.pack(fill="both", expand=True)
        self.heading = ttk.Label(frame, font=("Microsoft YaHei UI", 16, "bold"))
        self.heading.pack(anchor="w")
        self.body = tk.Text(frame, wrap="word", height=18, state="disabled")
        self.body.pack(fill="both", expand=True, pady=12)
        controls = ttk.Frame(frame)
        controls.pack(fill="x")
        self.buttons = {
            "back": ttk.Button(controls, text="上一步", command=self._back),
            "next": ttk.Button(controls, text="下一步", command=self._next),
            "browse": ttk.Button(controls, text="选择数据目录", command=self._browse),
            "scan": ttk.Button(controls, text="检测微信与账号", command=self._scan),
            "start": ttk.Button(controls, text="开始", command=self._start),
            "snapshot": ttk.Button(controls, text="创建快照", command=self._create_snapshot),
            "retry": ttk.Button(controls, text="重新打开微信后重试", command=self._retry),
            "cancel": ttk.Button(controls, text="取消", command=self._cancel),
            "folder": ttk.Button(controls, text="打开导出目录", command=self._open_folder),
            "html": ttk.Button(controls, text="打开 HTML", command=self._open_html),
            "diagnostics": ttk.Button(controls, text="查看诊断", command=self._diagnostics),
        }
        for button in self.buttons.values():
            button.pack(side="left", padx=3)
        self._render()
        self.root.after(POLL_MS, self._poll_events)

    def _render(self) -> None:
        state = self.controller.state
        self.heading.configure(text=STEP_TITLES[state.step])
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        self.body.insert("1.0", state.render_text())
        self.body.configure(state="disabled")
        enabled = {
            "back": state.can_back, "next": state.can_next,
            "browse": state.step is GuiStep.ACCOUNT and not state.running,
            "scan": self.controller.can_scan,
            "start": state.can_start, "retry": self.controller.can_retry_snapshot,
            "snapshot": state.can_create_snapshot,
            "cancel": state.running and not state.cancelling,
            "folder": state.can_open_results, "html": state.can_open_results,
            "diagnostics": bool(state.diagnostic_code or state.diagnostic_codes),
        }
        for name, button in self.buttons.items():
            button.configure(state="normal" if enabled[name] else "disabled")

    def _poll_events(self) -> None:
        self.controller.drain_events()
        if self.controller.ready_to_close:
            self.root.destroy()
            return
        self._render()
        self.root.after(POLL_MS, self._poll_events)

    def _on_close(self) -> None:
        self.controller.request_close()
        if self.controller.ready_to_close:
            self.root.destroy()
        else:
            self._render()

    def _next(self) -> None:
        self.controller.state.next()
        self._render()

    def _back(self) -> None:
        self.controller.state.back()
        self._render()

    def _browse(self) -> None:
        chosen = self.filedialog.askdirectory(parent=self.root, title="选择当前账号目录")
        if chosen:
            try:
                self.controller.state.select_account(Path(chosen))
            except ValueError:
                pass
        self._render()

    def _scan(self) -> None:
        self.controller.scan()
        self._render()

    def _start(self) -> None:
        self.controller.start()
        self._render()

    def _create_snapshot(self) -> None:
        self.controller.create_snapshot()
        self._render()

    def _retry(self) -> None:
        try:
            self.controller.retry_from_snapshot()
        except ValueError as error:
            code = _safe_code(str(error))
            self.controller.state.diagnostic_code = code
            self.controller.state.status_text = "操作诊断：" + code
        self._render()

    def _cancel(self) -> None:
        self.controller.cancel()
        self._render()

    def _open_folder(self) -> None:
        path = self.controller.state.delivery_root
        if path is not None and path.is_dir() and hasattr(os, "startfile"):
            os.startfile(str(path))

    def _open_html(self) -> None:
        path = self.controller.state.delivery_root
        if path is not None:
            html = path / "messages.html"
            if html.is_file() and hasattr(os, "startfile"):
                os.startfile(str(html))

    def _diagnostics(self) -> None:
        state = self.controller.state
        window = self.tk.Toplevel(self.root)
        window.title("诊断代码")
        codes = (state.diagnostic_code,) + state.diagnostic_codes
        self.tk.Label(window, text="\n".join(code for code in codes if code),
                      padx=20, pady=20).pack()

    def run(self) -> None:
        self.root.mainloop()
