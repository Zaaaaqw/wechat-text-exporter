"""One-action text chat exporter for the exact 4.1.15.6 profile."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
from queue import Empty, Queue
import re
import sys
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from live_acceptance_411159 import main as run_export


VERSION = "4.1.15.6"
OUTPUT_ROOT = Path(r"D:\WeChatTextExporter\exports\4.1.15.6")


class QueueWriter(io.TextIOBase):
    def __init__(self, queue: Queue) -> None:
        self.queue = queue

    def write(self, value: str) -> int:
        if value:
            self.queue.put(("text", value))
        return len(value)

    def flush(self) -> None:
        pass


class Window:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.root.title("微信聊天导出 · 4.1.15.6")
        self.root.geometry("760x520")
        self.queue: Queue = Queue()
        self.worker: Thread | None = None
        self.exit_prompted = False
        self.export_folder: Path | None = None
        self.output_buffer = ""
        self.path = tk.StringVar()

        frame = ttk.Frame(self.root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="导出全部文字聊天",
            font=("Microsoft YaHei UI", 16, "bold"),
        ).pack(anchor="w")
        ttk.Label(
            frame,
            text=(
                "保留会话、发送者和发送时间。整个导出期间保持微信登录；"
                "程序会创建稳定只读快照并自动生成导出文件。"
            ),
            wraplength=720,
        ).pack(anchor="w", pady=(8, 14))

        row = ttk.Frame(frame)
        row.pack(fill="x")
        ttk.Entry(row, textvariable=self.path).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(
            row, text="选择当前账号目录", command=self.choose
        ).pack(side="left", padx=(8, 0))

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=12)
        self.run = ttk.Button(buttons, text="开始导出", command=self.start)
        self.run.pack(side="left")
        self.open_button = ttk.Button(
            buttons, text="打开导出目录", command=self.open_export, state="disabled"
        )
        self.open_button.pack(side="left", padx=8)
        self.status = ttk.Label(buttons, text="等待选择")
        self.status.pack(side="left", padx=8)

        ttk.Label(
            frame,
            text="导出位置：" + str(OUTPUT_ROOT),
        ).pack(anchor="w", pady=(0, 8))
        self.log = tk.Text(frame, height=20, wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(100, self.drain)

    def choose(self) -> None:
        selected = filedialog.askdirectory(
            title="选择当前账号目录（内部含 db_storage）",
            initialdir=r"D:\xwechat_files",
            mustexist=True,
        )
        if selected:
            self.path.set(selected)

    def start(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            return
        selected = Path(self.path.get().strip())
        if not (selected / "db_storage").is_dir():
            messagebox.showerror(
                "目录不正确",
                "请选择内部直接包含 db_storage 的当前账号文件夹。",
            )
            return
        self.exit_prompted = False
        self.export_folder = None
        self.output_buffer = ""
        self.open_button.configure(state="disabled")
        self.run.configure(state="disabled")
        self.status.configure(text="正在读取")
        args = [
            "--account-root", str(selected),
            "--target-version", VERSION,
            "--export-mode",
            "--output-root", str(OUTPUT_ROOT),
        ]

        def work() -> None:
            try:
                with redirect_stdout(QueueWriter(self.queue)):
                    code = run_export(args)
            except BaseException:
                code = 3
            self.queue.put(("done", code))

        self.worker = Thread(
            target=work, name="wtx-411156-export", daemon=False
        )
        self.worker.start()

    def _capture_output(self, value: str) -> None:
        self.output_buffer += value
        if "CREATING_STABLE_SNAPSHOT=WHILE_LOGGED_IN" in self.output_buffer:
            self.status.configure(text="正在创建快照")
        if "SEALED_SNAPSHOT_READY=YES" in self.output_buffer:
            self.status.configure(text="正在生成聊天文件")
        match = re.search(r"(?m)^EXPORT_FOLDER=(.+)$", self.output_buffer)
        if match:
            self.export_folder = Path(match.group(1).strip())

    def drain(self) -> None:
        try:
            while True:
                kind, value = self.queue.get_nowait()
                if kind == "text":
                    self.log.configure(state="normal")
                    self.log.insert("end", value)
                    self.log.see("end")
                    self.log.configure(state="disabled")
                    self._capture_output(value)
                else:
                    self.run.configure(state="normal")
                    if value == 0 and self.export_folder is not None:
                        self.status.configure(text="导出完成")
                        self.open_button.configure(state="normal")
                        messagebox.showinfo(
                            "导出完成",
                            "聊天记录已经导出。点击确定后打开导出目录。",
                        )
                        self.open_export()
                    else:
                        self.status.configure(text="导出未完成")
                        messagebox.showerror(
                            "导出未完成",
                            "请保留窗口中的 ERROR_CODE，以便继续处理。",
                        )
        except Empty:
            pass
        self.root.after(100, self.drain)

    def open_export(self) -> None:
        target = self.export_folder or OUTPUT_ROOT
        if target.is_dir():
            os.startfile(str(target))

    def close(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            messagebox.showinfo("正在导出", "请等待当前导出步骤结束后再关闭窗口。")
            return
        self.root.destroy()

    def show(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        from wtx.access import provider_for
        from wtx.schema import Wechat411156Adapter

        assert Wechat411156Adapter.candidate_profile().version == VERSION
        assert provider_for(
            VERSION, region_source=object(), page_verifier=lambda *_: False
        ).version == VERSION
        assert OUTPUT_ROOT.drive.casefold() == "d:"
        raise SystemExit(0)
    Window().show()
