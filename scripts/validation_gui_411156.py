"""Small windowed launcher for the explicit-account 4.1.15.6 acceptance."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
from pathlib import Path
from queue import Empty, Queue
import sys
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from live_acceptance_411159 import main as run_acceptance


VERSION = "4.1.15.6"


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
        self.root.title("微信文字/附件导出 · 4.1.15.6 验收")
        self.root.geometry("760x520")
        self.queue: Queue = Queue()
        self.worker: Thread | None = None
        self.exit_prompted = False
        self.path = tk.StringVar()
        frame = ttk.Frame(self.root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="4.1.15.6 独立验收", font=("Microsoft YaHei UI", 16, "bold")).pack(anchor="w")
        ttk.Label(frame, text=(
            "保持微信登录。请选择 D:\\xwechat_files 下当前账号的文件夹；"
            "该文件夹内部应直接包含 db_storage。"
        ), wraplength=720).pack(anchor="w", pady=(8, 14))
        row = ttk.Frame(frame)
        row.pack(fill="x")
        ttk.Entry(row, textvariable=self.path).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="选择当前账号目录", command=self.choose).pack(side="left", padx=(8, 0))
        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=12)
        self.preflight = ttk.Button(buttons, text="仅检查版本与目录", command=lambda: self.start(True))
        self.preflight.pack(side="left")
        self.run = ttk.Button(buttons, text="开始完整验收", command=lambda: self.start(False))
        self.run.pack(side="left", padx=8)
        self.status = ttk.Label(buttons, text="等待选择")
        self.status.pack(side="left", padx=8)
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

    def start(self, preflight: bool) -> None:
        if self.worker is not None and self.worker.is_alive():
            return
        selected = Path(self.path.get().strip())
        if not (selected / "db_storage").is_dir():
            messagebox.showerror("目录不正确", "请选择内部直接包含 db_storage 的当前账号文件夹。")
            return
        self.exit_prompted = False
        self.preflight.configure(state="disabled")
        self.run.configure(state="disabled")
        self.status.configure(text="检查中")
        args = ["--account-root", str(selected), "--target-version", VERSION]
        if preflight:
            args.append("--preflight")

        def work() -> None:
            try:
                with redirect_stdout(QueueWriter(self.queue)):
                    code = run_acceptance(args)
            except BaseException:
                code = 3
            self.queue.put(("done", code))

        self.worker = Thread(target=work, name="wtx-411156-validation", daemon=False)
        self.worker.start()

    def drain(self) -> None:
        try:
            while True:
                kind, value = self.queue.get_nowait()
                if kind == "text":
                    self.log.configure(state="normal")
                    self.log.insert("end", value)
                    self.log.see("end")
                    self.log.configure(state="disabled")
                    if "ACCESS_READY_CLOSE_WECHAT" in value and not self.exit_prompted:
                        self.exit_prompted = True
                        messagebox.showinfo(
                            "现在退出微信",
                            "数据库访问验证已完成。现在请退出微信（包括系统托盘），然后点击确定。",
                        )
                else:
                    self.preflight.configure(state="normal")
                    self.run.configure(state="normal")
                    self.status.configure(text="通过" if value == 0 else "未完成")
                    if value == 0:
                        messagebox.showinfo("完成", "验收步骤已完成，请把窗口日志截图发回。")
                    else:
                        messagebox.showerror("验收未完成", "请把窗口中的 ERROR_CODE 截图发回。")
        except Empty:
            pass
        self.root.after(100, self.drain)

    def close(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            messagebox.showinfo("验收正在运行", "请等待当前步骤结束后再关闭窗口。")
            return
        self.root.destroy()

    def show(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        # Packaged smoke: import the exact candidate without touching a process,
        # account directory, registry, network, or D-drive validation output.
        from wtx.access import provider_for
        from wtx.schema import Wechat411156Adapter
        assert Wechat411156Adapter.candidate_profile().version == VERSION
        assert provider_for(VERSION, region_source=object(),
            page_verifier=lambda *_: False).version == VERSION
        raise SystemExit(0)
    Window().show()
