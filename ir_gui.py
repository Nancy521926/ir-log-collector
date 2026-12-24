# -*- coding: utf-8 -*-
"""应急响应取证工具 - 图形界面 (tkinter, 仅标准库)

双击 启动界面.bat 或运行: python ir_gui.py
一键取证：ir_collect.ps1 只读采集 → 自动调用 ir_analyze.py 分析 → 生成 analysis.md
"""
import os
import re
import sys
import queue
import shutil
import subprocess
import threading
from datetime import datetime, timedelta
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

BASE = Path(__file__).resolve().parent
COLLECTOR = BASE / "ir_collect.ps1"
ANALYZER = BASE / "ir_analyze.py"

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$")
TIME_FMT = "%Y-%m-%d %H:%M"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
BG = "#f5f6f8"
CARD = "#ffffff"
ACCENT = "#2563eb"


def decode_bytes(b):
    for enc in ("utf-8", "gbk", "mbcs"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return b.decode("utf-8", "replace")


class App:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.mode = ""
        self.q = queue.Queue()
        self.running = False
        self.last_collect_dir = ""
        self.last_analyze_out = ""
        self._last_analyze_dir = ""
        self._alive = True
        self._adv_shown = False

        root.title("应急响应取证工具")
        root.geometry("1000x820")
        root.minsize(880, 660)
        root.configure(bg=BG)

        self._build_vars()
        self._build_ui()
        self._set_recent(1)
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._enable_state(True)

    # ---------------- UI ----------------
    def _build_vars(self):
        self.v_start = tk.StringVar()
        self.v_end = tk.StringVar()
        self.v_out = tk.StringVar()
        self.v_ioc = tk.StringVar()
        self.v_maxfile = tk.StringVar(value="200")
        self.v_tail = tk.StringVar(value="20")
        self.v_total = tk.StringVar(value="400")
        self.v_soc = tk.StringVar(value="3")
        self.v_autorun = tk.BooleanVar(value=True)
        self.v_memdump = tk.BooleanVar(value=False)
        self.v_procdump = tk.BooleanVar(value=True)
        self.v_status = tk.StringVar(value="就绪")

    def _build_ui(self):
        font = ("Microsoft YaHei UI", 10)
        font_b = ("Microsoft YaHei UI", 10, "bold")
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=font, background=BG)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground="#1f2937")
        style.configure("Hint.TLabel", background=BG, foreground="#6b7280", font=("Microsoft YaHei UI", 9))
        style.configure("Title.TLabel", background=BG, foreground="#111827", font=("Microsoft YaHei UI", 16, "bold"))
        style.configure("Sub.TLabel", background=BG, foreground="#6b7280", font=("Microsoft YaHei UI", 9))
        style.configure("TLabelframe", background=BG)
        style.configure("TLabelframe.Label", background=BG, foreground="#374151", font=font_b)
        style.configure("TButton", padding=(10, 5))
        style.configure("Accent.TButton", foreground="#ffffff", background=ACCENT, font=("Microsoft YaHei UI", 12, "bold"), padding=(22, 9))
        style.map("Accent.TButton", background=[("active", "#1d4ed8"), ("disabled", "#9db8e8")])
        style.configure("Link.TButton", padding=(0, 2), borderwidth=0)
        style.configure("TCheckbutton", background=BG)
        style.configure("TEntry", padding=4)
        style.configure("Horizontal.TProgressbar", troughcolor="#e5e7eb", background=ACCENT, thickness=6)

        # 顶部标题
        head = ttk.Frame(self.root, padding=(16, 14, 16, 6))
        head.pack(fill="x")
        ttk.Label(head, text="应急响应取证工具", style="Title.TLabel").pack(anchor="w")
        ttk.Label(head, text="一键取证：只读采集全部现场证据  →  离线分析  →  生成报告", style="Sub.TLabel").pack(anchor="w", pady=(2, 0))

        body = ttk.Frame(self.root, padding=(16, 6, 16, 10))
        body.pack(fill="both", expand=True)

        # 时间窗
        lf1 = ttk.LabelFrame(body, text=" 取证时间段 ", padding=(12, 8))
        lf1.pack(fill="x")
        row = ttk.Frame(lf1)
        row.pack(fill="x")
        ttk.Label(row, text="开始").pack(side="left")
        ttk.Entry(row, textvariable=self.v_start, width=19, font=font).pack(side="left", padx=(6, 14))
        ttk.Label(row, text="结束").pack(side="left")
        ttk.Entry(row, textvariable=self.v_end, width=19, font=font).pack(side="left", padx=(6, 0))
        row2 = ttk.Frame(lf1)
        row2.pack(fill="x", pady=(6, 0))
        for label, days in (("最近24小时", 1), ("最近3天", 3), ("最近7天", 7)):
            ttk.Button(row2, text=label, command=lambda d=days: self._set_recent(d)).pack(side="left", padx=(0, 8))
        ttk.Label(row2, text="格式：YYYY-MM-DD HH:MM（例 2026-11-26 00:00）", style="Hint.TLabel").pack(side="left", padx=(6, 0))

        # 高级选项（默认折叠）
        self.btn_adv = ttk.Button(body, text="▸ 高级选项（输出目录 / IOC / 容量阈值）", style="Link.TButton",
                                  command=self._toggle_adv)
        self.btn_adv.pack(anchor="w", pady=(8, 0))

        self.adv = ttk.LabelFrame(body, text=" 高级选项 ", padding=(12, 8))
        r1 = ttk.Frame(self.adv)
        r1.pack(fill="x")
        ttk.Label(r1, text="输出目录").grid(row=0, column=0, sticky="w", padx=(0, 8))
        ttk.Entry(r1, textvariable=self.v_out, font=font).grid(row=0, column=1, sticky="ew")
        ttk.Button(r1, text="浏览…", command=self._pick_out).grid(row=0, column=2, padx=(6, 0))
        r1.columnconfigure(1, weight=1)
        ttk.Label(self.adv, text="留空则用默认目录 C:\\case\\ir_logs_主机名_时间", style="Hint.TLabel").pack(anchor="w", pady=(2, 6))

        r2 = ttk.Frame(self.adv)
        r2.pack(fill="x")
        ttk.Label(r2, text="IOC 文件").grid(row=0, column=0, sticky="w", padx=(0, 8))
        ttk.Entry(r2, textvariable=self.v_ioc, font=font).grid(row=0, column=1, sticky="ew")
        ttk.Button(r2, text="浏览…", command=self._pick_ioc).grid(row=0, column=2, padx=(6, 0))
        r2.columnconfigure(1, weight=1)
        ttk.Label(self.adv, text="可选，每行一个 IP / 域名 / URL 片段 / UA 片段（失陷指标，用来重点排查）", style="Hint.TLabel").pack(anchor="w", pady=(2, 6))

        r3 = ttk.Frame(self.adv)
        r3.pack(fill="x", pady=(2, 0))
        adv = (("单文件上限 MB", self.v_maxfile, 1, 100000), ("尾部保留 MB", self.v_tail, 1, 5000),
               ("总量上限 MB", self.v_total, 10, 100000), ("SOC 日志天数", self.v_soc, 1, 365))
        for i, (label, var, lo, hi) in enumerate(adv):
            row_i, col_i = divmod(i, 2)
            ttk.Label(r3, text=label).grid(row=row_i, column=col_i * 2, sticky="w",
                                           padx=(0 if col_i == 0 else 24, 6), pady=(0, 4))
            tk.Spinbox(r3, from_=lo, to=hi, width=8, textvariable=var, font=font).grid(
                row=row_i, column=col_i * 2 + 1, sticky="w", pady=(0, 4))

        r4 = ttk.Frame(self.adv)
        r4.pack(fill="x", pady=(6, 0))
        chk_opt = dict(bg=BG, fg="#1f2937", activebackground=BG, activeforeground="#1f2937",
                       selectcolor="#ffffff", font=font, highlightthickness=0, bd=0)
        tk.Checkbutton(r4, text="取证完成后自动打开分析报告", variable=self.v_autorun, **chk_opt).pack(side="left")
        tk.Checkbutton(r4, text="同时抓内存镜像（体积大，需磁盘余量）", variable=self.v_memdump, **chk_opt).pack(side="left", padx=(14, 0))
        r5 = ttk.Frame(self.adv)
        r5.pack(fill="x", pady=(4, 0))
        tk.Checkbutton(r5, text="转储可疑进程内存并拷贝样本（Top3，需管理员）", variable=self.v_procdump, **chk_opt).pack(side="left")

        # 操作按钮
        btns = ttk.Frame(body)
        btns.pack(fill="x", pady=(12, 6))
        self.btn_collect = ttk.Button(btns, text="开始一键取证", style="Accent.TButton", command=self.start_collect)
        self.btn_collect.pack(side="left")
        self.btn_stop = ttk.Button(btns, text="停止", command=self.stop)
        self.btn_stop.pack(side="left", padx=(10, 0))
        self.btn_analyze_other = ttk.Button(btns, text="分析已有目录…", command=self.start_analyze_pick)
        self.btn_analyze_other.pack(side="left", padx=(10, 0))
        self.btn_report = ttk.Button(btns, text="打开分析报告", command=self.open_report)
        self.btn_report.pack(side="right")
        self.btn_open = ttk.Button(btns, text="打开取证目录", command=self.open_dir)
        self.btn_open.pack(side="right", padx=(0, 8))

        # 进度条
        self.pb = ttk.Progressbar(body, mode="indeterminate", style="Horizontal.TProgressbar")
        self.pb.pack(fill="x", pady=(2, 6))

        # 日志区
        self.logbox = scrolledtext.ScrolledText(body, height=16, wrap="word", state="disabled",
                                                bg="#0f172a", fg="#e2e8f0", insertbackground="#e2e8f0",
                                                font=("Consolas", 9), relief="flat", padx=8, pady=6)
        self.logbox.pack(fill="both", expand=True)
        self.logbox.tag_configure("ok", foreground="#4ade80")
        self.logbox.tag_configure("err", foreground="#f87171")
        self.logbox.tag_configure("cmd", foreground="#94a3b8")
        self.logbox.tag_configure("info", foreground="#fbbf24")

        # 状态栏
        bar = ttk.Frame(self.root, padding=(16, 4, 16, 8))
        bar.pack(fill="x")
        ttk.Label(bar, textvariable=self.v_status, style="Hint.TLabel").pack(side="left")
        ttk.Label(bar, text="当前用户：%s  主机：%s" % (os.environ.get("USERNAME", ""), os.environ.get("COMPUTERNAME", "")),
                  style="Hint.TLabel").pack(side="right")

    def _toggle_adv(self):
        if self._adv_shown:
            self.adv.pack_forget()
            self._adv_shown = False
            self.btn_adv.configure(text="▸ 高级选项（输出目录 / IOC / 容量阈值）")
        else:
            self.adv.pack(fill="x", pady=(4, 0), after=self.btn_adv)
            self._adv_shown = True
            self.btn_adv.configure(text="▾ 高级选项（输出目录 / IOC / 容量阈值）")

    # ---------------- 小工具 ----------------
    def log(self, text, tag=""):
        self.logbox.configure(state="normal")
        if tag:
            self.logbox.insert("end", text + "\n", tag)
        else:
            self.logbox.insert("end", text + "\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def _set_recent(self, days):
        now = datetime.now()
        self.v_start.set((now - timedelta(days=days)).strftime(TIME_FMT))
        self.v_end.set(now.strftime(TIME_FMT))

    def _pick_out(self):
        d = filedialog.askdirectory(title="选择输出目录", initialdir=self.v_out.get() or str(BASE))
        if d:
            self.v_out.set(d)

    def _pick_ioc(self):
        f = filedialog.askopenfilename(title="选择 IOC 文件", initialdir=str(BASE),
                                       filetypes=[("文本文件", "*.txt;*.lst;*.csv"), ("所有文件", "*.*")])
        if f:
            self.v_ioc.set(f)

    def _check_window(self):
        s, e = self.v_start.get().strip(), self.v_end.get().strip()
        for label, val in (("开始时间", s), ("结束时间", e)):
            if not TIME_RE.match(val):
                messagebox.showwarning("时间格式", "%s 格式不对，应为 YYYY-MM-DD HH:MM" % label)
                return None
            try:
                datetime.strptime(val, TIME_FMT if len(val) == 16 else "%Y-%m-%d %H:%M:%S")
            except ValueError:
                messagebox.showwarning("时间格式", "%s 不是合法时间：%s" % (label, val))
                return None
        if s >= e:
            messagebox.showwarning("时间窗", "结束时间必须晚于开始时间")
            return None
        return s, e

    def _check_args(self):
        vals = {}
        for name, var, label in (("maxfile", self.v_maxfile, "单文件上限"), ("tail", self.v_tail, "尾部保留"),
                                 ("total", self.v_total, "总量上限"), ("soc", self.v_soc, "SOC 日志天数")):
            try:
                n = int(var.get().strip())
                if n <= 0:
                    raise ValueError
            except ValueError:
                messagebox.showwarning("参数", "%s 需要填正整数" % label)
                return None
            vals[name] = n
        return vals

    def _enable_state(self, enable):
        st = "normal" if enable else "disabled"
        for b in (self.btn_collect, self.btn_analyze_other, self.btn_report, self.btn_open):
            b.configure(state=st)
        self.btn_stop.configure(state="disabled" if enable else "normal")

    # ---------------- 进程执行 ----------------
    def _launch(self, cmd, mode, env=None):
        if self.running:
            return
        self.running = True
        self.mode = mode
        self._enable_state(False)
        self.v_status.set("采集中…" if mode == "collect" else "分析中…")
        self.pb.start(12)
        self.log("> " + self._pretty_cmd(cmd), "cmd")
        kwargs = dict(cwd=str(BASE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      stdin=subprocess.DEVNULL, env=env)
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        try:
            self.proc = subprocess.Popen(cmd, **kwargs)
        except OSError as exc:
            self.running = False
            self._enable_state(True)
            self.pb.stop()
            self.v_status.set("启动失败")
            self.log("启动失败: %s" % exc, "err")
            return
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
        self.root.after(100, self._drain)

    @staticmethod
    def _pretty_cmd(cmd):
        out = []
        for c in cmd:
            s = str(c)
            out.append('"%s"' % s if " " in s else s)
        return " ".join(out)

    def _reader(self, proc):
        try:
            for raw in iter(proc.stdout.readline, b""):
                self.q.put(("line", decode_bytes(raw).rstrip("\r\n")))
        except Exception as exc:  # noqa
            self.q.put(("line", "[读取输出异常] %s" % exc))
        finally:
            try:
                rc = proc.wait()
            except Exception:  # noqa
                rc = -1
            self.q.put(("done", self.mode, rc))

    def _drain(self):
        if not self._alive:
            return
        finished = None
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "line":
                    line = item[1]
                    self.log(line)
                    if self.mode == "collect":
                        m = re.search(r"IR Collect done ->\s*(.+?)\s*$", line)
                        if m:
                            self.last_collect_dir = m.group(1)
                    elif self.mode == "analyze":
                        m = re.search(r"\bout=(.+?)\s*$", line)
                        if m:
                            self.last_analyze_out = m.group(1)
                elif item[0] == "done":
                    finished = item
        except queue.Empty:
            pass
        if finished:
            _, mode, rc = finished
            self.running = False
            self.proc = None
            self.pb.stop()
            if mode == "collect" and rc == 0:
                d = self.last_collect_dir or self.v_out.get().strip()
                if d and Path(d).is_dir():
                    self.log("[采集完成] %s" % d, "ok")
                    self.log("[自动] 开始分析采集结果…", "info")
                    self.v_status.set("采集完成，分析中…")
                    self._start_analyze(d)
                    if self.running:
                        self.root.after(100, self._drain)
                    return
                self._enable_state(True)
                self.last_analyze_out = ""
                self.v_status.set("采集完成（未定位到输出目录，请手动用「分析已有目录…」）")
                self.log("[提示] 未从输出中解析到采集目录，可点「分析已有目录…」选择。", "info")
            elif mode == "analyze" and rc == 0:
                self._enable_state(True)
                rep = ""
                if self.last_analyze_out:
                    rep = str(Path(self.last_analyze_out) / "analysis.md")
                self.v_status.set("取证完成 · 报告已生成" + ("：%s" % rep if rep else ""))
                self.log("[完成] 分析完成" + ("，报告：%s" % rep if rep else ""), "ok")
                if rep and Path(rep).exists() and self.v_autorun.get():
                    self.open_report()
            elif rc == 0:
                self._enable_state(True)
                self.v_status.set("完成")
                self.log("[完成] 成功（exit 0）", "ok")
            else:
                self._enable_state(True)
                self.v_status.set("失败，exit=%s" % rc)
                self.log("[失败] %s 返回 exit=%s" % ("采集" if mode == "collect" else "分析", rc), "err")
        elif self.running:
            self.root.after(100, self._drain)
        if not self.running and self._alive:
            self.root.after(150, self._drain_once)

    def _drain_once(self):
        if not self._alive or self.running:
            return
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "line":
                    self.log(item[1])
        except queue.Empty:
            pass

    def _powershell(self):
        p = shutil.which("powershell.exe")
        if p:
            return p
        cand = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        return str(cand)

    # ---------------- 动作 ----------------
    def start_collect(self):
        """一键取证：先采集，成功后自动接分析。"""
        if self.running:
            return
        if not COLLECTOR.exists():
            messagebox.showerror("缺少文件", "找不到 ir_collect.ps1：%s" % COLLECTOR)
            return
        win = self._check_window()
        if not win:
            return
        adv = self._check_args()
        if not adv:
            return
        ioc = self.v_ioc.get().strip()
        if ioc and not Path(ioc).exists():
            messagebox.showwarning("IOC 文件", "IOC 文件不存在：%s" % ioc)
            return
        s, e = win
        cmd = [self._powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(COLLECTOR),
               "-IncidentStart", s, "-IncidentEnd", e,
               "-MaxFileMB", str(adv["maxfile"]), "-TailMB", str(adv["tail"]),
               "-TotalCapMB", str(adv["total"]), "-SocDays", str(adv["soc"])]
        out = self.v_out.get().strip()
        if out:
            cmd += ["-Out", out]
        if ioc:
            cmd += ["-IOC", ioc]
        if self.v_memdump.get():
            cmd += ["-MemDump"]
        cmd += ["-ProcDumpTop", ("3" if self.v_procdump.get() else "0")]
        self.last_collect_dir = ""
        self.last_analyze_out = ""
        self._launch(cmd, "collect")

    def start_analyze_latest(self):
        if self.running:
            return
        d = self.v_out.get().strip() or self.last_collect_dir
        if not d:
            messagebox.showinfo("还没有采集目录", "先点「开始一键取证」，或点「分析已有目录…」选一个已有的采集目录。")
            return
        self._start_analyze(d)

    def start_analyze_pick(self):
        if self.running:
            return
        d = filedialog.askdirectory(title="选择采集输出目录（含 meta\\summary.md 等）",
                                    initialdir=self.v_out.get() or self.last_collect_dir or str(BASE))
        if d:
            self._start_analyze(d)

    def _start_analyze(self, d):
        if self.running:
            return
        if not Path(d).is_dir():
            messagebox.showwarning("目录", "目录不存在：%s" % d)
            return
        if not (Path(d) / "meta").is_dir():
            if not messagebox.askyesno("确认目录", "这个目录里没有 meta 子目录，看起来不像采集输出目录。仍然继续分析？"):
                return
        if not ANALYZER.exists():
            messagebox.showerror("缺少文件", "找不到 ir_analyze.py：%s" % ANALYZER)
            return
        win = self._check_window()
        if not win:
            return
        s, e = win
        cmd = [sys.executable, "-u", str(ANALYZER), d, "--start", s, "--end", e]
        ioc = self.v_ioc.get().strip()
        if ioc:
            cmd += ["--ioc", ioc]
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        self.last_analyze_out = str(Path(d) / "analysis")
        self._last_analyze_dir = d
        self._launch(cmd, "analyze", env=env)

    def stop(self):
        if not self.running or not self.proc:
            return
        self.log("[停止] 正在结束当前进程…", "info")
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
            else:
                self.proc.terminate()
        except Exception as exc:  # noqa
            self.log("停止失败: %s" % exc, "err")

    def open_dir(self):
        d = self.last_collect_dir or self.v_out.get().strip()
        if not d or not Path(d).is_dir():
            d = self.v_out.get().strip()
        if not d or not Path(d).is_dir():
            messagebox.showinfo("目录", "还没有可打开的取证目录。")
            return
        try:
            os.startfile(d)
        except Exception as exc:  # noqa
            self.log("打开目录失败: %s" % exc, "err")

    def open_report(self):
        rep = Path(self.last_analyze_out) / "analysis.md" if self.last_analyze_out else None
        if not rep or not rep.exists():
            messagebox.showinfo("报告", "还没有分析报告，先点「开始一键取证」或「分析已有目录…」。")
            return
        try:
            os.startfile(str(rep))
        except Exception as exc:  # noqa
            self.log("打开报告失败: %s" % exc, "err")

    def _on_close(self):
        if self.running:
            if not messagebox.askyesno("正在运行", "还有任务在跑，确定退出并停止它吗？"):
                return
            self.stop()
        self._alive = False
        self.root.destroy()


def main():
    if os.name == "nt":
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa
            pass
    root = tk.Tk()
    try:
        ico = BASE / "ir_icon.ico"
        if ico.exists():
            root.iconbitmap(default=str(ico))
    except Exception:  # noqa
        pass
    try:
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
    except Exception:  # noqa
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
