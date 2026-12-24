# -*- coding: utf-8 -*-
"""GUI 冒烟测试：不起交互，驱动采集/分析走完整线程链路。"""
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tkinter as tk  # noqa: E402
import ir_gui  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
ROOT = Path(__file__).resolve().parent


def pump(app, timeout=180):
    end = time.time() + timeout
    while app.running and time.time() < end:
        app.root.update()
        time.sleep(0.05)
    app.root.update()
    return not app.running


def main():
    # 非交互环境：弹窗直接放行，避免测试卡住
    ir_gui.messagebox.showwarning = lambda *a, **k: None
    ir_gui.messagebox.showinfo = lambda *a, **k: None
    ir_gui.messagebox.showerror = lambda *a, **k: None
    ir_gui.messagebox.askyesno = lambda *a, **k: True
    root = tk.Tk()
    root.withdraw()
    app = ir_gui.App(root)
    app.v_autorun.set(False)
    app.v_start.set("2026-12-01 00:00")
    app.v_end.set("2026-12-31 00:00")

    # 1) 时间窗校验
    app.v_start.set("bad")
    assert app._check_window() is None
    app.v_start.set("2026-12-31 00:00")
    app.v_end.set("2026-12-01 00:00")
    assert app._check_window() is None
    app.v_start.set("2026-12-01 00:00")
    app.v_end.set("2026-12-31 00:00")
    assert app._check_window() == ("2026-12-01 00:00", "2026-12-31 00:00")

    # 2) 分析链路（mock_collect）
    mock = ROOT / "mock_collect"
    app._start_analyze(str(mock))
    assert pump(app, 60), "analyze did not finish"
    assert app.last_analyze_out, "no out parsed"
    assert (Path(app.last_analyze_out) / "analysis.md").exists(), "analysis.md missing"
    print("analyze via GUI OK ->", app.last_analyze_out)

    # 3) 采集链路（真实采集到临时目录，完事清理）
    out = ROOT / "out_gui"
    if out.exists():
        shutil.rmtree(out)
    app.v_out.set(str(out))
    app.v_autorun.set(False)
    app.start_collect()
    assert pump(app, 300), "one-click collect+analyze did not finish"
    assert app.last_collect_dir and Path(app.last_collect_dir).exists(), "collect dir missing"
    assert (out / "summary.md").exists(), "summary.md missing"
    assert app.last_analyze_out, "auto analyze did not run"
    assert (out / "analysis" / "analysis.md").exists(), "analysis.md missing after one-click"
    print("one-click via GUI OK ->", app.last_collect_dir)

    root.destroy()
    shutil.rmtree(out, ignore_errors=True)
    print("TEST_GUI OK")


if __name__ == "__main__":
    main()
