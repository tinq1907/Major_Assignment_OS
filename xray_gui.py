import os
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk

DTRACE_SCRIPT = r"""
syscall:::entry
/progenyof($target)/
{
    self->ts = timestamp;
    @cnt[probefunc] = count();
    @pids[pid] = count();
}

syscall:::return
/progenyof($target) && self->ts/
{
    @ns[probefunc] = sum(timestamp - self->ts);
    self->ts = 0;
}

tick-200ms
{
    printf("XRAY_BEGIN\n");
    printa("XRAY_C|%s|%@d\n", @cnt);
    printa("XRAY_T|%s|%@d\n", @ns);
    printa("XRAY_P|%d|%@d\n", @pids);
    printf("XRAY_END\n");
}

END
{
    printf("XRAY_BEGIN\n");
    printa("XRAY_C|%s|%@d\n", @cnt);
    printa("XRAY_T|%s|%@d\n", @ns);
    printa("XRAY_P|%d|%@d\n", @pids);
    printf("XRAY_END\n");
}
"""


class SyscallXRayApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Syscall & DTrace X-Ray (OpenIndiana)")
        self.root.geometry("760x450")

        base_dir = os.path.dirname(os.path.abspath(__file__))
        target_bin = os.path.join(base_dir, "syscall_target")
        self.presets = [
            f"{target_bin} io",
            f"{target_bin} mem",
            "/usr/sbin/zfs list",
        ]

        self.proc = None
        self.q = queue.Queue()
        self.counts = {}
        self.times_ns = {}
        self.pids = {}
        self.mode_var = tk.StringVar(value="count")

        self.ui_font = tkfont.nametofont("TkDefaultFont")
        self.mono_font = tkfont.nametofont("TkFixedFont")

        self._build_ui()
        self.root.after(100, self._poll)

    def _build_ui(self):
        # Thanh chọn lệnh (có thể chọn preset hoặc tự gõ lệnh bất kỳ)
        top = ttk.Frame(self.root, padding=(10, 10, 10, 6))
        top.pack(fill="x")

        ttk.Label(top, text="Command:").pack(side="left")
        self.cmd_var = tk.StringVar(value=self.presets[0])
        self.cmd_box = ttk.Combobox(top, textvariable=self.cmd_var, values=self.presets)
        self.cmd_box.pack(side="left", fill="x", expand=True, padx=6)

        self.run_btn = ttk.Button(top, text="Run & Trace", command=self.start_trace)
        self.run_btn.pack(side="left", padx=(0, 4))

        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop_trace, state="disabled")
        self.stop_btn.pack(side="left")

        # Thanh chọn tiêu chí sắp xếp & thông số tóm tắt
        bar = ttk.Frame(self.root, padding=(10, 2, 10, 6))
        bar.pack(fill="x")

        ttk.Label(bar, text="Metric:").pack(side="left")
        ttk.Radiobutton(
            bar, text="Syscall Count", variable=self.mode_var,
            value="count", command=self._draw
        ).pack(side="left", padx=(4, 8))
        ttk.Radiobutton(
            bar, text="Kernel Time (us)", variable=self.mode_var,
            value="time", command=self._draw
        ).pack(side="left")

        self.summary_var = tk.StringVar(value="PIDs: 0  |  Total: 0 calls  |  Kernel: 0.00 ms")
        ttk.Label(bar, textvariable=self.summary_var).pack(side="right")

        # Khu vực biểu đồ nền trắng sạch sẽ
        self.canvas = tk.Canvas(
            self.root, bg="white", highlightthickness=1, highlightbackground="#b8b8b8"
        )
        self.canvas.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self.canvas.bind("<Configure>", lambda _e: self._draw())

        # Thanh trạng thái dưới cùng
        self.status_var = tk.StringVar(value="Status: Ready")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, padding=(10, 0, 10, 8))
        status_bar.pack(fill="x")

    def start_trace(self):
        cmd = self.cmd_var.get().strip()
        if not cmd:
            return
        self.counts.clear()
        self.times_ns.clear()
        self.pids.clear()
        self._draw()

        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_var.set("Status: Running DTrace...")

        threading.Thread(target=self._worker, args=(cmd,), daemon=True).start()

    def stop_trace(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        self.status_var.set("Status: Stopped")

    def _worker(self, cmd):
        try:
            self.proc = subprocess.Popen(
                ["dtrace", "-q", "-c", cmd, "-n", DTRACE_SCRIPT],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            cur_c, cur_t, cur_p = {}, {}, {}
            in_frame = False

            for line in self.proc.stdout:
                s = line.strip()
                if s == "XRAY_BEGIN":
                    cur_c, cur_t, cur_p = {}, {}, {}
                    in_frame = True
                elif s == "XRAY_END":
                    in_frame = False
                    self.q.put(("DATA", cur_c, cur_t, cur_p))
                elif in_frame and "|" in s:
                    parts = s.split("|")
                    if len(parts) != 3:
                        continue
                    tag, key, val = parts
                    try:
                        iv = int(val)
                    except ValueError:
                        continue
                    if tag == "XRAY_C":
                        cur_c[key] = iv
                    elif tag == "XRAY_T":
                        cur_t[key] = iv
                    elif tag == "XRAY_P":
                        cur_p[key] = iv

            err = self.proc.stderr.read().strip()
            rc = self.proc.wait()
            self.q.put(("DONE", rc, err))
        except Exception as exc:
            self.q.put(("ERR", str(exc)))

    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "DATA":
                    _, self.counts, self.times_ns, self.pids = msg
                    self._draw()
                elif msg[0] == "DONE":
                    _, rc, err = msg
                    self.run_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    if rc == 0:
                        self.status_var.set("Status: Finished (rc=0)")
                    else:
                        detail = err.splitlines()[-1] if err else f"rc={rc}"
                        self.status_var.set(f"Status: Error ({detail[:60]})")
                elif msg[0] == "ERR":
                    self.run_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    self.status_var.set(f"Status: Error ({msg[1]})")
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _draw(self):
        total_calls = sum(self.counts.values())
        total_ms = sum(self.times_ns.values()) / 1_000_000.0
        pid_list = ", ".join(sorted(self.pids.keys())) if self.pids else "-"
        self.summary_var.set(
            f"PIDs ({len(self.pids)}): {pid_list}  |  Total: {total_calls} calls  |  Kernel: {total_ms:.2f} ms"
        )

        self.canvas.delete("all")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        if w < 120 or h < 100:
            return

        if not self.counts:
            self.canvas.create_text(
                w // 2, h // 2,
                text="Select a workload or OS command and click 'Run & Trace'",
                fill="#666666", font=self.ui_font
            )
            return

        metric = self.mode_var.get()
        if metric == "count":
            rows = sorted(self.counts.items(), key=lambda x: -x[1])[:8]
            bar_color = "#3b6ea5"
            title = "Top 8 System Calls by Invocation Count (Parent + Child)"
        else:
            rows = sorted(
                [(k, self.times_ns.get(k, 0) / 1000.0) for k in self.counts],
                key=lambda x: -x[1]
            )[:8]
            bar_color = "#2e7d63"
            title = "Top 8 System Calls by Kernel Execution Time (microseconds)"

        self.canvas.create_text(14, 16, text=title, anchor="w", fill="#222222", font=self.ui_font)

        max_val = max((v for _, v in rows), default=1) or 1
        pad_l, pad_r, pad_t, pad_b = 110, 155, 40, 16
        avail_w = max(w - pad_l - pad_r, 60)
        row_h = max((h - pad_t - pad_b) / max(len(rows), 1), 24)
        bar_h = min(row_h * 0.56, 26)

        for i, (name, val) in enumerate(rows):
            cy = pad_t + i * row_h + row_h / 2
            y0, y1 = cy - bar_h / 2, cy + bar_h / 2
            bw = max((val / max_val) * avail_w, 3)

            self.canvas.create_text(
                pad_l - 8, cy, text=f"{name}()", anchor="e", fill="#111111", font=self.mono_font
            )
            self.canvas.create_rectangle(
                pad_l, y0, pad_l + bw, y1, fill=bar_color, outline=""
            )

            cnt = self.counts.get(name, 0)
            us = self.times_ns.get(name, 0) / 1000.0
            label = f"{cnt} ({us:.1f} us)" if metric == "count" else f"{us:.1f} us ({cnt} calls)"
            self.canvas.create_text(
                pad_l + bw + 8, cy, text=label, anchor="w", fill="#222222", font=self.mono_font
            )


if __name__ == "__main__":
    root = tk.Tk()
    SyscallXRayApp(root)
    root.mainloop()
