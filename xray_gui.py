import csv
import os
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, ttk

DTRACE_SCRIPT = r"""
syscall:::entry
/progenyof($target)/
{
    self->ts = timestamp;
    @cnt[probefunc] = count();
    @pidcnt[pid, execname] = count();
}

syscall:::return
/progenyof($target) && self->ts/
{
    @ns[probefunc] = sum(timestamp - self->ts);
    self->ts = 0;
}

tick-250ms
{
    printf("---FRAME---\n");
    printa("CNT|%s|%@d\n", @cnt);
    printa("TIME|%s|%@d\n", @ns);
    printa("PID|%d|%s|%@d\n", @pidcnt);
    printf("---ENDFRAME---\n");
}

END
{
    printf("---FRAME---\n");
    printa("CNT|%s|%@d\n", @cnt);
    printa("TIME|%s|%@d\n", @ns);
    printa("PID|%d|%s|%@d\n", @pidcnt);
    printf("---ENDFRAME---\n");
}
"""

BG = "#0f172a"
PANEL = "#1e293b"
CARD = "#162033"
TEXT = "#f8fafc"
MUTED = "#94a3b8"
ACCENT = "#38bdf8"
BAR_COLORS = [
    "#38bdf8", "#34d399", "#f59e0b", "#a78bfa",
    "#f43f5e", "#22d3ee", "#fb923c", "#4ade80"
]


class DTraceXRayApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Syscall & DTrace X-Ray v2.0 — OpenIndiana Kernel Analyzer")
        self.root.geometry("1040x680")
        self.root.configure(bg=BG)

        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.target_bin = os.path.join(self.base_dir, "syscall_target")

        self.presets = {
            "C Target — Mixed (I/O + Memory + Fork)": f"{self.target_bin} mixed",
            "C Target — Heavy File I/O": f"{self.target_bin} io",
            "C Target — Heavy Memory (brk/mmap)": f"{self.target_bin} mem",
            "OS Live — ZFS Dataset List (zfs list)": "/usr/sbin/zfs list",
            "OS Live — List /usr/bin (ls -la)": "/usr/bin/ls -la /usr/bin",
            "OS Live — Process Snapshot (ps -ef)": "/usr/bin/ps -ef",
        }

        self.proc = None
        self.q = queue.Queue()
        self.counts = {}
        self.times_ns = {}
        self.pid_counts = {}
        self.metric_mode = tk.StringVar(value="count")  # "count" or "time"

        self._setup_style()
        self._build_ui()
        self.root.after(100, self._poll_queue)

    def _setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Dark.Treeview",
            background=CARD,
            foreground=TEXT,
            fieldbackground=CARD,
            rowheight=24,
            borderwidth=0,
            font=("DejaVu Sans Mono", 9),
        )
        style.configure(
            "Dark.Treeview.Heading",
            background="#334155",
            foreground=TEXT,
            font=("DejaVu Sans", 9, "bold"),
            relief="flat",
        )
        style.map("Dark.Treeview", background=[("selected", "#2563eb")])

    def _build_ui(self):
        # Header & Controls
        top = tk.Frame(self.root, bg=PANEL, padx=14, pady=10)
        top.pack(fill="x", padx=12, pady=(12, 8))

        tk.Label(
            top, text="SYSCALL & DTRACE X-RAY", bg=PANEL, fg=ACCENT,
            font=("DejaVu Sans", 13, "bold")
        ).grid(row=0, column=0, sticky="w")

        self.status_lbl = tk.Label(
            top, text="Status: Ready", bg=PANEL, fg="#34d399",
            font=("DejaVu Sans", 10, "bold")
        )
        self.status_lbl.grid(row=0, column=1, columnspan=3, sticky="e")

        tk.Label(
            top, text="Preset:", bg=PANEL, fg=MUTED, font=("DejaVu Sans", 9)
        ).grid(row=1, column=0, sticky="w", pady=(8, 0))

        self.preset_var = tk.StringVar(value=list(self.presets.keys())[0])
        preset_cb = ttk.Combobox(
            top, textvariable=self.preset_var,
            values=list(self.presets.keys()), state="readonly", width=40
        )
        preset_cb.grid(row=1, column=1, sticky="w", padx=(6, 12), pady=(8, 0))
        preset_cb.bind("<<ComboboxSelected>>", self._on_preset_change)

        tk.Label(
            top, text="Command:", bg=PANEL, fg=MUTED, font=("DejaVu Sans", 9)
        ).grid(row=2, column=0, sticky="w", pady=(8, 0))

        self.cmd_var = tk.StringVar(value=self.presets[self.preset_var.get()])
        tk.Entry(
            top, textvariable=self.cmd_var, bg=BG, fg=TEXT, insertbackground=TEXT,
            relief="flat", font=("DejaVu Sans Mono", 9), width=58
        ).grid(row=2, column=1, sticky="we", padx=(6, 12), pady=(8, 0))

        btn_frame = tk.Frame(top, bg=PANEL)
        btn_frame.grid(row=1, column=2, rowspan=2, sticky="e", pady=(6, 0))

        self.run_btn = tk.Button(
            btn_frame, text="▶ Run & Trace", command=self.start_trace,
            bg="#0284c7", fg="white", activebackground="#0369a1",
            relief="flat", padx=14, pady=6, font=("DejaVu Sans", 9, "bold")
        )
        self.run_btn.pack(side="left", padx=4)

        self.stop_btn = tk.Button(
            btn_frame, text="■ Stop", command=self.stop_trace,
            bg="#dc2626", fg="white", activebackground="#b91c1c",
            relief="flat", padx=12, pady=6, font=("DejaVu Sans", 9, "bold"),
            state="disabled"
        )
        self.stop_btn.pack(side="left", padx=4)

        self.export_btn = tk.Button(
            btn_frame, text="Export CSV", command=self.export_csv,
            bg="#334155", fg=TEXT, activebackground="#475569",
            relief="flat", padx=12, pady=6, font=("DejaVu Sans", 9)
        )
        self.export_btn.pack(side="left", padx=4)
        top.columnconfigure(1, weight=1)

        # KPI Cards
        kpi_row = tk.Frame(self.root, bg=BG)
        kpi_row.pack(fill="x", padx=12, pady=4)
        self.kpi_total = self._make_kpi(kpi_row, "TOTAL SYSCALLS", "0", "#38bdf8")
        self.kpi_time = self._make_kpi(kpi_row, "KERNEL TIME", "0.00 ms", "#34d399")
        self.kpi_pids = self._make_kpi(kpi_row, "PROCESSES TRACED", "0", "#a78bfa")
        self.kpi_top = self._make_kpi(kpi_row, "HOTTEST SYSCALL", "—", "#f59e0b")

        # Main Split: Left Chart, Right PID & Table
        main = tk.Frame(self.root, bg=BG)
        main.pack(fill="both", expand=True, padx=12, pady=(6, 12))

        left = tk.Frame(main, bg=PANEL, padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        chart_hdr = tk.Frame(left, bg=PANEL)
        chart_hdr.pack(fill="x", pady=(0, 6))
        tk.Label(
            chart_hdr, text="Top 8 System Calls (Live DTrace)", bg=PANEL, fg=TEXT,
            font=("DejaVu Sans", 10, "bold")
        ).pack(side="left")

        tk.Radiobutton(
            chart_hdr, text="By Latency (µs)", variable=self.metric_mode,
            value="time", command=self._redraw, bg=PANEL, fg=TEXT,
            selectcolor=BG, activebackground=PANEL, activeforeground=TEXT
        ).pack(side="right", padx=4)
        tk.Radiobutton(
            chart_hdr, text="By Count", variable=self.metric_mode,
            value="count", command=self._redraw, bg=PANEL, fg=TEXT,
            selectcolor=BG, activebackground=PANEL, activeforeground=TEXT
        ).pack(side="right", padx=4)

        self.canvas = tk.Canvas(left, bg=CARD, highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda e: self._redraw())

        # Right panel: PID Breakdown + Top Syscall Details
        right = tk.Frame(main, bg=PANEL, padx=10, pady=10, width=360)
        right.pack(side="right", fill="both")
        right.pack_propagate(False)

        tk.Label(
            right, text="Processes Traced (Parent & Children)", bg=PANEL, fg=TEXT,
            font=("DejaVu Sans", 10, "bold")
        ).pack(anchor="w", pady=(0, 4))

        self.pid_tree = ttk.Treeview(
            right, columns=("pid", "exec", "calls"), show="headings",
            height=5, style="Dark.Treeview"
        )
        self.pid_tree.heading("pid", text="PID")
        self.pid_tree.heading("exec", text="Process")
        self.pid_tree.heading("calls", text="Syscalls")
        self.pid_tree.column("pid", width=65, anchor="center")
        self.pid_tree.column("exec", width=165, anchor="w")
        self.pid_tree.column("calls", width=85, anchor="e")
        self.pid_tree.pack(fill="x", pady=(0, 10))

        tk.Label(
            right, text="Detailed Syscall Breakdown", bg=PANEL, fg=TEXT,
            font=("DejaVu Sans", 10, "bold")
        ).pack(anchor="w", pady=(0, 4))

        self.sys_tree = ttk.Treeview(
            right, columns=("name", "cnt", "us"), show="headings",
            style="Dark.Treeview"
        )
        self.sys_tree.heading("name", text="Syscall")
        self.sys_tree.heading("cnt", text="Count")
        self.sys_tree.heading("us", text="Kernel (µs)")
        self.sys_tree.column("name", width=130, anchor="w")
        self.sys_tree.column("cnt", width=75, anchor="e")
        self.sys_tree.column("us", width=110, anchor="e")
        self.sys_tree.pack(fill="both", expand=True)

    def _make_kpi(self, parent, title, value, color):
        f = tk.Frame(parent, bg=PANEL, padx=12, pady=8)
        f.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(f, text=title, bg=PANEL, fg=MUTED, font=("DejaVu Sans", 8, "bold")).pack(anchor="w")
        val_lbl = tk.Label(f, text=value, bg=PANEL, fg=color, font=("DejaVu Sans", 15, "bold"))
        val_lbl.pack(anchor="w", pady=(2, 0))
        return val_lbl

    def _on_preset_change(self, _event=None):
        self.cmd_var.set(self.presets[self.preset_var.get()])

    def start_trace(self):
        cmd_str = self.cmd_var.get().strip()
        if not cmd_str:
            return
        self.counts.clear()
        self.times_ns.clear()
        self.pid_counts.clear()
        self._redraw()

        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_lbl.config(text="Status: Tracing kernel probes...", fg="#f59e0b")

        t = threading.Thread(target=self._run_dtrace, args=(cmd_str,), daemon=True)
        t.start()

    def stop_trace(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        self.status_lbl.config(text="Status: Stopped by user", fg="#f43f5e")

    def _run_dtrace(self, cmd_str):
        try:
            self.proc = subprocess.Popen(
                ["dtrace", "-q", "-c", cmd_str, "-n", DTRACE_SCRIPT],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            cur_cnt, cur_ns, cur_pid = {}, {}, {}
            in_frame = False

            for line in self.proc.stdout:
                line = line.strip()
                if line == "---FRAME---":
                    cur_cnt, cur_ns, cur_pid = {}, {}, {}
                    in_frame = True
                elif line == "---ENDFRAME---":
                    in_frame = False
                    self.q.put(("FRAME", cur_cnt, cur_ns, cur_pid))
                elif in_frame and "|" in line:
                    parts = line.split("|")
                    tag = parts[0]
                    try:
                        if tag == "CNT" and len(parts) == 3:
                            cur_cnt[parts[1]] = int(parts[2])
                        elif tag == "TIME" and len(parts) == 3:
                            cur_ns[parts[1]] = int(parts[2])
                        elif tag == "PID" and len(parts) == 4:
                            cur_pid[(parts[1], parts[2])] = int(parts[3])
                    except ValueError:
                        pass

            err = self.proc.stderr.read().strip()
            rc = self.proc.wait()
            self.q.put(("DONE", rc, err))
        except Exception as exc:
            self.q.put(("ERROR", str(exc)))

    def _poll_queue(self):
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "FRAME":
                    _, self.counts, self.times_ns, self.pid_counts = item
                    self._redraw()
                elif item[0] == "DONE":
                    _, rc, err = item
                    self.run_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    if rc == 0:
                        self.status_lbl.config(text="Status: Finished (rc=0)", fg="#34d399")
                    else:
                        msg = err.splitlines()[-1] if err else f"rc={rc}"
                        self.status_lbl.config(text=f"Status: Error ({msg[:48]})", fg="#f43f5e")
                elif item[0] == "ERROR":
                    self.run_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    self.status_lbl.config(text=f"Error: {item[1]}", fg="#f43f5e")
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _redraw(self):
        # Update KPIs
        total_calls = sum(self.counts.values())
        total_ms = sum(self.times_ns.values()) / 1_000_000.0
        self.kpi_total.config(text=f"{total_calls:,}")
        self.kpi_time.config(text=f"{total_ms:.2f} ms")
        self.kpi_pids.config(text=str(len(self.pid_counts)))

        if self.counts:
            top_sys = max(self.counts.items(), key=lambda x: x[1])[0]
            self.kpi_top.config(text=f"{top_sys}()")
        else:
            self.kpi_top.config(text="—")

        # Update PID table
        self.pid_tree.delete(*self.pid_tree.get_children())
        for (pid, exe), cnt in sorted(self.pid_counts.items(), key=lambda x: -x[1]):
            self.pid_tree.insert("", "end", values=(pid, exe, f"{cnt:,}"))

        # Update Syscall detail table
        self.sys_tree.delete(*self.sys_tree.get_children())
        for name, cnt in sorted(self.counts.items(), key=lambda x: -x[1]):
            us = self.times_ns.get(name, 0) / 1000.0
            self.sys_tree.insert("", "end", values=(f"{name}()", f"{cnt:,}", f"{us:,.1f}"))

        # Draw Horizontal Bar Chart (Top 8)
        self.canvas.delete("all")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        if w < 100 or h < 100:
            return

        if not self.counts:
            self.canvas.create_text(
                w // 2, h // 2, text="Click '▶ Run & Trace' to start live kernel X-Ray",
                fill=MUTED, font=("DejaVu Sans", 11)
            )
            return

        mode = self.metric_mode.get()
        if mode == "count":
            data = sorted(self.counts.items(), key=lambda x: -x[1])[:8]
            unit = ""
        else:
            data = sorted(
                [(k, self.times_ns.get(k, 0) / 1000.0) for k in self.counts],
                key=lambda x: -x[1]
            )[:8]
            unit = " µs"

        max_val = max((v for _, v in data), default=1) or 1
        pad_l, pad_r, pad_t, pad_b = 115, 95, 22, 20
        avail_w = max(w - pad_l - pad_r, 50)
        row_h = max((h - pad_t - pad_b) / max(len(data), 1), 28)
        bar_h = min(row_h * 0.58, 34)

        for idx, (name, val) in enumerate(data):
            cy = pad_t + idx * row_h + row_h / 2
            y0, y1 = cy - bar_h / 2, cy + bar_h / 2
            bar_w = max((val / max_val) * avail_w, 4)
            color = BAR_COLORS[idx % len(BAR_COLORS)]

            # Label
            self.canvas.create_text(
                pad_l - 10, cy, text=f"{name}()", anchor="e",
                fill=TEXT, font=("DejaVu Sans Mono", 9, "bold")
            )
            # Track background
            self.canvas.create_rectangle(
                pad_l, y0, pad_l + avail_w, y1, fill="#0f172a", outline=""
            )
            # Active bar
            self.canvas.create_rectangle(
                pad_l, y0, pad_l + bar_w, y1, fill=color, outline=""
            )
            # Value text
            val_str = f"{int(val):,}" if mode == "count" else f"{val:,.1f}{unit}"
            self.canvas.create_text(
                pad_l + bar_w + 8, cy, text=val_str, anchor="w",
                fill=color, font=("DejaVu Sans Mono", 9, "bold")
            )

    def export_csv(self):
        if not self.counts:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
            initialfile="dtrace_xray_report.csv"
        )
        if not path:
            return
        with open(path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Syscall", "Count", "Kernel_Time_us"])
            for name, cnt in sorted(self.counts.items(), key=lambda x: -x[1]):
                writer.writerow([name, cnt, round(self.times_ns.get(name, 0) / 1000.0, 2)])
        self.status_lbl.config(text=f"Exported: {os.path.basename(path)}", fg="#38bdf8")


if __name__ == "__main__":
    root = tk.Tk()
    DTraceXRayApp(root)
    root.mainloop()
