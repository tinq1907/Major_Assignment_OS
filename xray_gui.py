import os
import re
import subprocess
import threading
import tkinter as tk
from tkinter import ttk

SYSCALLS = ["open", "read", "write", "mmap", "brk"]


class DTraceXRayApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Syscall & DTrace X-Ray (OpenIndiana)")
        self.root.geometry("760x480")

        self.counts = {s: 0 for s in SYSCALLS}
        self.proc = None
        self.running = False
        self.lock = threading.Lock()

        top = ttk.Frame(root, padding=10)
        top.pack(fill=tk.X)

        ttk.Label(top, text="Target binary:").pack(side=tk.LEFT)
        self.entry_bin = ttk.Entry(top, width=32)
        self.entry_bin.insert(0, os.path.abspath("./syscall_target"))
        self.entry_bin.pack(side=tk.LEFT, padx=6)

        self.btn_run = ttk.Button(top, text="Run & Trace", command=self.start_trace)
        self.btn_run.pack(side=tk.LEFT, padx=4)

        self.btn_stop = ttk.Button(top, text="Stop", command=self.stop_trace, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT)

        self.lbl_status = ttk.Label(root, text="Status: Idle (Uses pfexec dtrace on illumos kernel)")
        self.lbl_status.pack(anchor=tk.W, padx=12)

        self.canvas = tk.Canvas(root, bg="#f8fafc", highlightthickness=1, highlightbackground="#cbd5e1")
        self.canvas.pack(fill=tk.BOTH, expand=True, padx=12, pady=10)

        self.poll_ui()

    def build_dtrace_script(self) -> str:
        # progenyof($target) bat ca tien trinh cha lan tien trinh con tao tu fork()
        # Probe END dam bao in not du lieu cuoi cung truoc khi DTrace thoat
        return r"""
        syscall::open*:entry,
        syscall::read:entry,
        syscall::write:entry,
        syscall::mmap:entry,
        syscall::brk:entry
        /progenyof($target)/
        {
            @[probefunc] = count();
        }
        tick-500ms
        {
            printa("%s=%@d\n", @);
            trunc(@);
        }
        END
        {
            printa("%s=%@d\n", @);
        }
        """

    def start_trace(self):
        target = self.entry_bin.get().strip()
        if not os.path.isfile(target) or not os.access(target, os.X_OK):
            self.lbl_status.config(text=f"Status: Executable not found: {target}")
            return

        with self.lock:
            self.counts = {s: 0 for s in SYSCALLS}
            self.running = True

        self.btn_run.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.lbl_status.config(text="Status: Tracing via DTrace...")

        threading.Thread(target=self._worker, args=(target,), daemon=True).start()

    def _worker(self, target: str):
        d_script = self.build_dtrace_script()
        prefix = [] if os.geteuid() == 0 else ["pfexec"]
        cmd = prefix + ["dtrace", "-q", "-n", d_script, "-c", target]

        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                line = line.strip()
                m = re.match(r"^([a-zA-Z0-9_]+)=(\d+)$", line)
                if m:
                    fname, val = m.group(1), int(m.group(2))
                    # Gom openat / open64 -> open
                    key = "open" if fname.startswith("open") else fname
                    if key in self.counts:
                        with self.lock:
                            self.counts[key] += val
            err = self.proc.stderr.read().strip() if self.proc.stderr else ""
            rc = self.proc.wait()
            msg = f"Status: Finished (rc={rc})"
            if err and rc != 0:
                msg += f" | {err[:120]}"
            self.root.after(0, lambda m=msg: self.lbl_status.config(text=m))
        except Exception as exc:
            self.root.after(0, lambda e=str(exc): self.lbl_status.config(text=f"Status: Error - {e}"))
        finally:
            with self.lock:
                self.running = False
            self.proc = None
            self.root.after(0, self._reset_buttons)

    def _reset_buttons(self):
        self.btn_run.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)

    def stop_trace(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def draw_bars(self):
        self.canvas.delete("all")
        w = max(self.canvas.winfo_width(), 200)
        h = max(self.canvas.winfo_height(), 150)

        with self.lock:
            snap = dict(self.counts)

        max_val = max(max(snap.values()), 1)
        pad_x, pad_top, pad_bot = 50, 35, 45
        plot_w = max(w - 2 * pad_x, 50)
        plot_h = max(h - pad_top - pad_bot, 40)

        n = len(SYSCALLS)
        slot_w = plot_w / n
        bar_w = max(slot_w * 0.55, 16)

        self.canvas.create_text(
            14, 16, anchor=tk.W,
            text="System Call Counts (cumulative - Parent + Child)",
            font=("Sans", 11, "bold"), fill="#0f172a"
        )

        base_y = h - pad_bot
        self.canvas.create_line(pad_x - 10, base_y, w - pad_x + 10, base_y, fill="#64748b", width=2)

        colors = ["#2563eb", "#0d9488", "#d97706", "#7c3aed", "#dc2626"]
        for i, name in enumerate(SYSCALLS):
            val = snap[name]
            bh = (val / max_val) * (plot_h - 10)
            cx = pad_x + (i + 0.5) * slot_w
            x0 = cx - bar_w / 2
            y0 = base_y - bh
            x1 = cx + bar_w / 2

            self.canvas.create_rectangle(x0, y0, x1, base_y, fill=colors[i % len(colors)], outline="")
            self.canvas.create_text(cx, y0 - 10, text=str(val), font=("Sans", 10, "bold"), fill="#1e293b")
            self.canvas.create_text(cx, base_y + 18, text=f"{name}()", font=("Sans", 10), fill="#0f172a")

    def poll_ui(self):
        self.draw_bars()
        self.root.after(250, self.poll_ui)


def main():
    root = tk.Tk()
    DTraceXRayApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()