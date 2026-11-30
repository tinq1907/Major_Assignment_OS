# Syscall & DTrace X-Ray (OpenIndiana)

An interactive system call profiler and visualizer built for **OpenIndiana (illumos)** as part of the Operating Systems Major Assignment. The application executes either a custom POSIX C workload or native OpenIndiana system utilities under **DTrace**, capturing real-time invocation counts and kernel-mode execution latency (`µs`) across parent and forked child processes.

## Repository Structure

* `syscall_target.c` — Multi-process POSIX C workload (`fork`, `open`, `write`, `lseek`, `read`, `close`, `unlink`, `malloc`, `free`, `mmap`, `munmap`, `waitpid`) supporting two selectable execution profiles:
  * `io` — Iterative temporary file I/O workload across parent and child processes.
  * `mem` — Iterative heap (`malloc`/`free`) and anonymous virtual memory (`mmap`/`munmap`) workload.
* `xray_gui.py` — Python 3 + Tkinter graphical frontend embedding a dynamic `dtrace` script (`syscall:::entry`, `syscall:::return`, filtered via `progenyof($target)`). Displays traced PIDs, total calls, cumulative kernel time, and a live Top 8 horizontal bar chart toggleable between **Syscall Count** and **Kernel Time (`us`)**.

## Prerequisites (OpenIndiana Hipster)

Install the required compiler, system headers, Git client, and Tkinter library via IPS (`pkg`):

```bash
sudo pkg refresh --full
sudo pkg install git gcc-13 system/header tkinter-39
```

## Build & Run

1. **Clone the repository:**
   ```bash
   git clone https://github.com/tinq1907/BTL.git ~/xray_app
   cd ~/xray_app
   ```

2. **Compile and validate the C workload:**
   ```bash
   gcc -Wall -O2 syscall_target.c -o syscall_target
   ./syscall_target io
   ```

3. **Launch the DTrace X-Ray GUI (requires superuser privileges for kernel probes):**
   ```bash
   sudo python3 xray_gui.py
   ```

4. Select a preset (`syscall_target io`, `syscall_target mem`, or `/usr/sbin/zfs list`) or enter any custom command, then click **Run & Trace**. Toggle between **Syscall Count** and **Kernel Time (us)** to inspect call frequency versus kernel execution latency.

## Sample Profiling Results (`Status: Finished (rc=0)`)

| Workload / Command | Traced PIDs | Total Calls | Kernel Time | Key Observations |
| :--- | :---: | :---: | :---: | :--- |
| `syscall_target io` | 2 (Parent + Child) | 139 | ~656.9 ms | `write()` (17), `open()`/`read()`/`lseek()`/`close()`/`unlink()` (16 each) |
| `syscall_target mem` | 2 (Parent + Child) | 104 | ~707.1 ms | `brk()` (34), `mmap()` (17), `munmap()` (16) dominate heap & VM activity |
| `/usr/sbin/zfs list` | 1 (Single Process) | 193 | ~3.0 ms | `lwp_cond_broadcast()` leads count (51); `ioctl()` dominates latency (~2,146 `µs`) |

## Group Information

* **Course:** Operating Systems — Major Assignment
* **Group:** 3
  * Nguyen Quoc Thai (`B23DCCN745`) — Group Leader
  * Tran Thi Mai Anh (`B24DCCE022`)
  * Nguyen Bao Phuong (`B24DCCE218`)
