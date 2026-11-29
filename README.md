# Syscall & DTrace X-Ray (OpenIndiana)

An interactive system call tracing and visualization tool built for **OpenIndiana (illumos)** as part of the Operating Systems Major Assignment. The application executes a compiled POSIX C workload and uses OpenIndiana's native **DTrace** dynamic tracing framework to monitor and visualize kernel-level system calls in real time.

## Repository Structure

* `syscall_target.c` — Target workload written in C using standard POSIX APIs (`fork`, `open`, `write`, `lseek`, `read`, `close`, `malloc`, `free`, `unlink`, `waitpid`). It spawns a child process and performs iterative temporary file I/O and dynamic heap allocations.
* `xray_gui.py` — Python 3 + Tkinter graphical frontend that invokes `dtrace` with `progenyof($target)` filtering to capture cumulative system call counts (`open()`, `read()`, `write()`, `mmap()`, `brk()`) from both parent and child processes, rendering the results as a live bar chart.

## Prerequisites (OpenIndiana Hipster)

Install the required compiler, system headers, and Tkinter GUI library via IPS (`pkg`):

```bash
sudo pkg refresh --full
sudo pkg install git gcc-13 system/header tkinter-39
```

## Build & Run

1. **Clone the repository:**
   ```bash
   git clone https://github.com/tinq1907/Major_Assignment_OS.git ~/xray_app
   cd ~/xray_app
   ```

2. **Compile the C target workload:**
   ```bash
   gcc -Wall -O2 syscall_target.c -o syscall_target
   ```

3. **Run the DTrace X-Ray GUI (requires superuser privileges for DTrace kernel probes):**
   ```bash
   sudo python3 xray_gui.py
   ```

4. Click **Run & Trace** in the application window to execute `syscall_target` and inspect the recorded system call distribution.

## Expected Output (`Status: Finished (rc=0)`)

| System Call | Expected Count | Description |
| :--- | :---: | :--- |
| `open()` | 10 | 5 file-open iterations × 2 processes (parent + forked child) |
| `read()` | 10 | 5 file-read iterations × 2 processes |
| `write()` | 11 | 10 temporary file writes + 1 final `stdout` message |
| `mmap()` | 1 | Virtual memory mapping during binary/library setup |
| `brk()` | 22 | Heap segment expansions triggered by `malloc()` allocations |

## Group Information

* **Course:** Operating Systems — Major Assignment
* **Group:** 3
  * Nguyen Quoc Thai (`B23DCCN745`) — Group Leader
  * Tran Thi Mai Anh (`B24DCCE022`)
  * Nguyen Bao Phuong (`B24DCCE218`)
