#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static void run_io(int n) {
    char path[64], buf[4096];
    memset(buf, 'A', sizeof(buf));
    snprintf(path, sizeof(path), "/tmp/oi_xray_%d.tmp", (int)getpid());

    for (int i = 0; i < n; i++) {
        int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd >= 0) {
            write(fd, buf, sizeof(buf));
            lseek(fd, 0, SEEK_SET);
            read(fd, buf, sizeof(buf));
            close(fd);
        }
        unlink(path);
        usleep(40000);
    }
}

static void run_mem(int n) {
    for (int i = 1; i <= n; i++) {
        size_t sz = (size_t)i * 256 * 1024;
        char *p = (char *)malloc(sz);
        if (p) {
            memset(p, 1, sz);
            free(p);
        }
        void *m = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (m != MAP_FAILED) {
            memset(m, 2, 65536);
            munmap(m, 65536);
        }
        usleep(40000);
    }
}

int main(int argc, char *argv[]) {
    const char *mode = (argc > 1) ? argv[1] : "io";
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (strcmp(mode, "mem") == 0) {
        run_mem(8);
    } else {
        run_io(8);
    }

    if (pid > 0) {
        waitpid(pid, NULL, 0);
        printf("Done target program (mode=%s).\n", mode);
    }
    return 0;
}
