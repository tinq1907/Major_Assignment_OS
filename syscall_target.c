#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/mman.h>

static void run_io_workload(int iterations) {
    char filename[64];
    char buf[4096];
    memset(buf, 'A', sizeof(buf));
    snprintf(filename, sizeof(filename), "/tmp/oi_xray_%d.txt", (int)getpid());

    for (int i = 0; i < iterations; i++) {
        int fd = open(filename, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd >= 0) {
            write(fd, buf, sizeof(buf));
            lseek(fd, 0, SEEK_SET);
            read(fd, buf, sizeof(buf));
            close(fd);
        }
        unlink(filename);
        usleep(70000); // 70ms de bieu do cap nhat dong theo thoi gian thuc
    }
}

static void run_mem_workload(int iterations) {
    for (int i = 1; i <= iterations; i++) {
        size_t sz = (size_t)i * 256 * 1024;
        char *heap_ptr = (char *)malloc(sz);
        if (heap_ptr) {
            memset(heap_ptr, 1, sz);
            free(heap_ptr);
        }
        void *map_ptr = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
        if (map_ptr != MAP_FAILED) {
            memset(map_ptr, 2, 65536);
            munmap(map_ptr, 65536);
        }
        usleep(70000);
    }
}

int main(int argc, char *argv[]) {
    const char *mode = (argc > 1) ? argv[1] : "mixed";

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (strcmp(mode, "io") == 0) {
        run_io_workload(12);
    } else if (strcmp(mode, "mem") == 0) {
        run_mem_workload(12);
    } else {
        // mixed: ca file I/O va cap phat bo nho o ca tien trinh cha & con
        run_io_workload(6);
        run_mem_workload(6);
    }

    if (pid > 0) {
        waitpid(pid, NULL, 0);
        printf("Done target program (mode=%s).\n", mode);
    }
    return 0;
}
