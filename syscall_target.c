#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    const char *msg = "OpenIndiana illumos syscall trace sample\n";
    char buf[128];
    char tmp_file[64];

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    /* Tao ten file rieng theo PID de tien trinh cha va con khong xung dot */
    snprintf(tmp_file, sizeof(tmp_file), "/tmp/oi_xray_%d.txt", (int)getpid());

    for (int round = 0; round < 5; round++) {
        int fd = open(tmp_file, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd >= 0) {
            write(fd, msg, strlen(msg));
            lseek(fd, 0, SEEK_SET);
            read(fd, buf, sizeof(buf) - 1);
            close(fd);
        }

        /* Cap phat bo nho dong de kich hoat brk() / mmap() */
        size_t sz = (size_t)(256 * 1024 + round * 65536);
        char *mem = (char *)malloc(sz);
        if (mem) {
            mem[0] = (char)round;
            mem[sz - 1] = 'Z';
            free(mem);
        }
        usleep(200000);
    }

    unlink(tmp_file);

    if (pid == 0) {
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    printf("Done target program.\n");
    return 0;
}