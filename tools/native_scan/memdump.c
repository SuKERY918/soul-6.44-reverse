// memdump: print printable strings from /proc/<pid>/mem range. root only.
// usage: memdump <pid> <hex-start> <len>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    long pid = atol(argv[1]);
    unsigned long start = strtoul(argv[2], NULL, 0);
    size_t len = (size_t)strtoul(argv[3], NULL, 0);
    char p[64];
    snprintf(p, sizeof p, "/proc/%ld/mem", pid);
    int fd = open(p, O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    unsigned char *b = malloc(len);
    ssize_t rd = pread(fd, b, len, (off_t)start);
    if (rd <= 0) { perror("pread"); return 1; }
    size_t run = 0;
    for (size_t i = 0; i <= (size_t)rd; i++) {
        int printable = i < (size_t)rd && (b[i] >= 0x20 && b[i] < 0x7f);
        if (printable) { run++; continue; }
        if (run >= 6) {
            printf("%#lx: ", start + i - run);
            for (size_t j = i - run; j < i; j++) putchar(b[j]);
            putchar('\n');
        }
        run = 0;
    }
    return 0;
}
