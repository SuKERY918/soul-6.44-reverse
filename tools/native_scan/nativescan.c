// nativescan: scan another process's readable mappings for byte patterns (root).
// usage: nativescan <pid> <hex-pattern>... [--hits=N] [--ctx=BYTES] [--utf16]
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

typedef struct { unsigned char *b; size_t n; } pat_t;

static int load_pat(const char *hex, pat_t *p) {
    size_t n = strlen(hex);
    if (n == 0 || (n & 1)) return -1;
    p->n = n / 2;
    p->b = malloc(p->n);
    for (size_t i = 0; i < p->n; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        p->b[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static int load_pat_utf16(const char *ascii, pat_t *p) {
    size_t n = strlen(ascii);
    p->n = n * 2;
    p->b = malloc(p->n);
    for (size_t i = 0; i < n; i++) { p->b[2 * i] = (unsigned char)ascii[i]; p->b[2 * i + 1] = 0; }
    return 0;
}

static const unsigned char *find_pat(const unsigned char *buf, size_t n, const pat_t *p) {
    if (p->n == 0 || p->n > n) return NULL;
    const unsigned char *end = buf + n - p->n;
    const unsigned char *cur = buf;
    while (cur <= end) {
        const unsigned char *q = memchr(cur, p->b[0], (size_t)(end - cur) + 1);
        if (!q) return NULL;
        if (memcmp(q, p->b, p->n) == 0) return q;
        cur = q + 1;
    }
    return NULL;
}

static int printable(unsigned char c) { return c >= 0x20 && c < 0x7f; }

// Walk back/forward around q, print ASCII context; for utf16-shaped hits print char-by-char skipping NULs.
static void dump_ctx(const unsigned char *base, size_t have, const unsigned char *q, size_t ctxlen, int utf16, const char *label) {
    size_t off = (size_t)(q - base);
    size_t start = off;
    while (start > 0 && printable(base[start - 1]) && off - start < ctxlen) start--;
    size_t end = off;
    while (end < have && printable(base[end]) && end - off < ctxlen) end++;
    printf("  [%s] ctx(@+%zu): ", label, off);
    for (size_t i = start; i < end; i++) {
        unsigned char c = base[i];
        if (utf16 && (i - start) % 2 == 1) continue;
        if (c == '&') printf("&");
        else if (isprint(c)) putchar(c);
        else printf("\\x%02x", c);
    }
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <pid> <hexpat>... [--hits=N] [--ctx=B] [--utf16]\n", argv[0]); return 2; }
    long pid = atol(argv[1]);
    pat_t pats[64]; int np = 0;
    int utf16 = 0; long hits_max = 5; size_t ctxlen = 80;
    for (int i = 2; i < argc; i++) {
        if (strncmp(argv[i], "--hits=", 7) == 0) { hits_max = atol(argv[i] + 7); continue; }
        if (strncmp(argv[i], "--ctx=", 6) == 0) { ctxlen = (size_t)atol(argv[i] + 6); continue; }
        if (strcmp(argv[i], "--utf16") == 0) { utf16 = 1; continue; }
        if (np >= 64) break;
        if (utf16) { if (load_pat_utf16(argv[i], &pats[np]) == 0) np++; }
        else if (load_pat(argv[i], &pats[np]) == 0) np++;
    }
    if (!np) { fprintf(stderr, "no patterns\n"); return 2; }

    char maps[64], mem[64];
    snprintf(maps, sizeof maps, "/proc/%ld/maps", pid);
    snprintf(mem, sizeof mem, "/proc/%ld/mem", pid);
    FILE *f = fopen(maps, "r");
    if (!f) { perror("maps"); return 1; }
    int fd = open(mem, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror("mem"); return 1; }

    const size_t CHUNK = 8 * 1024 * 1024;
    unsigned char *buf = malloc(CHUNK + 4096);
    size_t maxpat = 0;
    for (int i = 0; i < np; i++) if (pats[i].n > maxpat) maxpat = pats[i].n;

    long hits = 0;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        unsigned long lo, hi; char perms[8]; char name[256] = "";
        int got = sscanf(line, "%lx-%lx %7s %*s %*s %*s %255[^\n]", &lo, &hi, perms, name);
        if (got < 3) continue;
        if (perms[0] != 'r') continue;
        size_t len = (size_t)(hi - lo);
        if (len == 0 || len > (size_t)3ll << 30) continue;
        size_t overlap = maxpat > 1 ? maxpat - 1 : 0;
        size_t step = CHUNK - overlap;
        for (size_t pos = 0; pos < len; pos += step) {
            size_t want = len - pos < CHUNK ? len - pos : CHUNK;
            ssize_t rd = pread(fd, buf, want, (off_t)(lo + pos));
            if (rd <= 0) break;
            size_t have = (size_t)rd;
            for (int i = 0; i < np; i++) {
                const unsigned char *cur = buf;
                size_t rem = have;
                while (rem >= pats[i].n) {
                    const unsigned char *q = find_pat(cur, rem, &pats[i]);
                    if (!q) break;
                    hits++;
                    printf("[hit %ld] %lx-%lx %s pat=%d addr=%lx\n", hits, lo, hi, name[0] ? name : "-", i, lo + pos + (size_t)(q - buf));
                    dump_ctx(buf, have, q, ctxlen, utf16, "near");
                    rem -= (size_t)(q - cur) + 1; cur = q + 1;
                    if (hits >= hits_max) { fclose(f); close(fd); return 0; }
                    if (rem < pats[i].n) break;
                }
            }
        }
    }
    fclose(f); close(fd);
    printf("[done] hits=%ld\n", hits);
    return 0;
}
