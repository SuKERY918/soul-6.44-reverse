#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <ucontext.h>

#include "got_table.h"

#define BASE 0x7b5683c000UL
#define IMG_SIZE 0x52c000UL
#define IMG_PATH "/data/local/tmp/soulpower_full.bin"

static unsigned char *img;

static unsigned char *last_array;
static long last_len;

static void *jni_GetStringUTFChars(void *env, void *s, void *isCopy) {
    (void)env; (void)isCopy;
    fprintf(stderr, "[jni] GetStringUTFChars env=%p s=%p\n", env, s);
    return s;
}
static void jni_ReleaseStringUTFChars(void *env, void *s, const char *chars) {
    (void)env; (void)s; (void)chars;
}
static void *jni_NewByteArray(void *env, long len) {
    (void)env;
    last_len = len;
    last_array = (unsigned char *)calloc(1, len ? len : 1);
    return last_array;
}
static void jni_SetByteArrayRegion(void *env, void *a, long start, long len, const void *buf) {
    (void)env;
    memcpy((unsigned char *)a + start, buf, len);
}

static void *vtable[512];

#define CAVE (IMG_SIZE)
#define CAVE_SIZE 0x1000

static uint32_t enc_b(uint64_t from, uint64_t to) {
    int64_t d = (int64_t)to - (int64_t)from;
    return 0x14000000u | ((uint32_t)((d >> 2) & 0x03FFFFFF));
}
static uint32_t enc_bl(uint64_t from, uint64_t to) {
    int64_t d = (int64_t)to - (int64_t)from;
    return 0x94000000u | ((uint32_t)((d >> 2) & 0x03FFFFFF));
}
static void patch32(uint64_t off, uint32_t v) {
    memcpy(img + off, &v, 4);
}
static void skip_drimd(void) {
    uint64_t cave = (uint64_t)img + CAVE;
    uint32_t code[2];
    code[0] = 0x3900011Fu;
    code[1] = enc_b(cave + 4, (uint64_t)img + 0x395dd8);
    memcpy((void *)cave, code, sizeof(code));
    patch32(0x395dd4, enc_bl((uint64_t)img + 0x395dd4, cave));
    fprintf(stderr, "patched drimd at 0x395dd4 -> cave %llx\n", (unsigned long long)cave);
}
static void skip_smb(void) {
    uint64_t cave = (uint64_t)img + CAVE + 0x20;
    uint32_t code[2];
    code[0] = 0x3900001Fu;
    code[1] = enc_b(cave + 4, (uint64_t)img + 0x395e88);
    memcpy((void *)cave, code, sizeof(code));
    patch32(0x395e84, enc_bl((uint64_t)img + 0x395e84, cave));
    fprintf(stderr, "patched smb at 0x395e84 -> cave %llx\n", (unsigned long long)cave);
}

static void invoke_sret(void *fn, void *out, void *a0, void *a1) {
    register void *x8 asm("x8") = out;
    register void *x0 asm("x0") = a0;
    register void *x1 asm("x1") = a1;
    asm volatile(
        "blr %[fn]\n"
        : "+r"(x0), "+r"(x1), "+r"(x8)
        : [fn] "r"(fn)
        : "x2", "x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11", "x12",
          "x13", "x14", "x15", "x16", "x17", "lr", "memory", "cc");
}

static void die(const char *msg) {
    fprintf(stderr, "FATAL: %s\n", msg);
    exit(1);
}

static void *open_lib(const char *name) {
    void *h = dlopen(name, RTLD_NOW | RTLD_GLOBAL);
    if (h) return h;
    if (strcmp(name, "libc.so") == 0) {
        h = dlopen("/apex/com.android.runtime/lib64/bionic/libc.so", RTLD_NOW | RTLD_GLOBAL);
        if (h) return h;
        h = dlopen("/system/lib64/libc.so", RTLD_NOW | RTLD_GLOBAL);
    } else if (strcmp(name, "libmediandk.so") == 0) {
        h = dlopen("/system/lib64/libmediandk.so", RTLD_NOW | RTLD_GLOBAL);
    } else if (strcmp(name, "liblog.so") == 0) {
        h = dlopen("/system/lib64/liblog.so", RTLD_NOW | RTLD_GLOBAL);
    } else if (strcmp(name, "libdl.so") == 0) {
        h = dlopen("/apex/com.android.runtime/lib64/bionic/libdl.so", RTLD_NOW | RTLD_GLOBAL);
    }
    return h;
}

static void print_sym(const char *tag, uint64_t a) {
    Dl_info di;
    if (dladdr((void *)a, &di) && di.dli_sname) {
        fprintf(stderr, "  %s 0x%llx %s!%s+0x%llx\n", tag, (unsigned long long)a,
                di.dli_fname ? di.dli_fname : "?", di.dli_sname,
                (unsigned long long)(a - (uint64_t)di.dli_saddr));
    } else if (di.dli_fname) {
        fprintf(stderr, "  %s 0x%llx %s+0x%llx\n", tag, (unsigned long long)a, di.dli_fname,
                (unsigned long long)(a - (uint64_t)di.dli_fbase));
    } else {
        fprintf(stderr, "  %s 0x%llx (%s)\n", tag, (unsigned long long)a,
                (img && a >= (uint64_t)img && a < (uint64_t)img + IMG_SIZE) ? "image" : "?");
    }
}

static void segv_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)uctx;
    uint64_t *r = (uint64_t *)&uc->uc_mcontext.regs[0];
    uint64_t pc = (uint64_t)uc->uc_mcontext.pc;
    uint64_t far = (uint64_t)info->si_addr;
    fprintf(stderr, "SIGSEGV pc=0x%llx addr=0x%llx sp=0x%llx\n",
            (unsigned long long)pc, (unsigned long long)far,
            (unsigned long long)uc->uc_mcontext.sp);
    for (int i = 0; i < 31; i += 2)
        fprintf(stderr, "  x%-2d=0x%016llx x%-2d=0x%016llx\n", i,
                (unsigned long long)r[i], i + 1, (unsigned long long)r[i + 1]);
    print_sym("pc", pc);
    uint64_t *fp = (uint64_t *)uc->uc_mcontext.regs[29];
    for (int i = 0; i < 12 && fp && ((uint64_t)fp & 7) == 0; i++) {
        uint64_t lr, nfp;
        memcpy(&lr, (char *)fp + 8, 8);
        memcpy(&nfp, (char *)fp, 8);
        if (!lr) break;
        print_sym("lr", lr);
        if (nfp <= (uint64_t)fp) break;
        fp = (uint64_t *)nfp;
    }
    _exit(139);
}

static char *read_file(const char *path, size_t *outlen) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc(n + 1);
    if (fread(buf, 1, n, f) != (size_t)n) { fclose(f); free(buf); return NULL; }
    buf[n] = 0;
    fclose(f);
    *outlen = n;
    return buf;
}

static void print_string(const unsigned char *out) {
    size_t len = (out[0] & 1) ? *(const size_t *)(out + 8) : (out[0] >> 1);
    const char *data = (out[0] & 1) ? *(const char **)(out + 16) : (const char *)(out + 1);
    fprintf(stderr, "len=%zu\n", len);
    fwrite(data, 1, len, stdout);
    printf("\n");
}

int main(int argc, char **argv) {
    const char *in = (argc > 1) ? argv[1] : "/data/local/tmp/in.json";
    const char *mode = (argc > 2) ? argv[2] : "g";

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    int fd = open(IMG_PATH, O_RDONLY);
    if (fd < 0) die("open image");
    unsigned char *buf = (unsigned char *)malloc(IMG_SIZE);
    if (read(fd, buf, IMG_SIZE) != (ssize_t)IMG_SIZE) die("read image");
    close(fd);

    void *p = mmap((void *)BASE, IMG_SIZE + CAVE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) {
        fprintf(stderr, "fixed mmap failed: %s, fallback\n", strerror(errno));
        p = mmap(NULL, IMG_SIZE + CAVE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) die("mmap");
        uint64_t delta = (uint64_t)p - BASE;
        for (size_t off = 0; off + 8 <= IMG_SIZE; off += 8) {
            uint64_t v;
            memcpy(&v, buf + off, 8);
            if (v >= BASE && v < BASE + IMG_SIZE) {
                v += delta;
                memcpy(buf + off, &v, 8);
            }
        }
    }
    img = (unsigned char *)p;
    memcpy(img, buf, IMG_SIZE);
    fprintf(stderr, "image at %p base=0x%llx\n", img, (unsigned long long)BASE);

    for (int i = 0; i < GOT_TABLE_LEN; i++) {
        void *h = open_lib(GOT_TABLE[i].lib);
        if (!h) {
            fprintf(stderr, "dlopen %s failed: %s\n", GOT_TABLE[i].lib, dlerror());
            continue;
        }
        void *s = dlsym(h, GOT_TABLE[i].sym);
        if (!s) {
            fprintf(stderr, "dlsym %s!%s failed\n", GOT_TABLE[i].lib, GOT_TABLE[i].sym);
            continue;
        }
        *(uint64_t *)(img + GOT_TABLE[i].slot) = (uint64_t)s;
    }
    {
        static const struct { uint64_t slot; const char *sym; } extra[] = {
            {0x510178, "memchr"}, {0x510180, "memcmp"}, {0x510198, "strlen"},
            {0x5101a8, "memcpy"}, {0x5101c0, "strcmp"}, {0x5102b0, "memset"},
            {0x510498, "strcpy"}, {0x5104b8, "strncmp"}, {0x510720, "strchr"},
            {0x5108e8, "strrchr"}, {0x50f760, "__sF"},
        };
        void *h = open_lib("libc.so");
        for (unsigned i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
            void *s = dlsym(h, extra[i].sym);
            if (!s) { fprintf(stderr, "dlsym %s failed\n", extra[i].sym); continue; }
            *(uint64_t *)(img + extra[i].slot) = (uint64_t)s;
        }
    }

    memset(vtable, 0, sizeof(vtable));
    vtable[0x548 / 8] = (void *)jni_GetStringUTFChars;
    vtable[0x550 / 8] = (void *)jni_ReleaseStringUTFChars;
    vtable[0x580 / 8] = (void *)jni_NewByteArray;
    vtable[0x680 / 8] = (void *)jni_SetByteArrayRegion;
    void **env = (void **)malloc(sizeof(void *));
    env[0] = vtable;

    if (strcmp(mode, "b64") == 0) {
        unsigned char src[32];
        char out[80];
        for (int i = 0; i < 32; i++) src[i] = (unsigned char)i;
        memset(out, 0, sizeof(out));
        void (*b64_fn)(const unsigned char *, long, char *) =
            (void (*)(const unsigned char *, long, char *))(img + 0x396938);
        b64_fn(src, 32, out);
        fprintf(stderr, "b64=%s\n", out);
        return 0;
    }
    if (strcmp(mode, "drm") == 0) {
        unsigned char out[32];
        memset(out, 0, sizeof(out));
        invoke_sret(img + 0x394be8, out, env, NULL);
        fprintf(stderr, "drm=");
        print_string(out);
        return 0;
    }
    if (strcmp(mode, "smb") == 0) {
        unsigned char *buf = (unsigned char *)calloc(1, 75);
        void (*smb_fn)(unsigned char *) = (void (*)(unsigned char *))(img + 0x3a1150);
        smb_fn(buf);
        fprintf(stderr, "smb=");
        fwrite(buf, 1, strnlen((char *)buf, 75), stderr);
        fprintf(stderr, "\n");
        return 0;
    }
    if (strcmp(mode, "smn") == 0) {
        unsigned char *buf = (unsigned char *)calloc(1, 75);
        void (*smn_fn)(unsigned char *) = (void (*)(unsigned char *))(img + 0x3a8b7c);
        smn_fn(buf);
        fprintf(stderr, "smn=");
        fwrite(buf, 1, strnlen((char *)buf, 75), stderr);
        fprintf(stderr, "\n");
        return 0;
    }
    if (strcmp(mode, "jstr") == 0) {
        unsigned char out[32];
        memset(out, 0, sizeof(out));
        invoke_sret(img + 0x38d284, out, env, (void *)in);
        print_string(out);
        return 0;
    }
    if (strcmp(mode, "boot") == 0) {
        unsigned char out[32];
        memset(out, 0, sizeof(out));
        invoke_sret(img + 0x393c34, out, env, NULL);
        print_string(out);
        return 0;
    }
    if (strcmp(mode, "aes") == 0) {
        static const char key[16] = "!n.2q6q6krWF7_WE";
        static const char ivsrc[16] = "jTGU6wnygEH*h83u";
        size_t n = strlen(in);
        char **out = (char **)malloc(sizeof(char *));
        long *outlen = (long *)malloc(sizeof(long));
        *out = NULL;
        *outlen = 0;
        int (*aes_fn)(const char *, const char *, const char *, long, char **, long *) =
            (int (*)(const char *, const char *, const char *, long, char **, long *))(img + 0x3950f8);
        int rc = aes_fn(key, ivsrc, in, (long)n, out, outlen);
        fprintf(stderr, "aes rc=%d len=%ld\n", rc, *outlen);
        for (long i = 0; i < *outlen; i++) printf("%02x", (unsigned char)(*out)[i]);
        printf("\n");
        return 0;
    }

    char *json = NULL;
    size_t jlen = 0;
    if (strcmp(mode, "g") == 0 || strcmp(mode, "gd") == 0 || strcmp(mode, "gds") == 0 || strcmp(mode, "g3") == 0) {
        json = read_file(in, &jlen);
        if (!json) die("read json file");
    } else {
        json = (char *)in;
        jlen = strlen(in);
    }
    fprintf(stderr, "json: %s\n", json);
    if (strcmp(mode, "gd") == 0) skip_drimd();
    if (strcmp(mode, "gds") == 0) { skip_drimd(); skip_smb(); }
    if (strcmp(mode, "g3") == 0) {
        static const char DRMID[] = "HVSWMgTH2b0BK3edNEaLFMnIqCaGJYDNG0qJV1N3A+Y=";
        typedef void (*assign_t)(void *, const char *, unsigned long);
        assign_t assign = (assign_t)dlsym(RTLD_DEFAULT,
            "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm");
        if (!assign) die("libc++ assign not found");
        void *obj = img + 0x51A528;
        memset(obj, 0, 24);
        assign(obj, DRMID, sizeof(DRMID) - 1);
        *(unsigned char *)(img + 0x51A518) = 1;
        *(unsigned char *)(img + 0x51A540) = 1;
        *(unsigned char *)(img + 0x51A520) = 1;
        fprintf(stderr, "drmid injected: %s\n", DRMID);
    }
    unsigned char *(*g_fn)(void **, void *, const char *) =
        (unsigned char *(*)(void **, void *, const char *))(img + 0x395c58);
    unsigned char *ret = g_fn(env, NULL, json);
    fprintf(stderr, "ret=%p len=%ld\n", (void *)ret, last_len);
    if (ret && last_len > 0) {
        for (long i = 0; i < last_len; i++) printf("%02x", ret[i]);
        printf("\n");
    }
    return 0;
}
