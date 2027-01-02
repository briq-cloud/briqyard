// grow MB MIB_PER_S  touches MB at that pace, then keeps it
// hold MB            touches MB of anonymous memory and keeps it (0: all but MARGIN)
// go MB THREADS      touches it as fast as it can, then keeps it
// stride DEV SPAN_MB reads one 4 KiB block of every 256 KiB: a full index, little cache
// rand DEV SPAN_MB SECONDS   random 4 KiB reads
// write FILE MB      writes MB once, 1 MiB at a time, past the page cache
// stream FILE MB     the same through the page cache, as a copy or a restore does
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define THREADS 32
static int fd, huge;
static long span, until;
static unsigned char *region;
static long region_len, threads;
static long done[256];

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static long available_mb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long kb = 0;
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "MemAvailable: %ld", &kb) == 1) break;
    if (f) fclose(f);
    return kb / 1024;
}
static void *touch(void *a) {
    long i = (long)a, part = region_len / threads & ~4095L;
    unsigned char *p = region + i * part;
    for (long o = 0; o < part; o += 4096) p[o] = (unsigned char)o | 1;
    return NULL;
}
static void *stride(void *a) {
    void *buf;
    if (posix_memalign(&buf, 4096, 4096)) return NULL;
    for (long o = (long)a; o < span / (256 << 10); o += THREADS)
        if (pread(fd, buf, 4096, o * (256 << 10)) != 4096) { perror("pread"); exit(1); }
    return NULL;
}
static void *randread(void *a) {
    long i = (long)a;
    unsigned int seed = 12345 + i;
    void *buf;
    if (posix_memalign(&buf, 4096, 4096)) return NULL;
    while (now() < until) {
        long block = (((long)rand_r(&seed) << 31) | rand_r(&seed)) % (span / 4096);
        if (pread(fd, buf, 4096, block * 4096) != 4096) { perror("pread"); exit(1); }
        done[i]++;
    }
    return NULL;
}
static void run(void *(*f)(void *), long n) {
    pthread_t t[256];
    for (long i = 0; i < n; i++) pthread_create(&t[i], NULL, f, (void *)i);
    for (long i = 0; i < n; i++) pthread_join(t[i], NULL);
}
static void open_direct(const char *path, int flags) {
    fd = open(path, flags | O_DIRECT, 0600);
    if (fd < 0) { perror(path); exit(1); }
}

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "";
    double began = now();
    if (!strcmp(cmd, "hold") || !strcmp(cmd, "go")) {
        long mb = atol(argv[2]);
        if (mb <= 0) mb = available_mb() - (getenv("MARGIN") ? atol(getenv("MARGIN")) : 96);
        threads = !strcmp(cmd, "go") ? atol(argv[3]) : 4;
        huge = getenv("HUGE") != NULL;
        region_len = mb << 20;
        region = mmap(NULL, region_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (region == MAP_FAILED) { perror("mmap"); return 1; }
        if (huge) madvise(region, region_len, MADV_HUGEPAGE);
        began = now();
        run(touch, threads);
        double s = now() - began;
        printf("%s %ld MiB in %.3f s, %.1f GiB/s\n", cmd, mb, s, mb / 1024.0 / s);
        fflush(stdout);
        if (!strcmp(cmd, "hold")) {
            FILE *f = fopen("/tmp/held", "w");
            if (f) fclose(f);
        }
        sleep(!strcmp(cmd, "hold") ? 1000000 : atoi(getenv("KEEP") ? getenv("KEEP") : "2"));
    } else if (!strcmp(cmd, "grow")) {
        long mb = atol(argv[2]), rate = atol(argv[3]);
        unsigned char *p = mmap(NULL, mb << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) { perror("mmap"); return 1; }
        for (long i = 0; i < mb; i++) {
            memset(p + (i << 20), 1, 1 << 20);
            while (now() - began < (double)(i + 1) / rate) usleep(1000);
        }
        sleep(atoi(getenv("KEEP") ? getenv("KEEP") : "2"));
    } else if (!strcmp(cmd, "stride")) {
        open_direct(argv[2], O_RDONLY);
        span = atol(argv[3]) << 20;
        run(stride, THREADS);
        printf("stride %ld reads in %.1f s\n", span / (256 << 10), now() - began);
    } else if (!strcmp(cmd, "rand")) {
        open_direct(argv[2], O_RDONLY);
        span = atol(argv[3]) << 20;
        until = began + atoi(argv[4]);
        run(randread, 128);
        long n = 0;
        for (int i = 0; i < 128; i++) n += done[i];
        printf("rand %.0f IOPS\n", n / (now() - began));
    } else if (!strcmp(cmd, "write") || !strcmp(cmd, "stream")) {
        if (!strcmp(cmd, "write")) open_direct(argv[2], O_WRONLY | O_CREAT);
        else if ((fd = open(argv[2], O_WRONLY | O_CREAT, 0600)) < 0) { perror(argv[2]); return 1; }
        void *buf;
        if (posix_memalign(&buf, 4096, 1 << 20)) return 1;
        for (long i = 0; i < atol(argv[3]); i++) {
            for (long o = 0; o < (1 << 20); o += 8) *(long *)((char *)buf + o) = (i + 1) * 2654435761L + o;
            if (pwrite(fd, buf, 1 << 20, i << 20) != (1 << 20)) { perror("pwrite"); return 1; }
        }
        if (fsync(fd)) { perror("fsync"); return 1; }
        printf("%s %s MiB in %.1f s\n", cmd, argv[3], now() - began);
    } else {
        fprintf(stderr, "unknown command\n");
        return 2;
    }
    return 0;
}
