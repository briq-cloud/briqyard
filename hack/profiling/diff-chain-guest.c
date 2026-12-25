#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <unistd.h>

#define PAGE 4096
#define PAGES 8

static void fail(void) {
    puts("ORACLE ERROR");
    for (;;)
        pause();
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (mount("proc", "/proc", "proc", 0, NULL) < 0 ||
        mount("/dev/vdb", "/data", "ext4", 0, NULL) < 0)
        fail();
    int maps = open("/proc/self/pagemap", O_RDONLY);
    int disk = open("/data/marker", O_CREAT | O_RDWR, 0600);
    volatile unsigned char *mem = mmap(NULL, PAGES * PAGE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (maps < 0 || disk < 0 || mem == MAP_FAILED)
        fail();
    puts("ORACLE READY");
    char line[80];
    while (fgets(line, sizeof(line), stdin)) {
        unsigned int page, gen;
        if (sscanf(line, "set %u %u", &page, &gen) == 2 && page < PAGES && gen < 4) {
            volatile unsigned char *p = mem + page * PAGE;
            for (size_t i = 0; i < PAGE; i++)
                p[i] = (gen * 53 + page * 17 + i * 131) % 251;
            uint64_t entry;
            off_t pos = ((uintptr_t)p / PAGE) * sizeof(entry);
            if (pread(maps, &entry, sizeof(entry), pos) != (ssize_t)sizeof(entry) ||
                !(entry & (1ULL << 63)))
                fail();
            printf("ORACLE SET %llu\n", (unsigned long long)(entry & ((1ULL << 55) - 1)) * PAGE);
        } else if (sscanf(line, "get %u %u", &page, &gen) == 2 && page < PAGES && gen < 4) {
            size_t mismatches = 0;
            for (size_t i = 0; i < PAGE; i++)
                mismatches += (mem[page * PAGE + i] != (gen * 53 + page * 17 + i * 131) % 251);
            printf("ORACLE GET %zu\n", mismatches);
        } else if (sscanf(line, "store %u", &gen) == 1 && gen < 4) {
            unsigned char marker = gen;
            if (pwrite(disk, &marker, 1, 0) != 1 || fsync(disk) < 0)
                fail();
            puts("ORACLE STORED");
        } else if (sscanf(line, "disk %u", &gen) == 1 && gen < 4) {
            unsigned char marker;
            if (pread(disk, &marker, 1, 0) != 1 || marker != gen)
                fail();
            puts("ORACLE DISK");
        } else {
            fail();
        }
    }
    fail();
}
