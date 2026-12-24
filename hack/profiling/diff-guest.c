#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <unistd.h>

#define PAGE 4096
#define LENGTH (16 * 1024 * 1024)

static void fail(void) {
    puts("ORACLE ERROR");
    for (;;)
        pause();
}

static unsigned char byte(unsigned int seed, size_t offset) {
    unsigned char value = (seed + offset * 131) % 251;
    return offset < PAGE ? value : value | 128;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (mount("proc", "/proc", "proc", 0, NULL) < 0 ||
        mount("/dev/vdb", "/data", "ext4", 0, NULL) < 0)
        fail();
    int disk = open("/data/marker", O_CREAT | O_RDWR, 0600);
    int maps = open("/proc/self/pagemap", O_RDONLY);
    volatile unsigned char *mem = mmap(NULL, LENGTH, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED || disk < 0 || maps < 0)
        fail();
    puts("ORACLE READY");
    char line[80];
    while (fgets(line, sizeof(line), stdin)) {
        unsigned int seed;
        if (sscanf(line, "set %u", &seed) == 1 && seed < 251) {
            for (size_t i = 0; i < LENGTH; i += PAGE)
                for (size_t j = 0; j < 64; j++)
                    mem[i + j] = byte(seed, i + j);
            unsigned char marker = seed;
            if (pwrite(disk, &marker, 1, 0) != 1 || fsync(disk) < 0)
                fail();
            uint64_t entry;
            off_t offset = ((uintptr_t)mem / PAGE) * sizeof(entry);
            if (pread(maps, &entry, sizeof(entry), offset) != (ssize_t)sizeof(entry) ||
                !(entry & (1ULL << 63)))
                fail();
            printf("ORACLE SET %llu\n", (unsigned long long)(entry & ((1ULL << 55) - 1)) * PAGE);
        } else if (sscanf(line, "get %u", &seed) == 1 && seed < 251) {
            unsigned char marker;
            if (pread(disk, &marker, 1, 0) != 1 || marker != seed)
                fail();
            size_t mismatches = 0;
            for (size_t i = 0; i < LENGTH; i += PAGE)
                for (size_t j = 0; j < 64; j++)
                    mismatches += (mem[i + j] != byte(seed, i + j));
            printf("ORACLE GET %zu\n", mismatches);
        } else {
            fail();
        }
    }
    fail();
}
