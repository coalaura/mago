// Exercise Linux task switching with distinct SIMD values in the two tasks.
// The inline syscall keeps the vector live across the scheduling point.
#include <stdint.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_registers(uint64_t pattern) {
    for (int iteration = 0; iteration < 32; ++iteration) {
        uint64_t low;
        uint64_t high;

        asm volatile(
            "dup v0.2d, %2\n"
            "add v0.2d, v0.2d, v0.2d\n"
            "mov x8, %3\n"
            "svc #0\n"
            "mov %0, v0.d[0]\n"
            "mov %1, v0.d[1]"
            : "=r"(low), "=r"(high)
            : "r"(pattern), "i"(SYS_sched_yield)
            : "x0", "x8", "v0", "memory", "cc");

        if (low != pattern * 2 || high != low) {
            return 1;
        }

        pattern += 17;
    }

    return 0;
}

int main(void) {
    unsigned long size = getauxval(AT_PAGESZ);
    if (size != 4096 && size != 16384) {
        return 1;
    }

    printf("Linux page size %lu\n", size);

    uint64_t bits;
    asm volatile(
        "fmov d1, #1.5\n"
        "fmul d1, d1, d1\n"
        "fmov %0, d1"
        : "=r"(bits) : : "v1");

    if (bits != UINT64_C(0x4002000000000000)) { // 2.25
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        return 1;
    }

    if (pid == 0) {
        _exit(check_registers(0x8123456789abcdef));
    }

    if (check_registers(0x76543210fedcba98)) {
        return 1;
    }

    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 1;
    }

    puts("SIMD task switch passed");
    return 0;
}
