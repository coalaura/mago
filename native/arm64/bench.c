// Freestanding scalar workloads. The first three words are the probe ABI.
// Keep the stack and data in the same RAM that OpenVMM exposes to the VP.
typedef unsigned long long u64;
typedef unsigned int u32;

struct input {
    u64 count;
    u64 seed;
    u64 result;
    u32 table[1024];
};

__attribute__((noinline))
static u64 mix(u64 value, u32 counter) {
    u32 word = (u32)value * 33u + counter;
    return (value >> 3) ^ ((u64)word << 32) ^ (value + counter);
}

u64 calls(struct input *input) {
    u64 value = input->seed;

    for (u32 counter = (u32)input->count; counter; --counter) {
        value = mix(value, counter);
    }

    return value;
}

u64 branches(struct input *input) {
    u64 value = input->seed;

    for (u64 counter = input->count; counter; --counter) {
        if ((u32)value < (u32)(value >> 32)) {
            value += counter ^ (value << 7);

            // Keep a data-dependent branch even when Clang prefers CSEL.
            __asm__ volatile("" : "+r"(value));
        } else {
            value ^= counter + (value >> 5);
            value += value << 13;
        }
    }

    return value;
}

u64 mixed(struct input *input) {
    u64 value = input->seed;

    for (u32 counter = (u32)input->count; counter; --counter) {
        u32 slot = (u32)value & 1023;
        u32 previous = input->table[slot];
        input->table[slot] = (u32)(value >> 32) + counter;
        value = mix(value, counter ^ previous);

        if (previous & 1) {
            value ^= previous;
        }
    }

    return value;
}
