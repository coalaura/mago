// One AArch64 VP, identity mapped. Read the host-supplied loop count
// and seed from the first writable page, then publish a 64-bit result.
.text
.globl _start
_start:
    mov     x0, #0x4000
#ifdef KERNEL
    mov     sp, #0x8000
    bl      KERNEL
    mov     x2, x0
    mov     x0, #0x4000
#else
    ldr     x1, [x0]
    ldr     x2, [x0, #8]
1:
    add     x2, x2, x1
    eor     x2, x2, x2, lsl #13
    eor     x2, x2, x2, lsr #7
    eor     x2, x2, x2, lsl #17
#ifdef SPLIT
    b       5f
5:  b       6f
6:
#elif defined(MEMORY)
    str     x2, [x0, #24]
    ldr     x2, [x0, #24]
#endif
    sub     x1, x1, #1
    cbnz    x1, 1b
#endif
    str     x2, [x0, #16]

// Read the PL011 peripheral ID before sending the greeting.
    mov     x3, #0x09000000
    ldr     w4, [x3, #0xfe0]
    sub     x4, x4, #0x11
    cbnz    x4, 4f
    adr     x5, greeting
2:
    ldrb    w6, [x5], #1
    cbz     x6, 3f
    str     w6, [x3]
    b       2b
3:
    mov     x0, #0x84000000
    add     x0, x0, #8
    hvc     #0                  // PSCI SYSTEM_OFF
4:
    brk     #1

.section .rodata
greeting:
    .asciz  "Hello from ARM64!\n"
