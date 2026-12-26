// One image for both translation granules. x0 is the granule in KiB.
.text
.global _start
_start:
    adr x9, vectors
    msr vbar_el1, x9
    ldr x10, =0x40010000
    msr ttbr0_el1, x10
    ldr x11, =0x40000401        // Identity-map the kernel
    ldr x12, =0x400004c1        // Read-only, EL0 executable alias
    cmp x0, #4
    b.ne pages16k

    mov x13, #0x401
    str x13, [x10]
    str x11, [x10, #8]
    str x12, [x10, #16]
    mov x9, #25                 // 39-bit VA, 1 GiB blocks
    b enable
pages16k:
    ldr x13, =0x08000401
    str x13, [x10, #32]
    str x11, [x10, #256]
    str x12, [x10, #512]
    mov x9, #0x801c             // 36-bit VA, 32 MiB blocks
enable:
    msr tcr_el1, x9
    dsb sy
    mov x9, #1
    msr sctlr_el1, x9
    isb
    mov x1, #0xc0000000
    ldr xzr, [x1]               // Fault, then skip the failing instruction
    mov x9, #(3 << 20)
    msr cpacr_el1, x9
    isb
    adr x9, user
    mov x8, #0x40000000
    add x9, x9, x8
    msr elr_el1, x9
    msr spsr_el1, xzr
    eret
user:
    // Exercise both integer sources in the restore progress calculation.
    mov w9, #7
    scvtf s0, w9
    mov w8, #-4
    fmov s1, w8
    scvtf s1, s1
    fdiv s0, s0, s1
    fmov s1, #2.0
    fmul s0, s0, s1
    fcvtzs w8, s0
    cmn w8, #3
    b.ne fail

    // The RestoreOS iBoot update uses FCVTAS, which rounds ties away from zero.
    fmov d8, #2.5
    fcvtas x20, d8
    cmp x20, #3
    b.ne fail
    mov x20, xzr                // Clear the timer IRQ flag.

    fmov d0, #-2.5
    fcvtas x22, d0
    cmn x22, #3
    b.ne fail

    // update_iBoot's FCCMP sets N. The untaken FCCMPE then loads Z and C.
    fmov d1, #1.0
    cmp x22, #0
    fccmp d0, d1, #0, ne
    b.pl fail
    fccmpe s0, s1, #6, eq
    b.ne fail
    b.cc fail

    fmov v0.4s, #1.0
    fmov v1.4s, #2.0
    fmla v0.4s, v1.4s, v1.s[2]
    fmov s1, #5.0
    fcmp s0, s1
    b.ne fail

    // The APFS formatter uses TRN2 in place: [0, 5, 0, 7] -> [5, 0, 7, 0].
    mov x8, #5
    movk x8, #7, lsl #32
    fmov d0, x8
    ushll v0.2d, v0.2s, #0
    rev64 v0.4s, v0.4s
    movi v1.2d, #0
    trn2 v0.4s, v0.4s, v1.4s
    fmov x8, d0
    umov x9, v0.d[1]
    cmp x8, #5
    b.ne fail
    cmp x9, #7
    b.ne fail
    svc #7
fail:
    brk #1
resume:
    // Patch an already translated function and verify the second result.
    ldr x6, =0x40020000
    ldr w7, =0xd2800025         // mov x5, #1
    ldr w8, =0xd65f03c0         // ret
    stp w7, w8, [x6]
    blr x6
    cmp x5, #1
    b.ne fail
    ldxr w7, [x6]
    add w7, w7, #32
    stxr w9, w7, [x6]
    cbnz w9, fail
    dc cvau, x6
    dsb ish
    ic ivau, x6
    dsb ish
    isb
    blr x6
    cmp x5, #2
    b.ne fail

    // Route the virtual timer to the non-secure group 1 interface.
    ldr x1, =0x080b0000
    mov w2, #(1 << 27)
    str w2, [x1, #0x80]
    str w2, [x1, #0x100]
    mov x1, #0x08000000
    mov w2, #2
    str w2, [x1]
    mov x1, #255
    msr icc_pmr_el1, x1
    mov x1, #1
    msr icc_igrpen1_el1, x1
    mov x2, #24000
    msr cntv_tval_el0, x2
    msr cntv_ctl_el0, x1
    isb
    wfi
    msr daifclr, #2
    isb
    cbz x20, fail
    mov x1, #0x09000000
    adr x2, message
send:
    ldrb w3, [x2], #1
    cbz w3, shutdown
    strb w3, [x1]
    b send
shutdown:
    ldr w0, =0x84000008
    hvc #0
    b fail
message:
    .asciz "PASS\n"
.ltorg

.balign 2048
vectors:
.org vectors + 0x200
    mrs x2, far_el1
    cmp x1, x2
    b.ne fail
    mrs x2, esr_el1
    lsr x2, x2, #26
    cmp x2, #0x25
    b.ne fail
    mrs x2, elr_el1
    add x2, x2, #4
    msr elr_el1, x2
    eret
.org vectors + 0x280
    mrs x8, icc_iar1_el1
    cmp x8, #27
    b.ne fail
    msr cntv_ctl_el0, xzr
    msr icc_eoir1_el1, x8
    mov x20, #1
    eret
.org vectors + 0x400
    mrs x2, esr_el1
    ldr x3, =0x56000007
    cmp x2, x3
    b.ne fail
    adr x9, resume
    msr elr_el1, x9
    mov x9, #0x3c5
    msr spsr_el1, x9
    eret
