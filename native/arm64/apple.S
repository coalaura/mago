// Freestanding test ROM. No firmware, host files or network required.
.arch armv8.5-a
.text
.global _start
_start:
    mov x19, #0x70000000
    add sp, x19, #0x4000
    mov x0, #0x400000
    ldr w1, [x0]
    cmp w1, #2
    b.ne fail
    ldr x1, [x0, #32]
    cmp x1, #0x800000
    b.ne fail

    mov x0, #0x10000000
    ldr w1, [x0, #4]
    cbz w1, fail
    mrs x0, cntfrq_el0
    ldr x1, =24000000
    cmp x0, x1
    b.ne fail

    mrs x0, id_aa64pfr1_el1
    tbz x0, #0, fail
    mrs x0, id_aa64mmfr1_el1
    tbz x0, #20, fail
    mrs x0, id_aa64isar0_el1
    tbz x0, #21, fail
    mrs x0, id_aa64isar1_el1
    tbz x0, #4, fail
    msr pan, #1
    mrs x0, pan
    tbz x0, #22, fail
    msr pan, #0
    mov x0, #16
    msr tcr_el1, x0
    mov x0, #0x40000000
    msr sctlr_el1, x0
    isb
    bl signed_return

    mov x1, #1
    str x1, [x19]
    dc zva, x19
    ldaddal x1, x2, [x19]
    cbnz x2, fail
    mov x3, #9
    casal x1, x3, [x19]
    ldr x4, [x19]
    cmp x4, #9
    b.ne fail

    // BDIF descriptor chain. Start with nonzero status and fill sentinel.
    dc zva, x19
    add x1, x19, #64
    mov x2, #16
    stp x1, x2, [x19]
    add x3, x19, #512
    ldr x4, =0x0003000100000200
    stp x3, x4, [x19, #16]
    add x5, x19, #80
    mov x6, #1
    stp x5, x6, [x19, #32]
    strb w6, [x5]
    str x6, [x3, #504]
    mov x0, #0x30010000
    str x19, [x0, #0x408]
    ldrb w6, [x5]
    cbnz w6, fail
    ldr x6, [x3, #504]
    cbnz x6, fail

    mov x1, #0x20010000
    adr x2, message
send:
    ldrb w3, [x2], #1
    cbz w3, done
    strb w3, [x1]
    b send
done:
    mov x0, #0x30100000
    ldr w1, [x0]
    cbnz w1, fail
    ldr w0, =0x84000008
    hvc #0
fail:
    brk #1
signed_return:
    pacibsp
    retab
message:
    .asciz "PASS\n"
.ltorg
