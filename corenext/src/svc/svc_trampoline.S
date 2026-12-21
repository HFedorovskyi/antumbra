#ifdef __aarch64__
.text
.p2align 2

/*
 * long core_raw_syscall6(uint64_t sysno, uint64_t a0, uint64_t a1,
 *                        uint64_t a2, uint64_t a3, uint64_t a4,
 *                        uint64_t a5, uint32_t *out_carry);
 */
.private_extern _core_raw_syscall6
_core_raw_syscall6:
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0x80
    cset w9, hs
    cbz x7, 1f
    str w9, [x7]
1:
    ret

/*
 * long core_raw_syscall8(uint64_t sysno, const uint64_t args[8], uint32_t *out_carry);
 */
.private_extern _core_raw_syscall8
_core_raw_syscall8:
    mov x16, x0
    mov x9, x1
    mov x10, x2
    ldp x0, x1, [x9, #0]
    ldp x2, x3, [x9, #16]
    ldp x4, x5, [x9, #32]
    ldp x6, x7, [x9, #48]
    svc #0x80
    cset w11, hs
    cbz x10, 1f
    str w11, [x10]
1:
    ret

/*
 * Macro: save full frame (192B), invoke _core_svc_dispatch(frame).
 * Expects \caller_kind:
 *   0 = DSC data-slot entry (entered via blr x17; site = lr - 4)
 *   1 = Stub entry (entered via blr x17 from 40B stub; lr points to stub+12,
 *       where [lr, #12] holds original site VA)
 */
.macro CORE_TRAMPOLINE_BODY caller_kind
    sub sp, sp, #192
    stp x0, x1,   [sp, #0]
    stp x2, x3,   [sp, #16]
    stp x4, x5,   [sp, #32]
    stp x6, x7,   [sp, #48]
    stp x8, x9,   [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]
    str x16,      [sp, #160]   /* frame->sysno */
.if \caller_kind == 1
    ldr x9, [x30, #12]         /* [stub+24] == site VA */
.else
    sub x9, x30, #4            /* call site before blr */
.endif
    str x9,       [sp, #168]   /* frame->site */
    str xzr,      [sp, #176]   /* frame->out_carry = 0 */
    str x29,      [sp, #184]   /* frame->pad = caller fp for backtrace */
    mov x0, sp
    sub sp, sp, #32
    stp x19, x20, [sp, #0]
    mov x19, x0
    add x0, sp, #16
    bl _core_svc_acquire_stack
    cbz x0, 4f
    mov x20, sp
    mov sp, x0
    mov x0, x19
    bl _core_svc_dispatch
    mov x19, x0
    mov sp, x20
    ldr w0, [sp, #16]
    bl _core_svc_release_stack
    mov x0, x19
    b 5f
4:
    mov x0, x19
    bl _core_svc_dispatch
5:
    ldp x19, x20, [sp, #0]
    add sp, sp, #32
    cbz w0, 2f

    /* Handled: apply frame->out_carry to NZCV, return frame->x[0] */
    ldr x9, [sp, #176]
    cbz x9, 1f
    movz x10, #0x2000, lsl #16
    msr nzcv, x10
    b 3f
1:
    msr nzcv, xzr
3:
    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9,   [sp, #64]
    ldp x6, x7,   [sp, #48]
    ldp x4, x5,   [sp, #32]
    ldp x2, x3,   [sp, #16]
    ldr x1,       [sp, #8]
    ldr x0,       [sp, #0]
    add sp, sp, #192
    ret

2:
    /* Passthrough: restore all registers cleanly and execute native svc */
    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9,   [sp, #64]
    ldp x6, x7,   [sp, #48]
    ldp x4, x5,   [sp, #32]
    ldp x2, x3,   [sp, #16]
    ldp x0, x1,   [sp, #0]
    add sp, sp, #192
    svc #0x80
    ret
.endm

.private_extern _core_svc_trampoline_dsc
_core_svc_trampoline_dsc:
    CORE_TRAMPOLINE_BODY 0

.private_extern _core_svc_trampoline_stub_entry
_core_svc_trampoline_stub_entry:
    CORE_TRAMPOLINE_BODY 1

#endif
