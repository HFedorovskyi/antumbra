#include "svc_engine.h"

#include <string.h>

static void write_u32_le(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof(v));
}

static void write_u64_le(uint8_t *p, uint64_t v) {
    memcpy(p, &v, sizeof(v));
}

bool core_svc_encode_branch(uint64_t site_va, uint64_t target_va, uint32_t *out_insn) {
    if (!out_insn || (site_va & 3ULL) != 0 || (target_va & 3ULL) != 0) {
        return false;
    }
    int64_t delta = (int64_t)target_va - (int64_t)site_va;
    if (delta < -0x8000000LL || delta > 0x7fffffcLL) {
        return false;
    }
    uint32_t imm26 = (uint32_t)((delta >> 2) & 0x03ffffffLL);
    *out_insn = 0x14000000U | imm26;
    return true;
}

bool core_svc_encode_stub(uint8_t out_stub[CORE_SVC_STUB_BYTES],
                          uint64_t stub_va, uint64_t site_va,
                          uint64_t tramp_entry_va) {
    if (!out_stub || (stub_va & 7ULL) != 0 || (site_va & 3ULL) != 0) {
        return false;
    }
    uint32_t b_ret = 0;
    if (!core_svc_encode_branch(stub_va + 16ULL, site_va + 4ULL, &b_ret)) {
        return false;
    }

    /* +0:  stp x30, x17, [sp, #-16]! */
    write_u32_le(out_stub + 0,  0xa9bf47feU);
    /* +4:  ldr x17, +28 (reads offset +32) -> 0x58000011 | ((28/4) << 5) */
    write_u32_le(out_stub + 4,  0x580000f1U);
    /* +8:  blr x17 (lr = stub_va + 12) */
    write_u32_le(out_stub + 8,  0xd63f0220U);
    /* +12: ldp x30, x17, [sp], #16 */
    write_u32_le(out_stub + 12, 0xa8c147feU);
    /* +16: b (site_va + 4) */
    write_u32_le(out_stub + 16, b_ret);
    /* +20: nop */
    write_u32_le(out_stub + 20, 0xd503201fU);
    /* +24: .quad site_va (read at [lr, #12] inside trampoline) */
    write_u64_le(out_stub + 24, site_va);
    /* +32: .quad tramp_entry_va */
    write_u64_le(out_stub + 32, tramp_entry_va);
    return true;
}

bool core_svc_has_antitamper_trap(const uint8_t *code_buf, size_t code_size) {
    if (!code_buf || code_size < 8U) return false;
    size_t nwords = code_size / 4U;
    for (size_t i = 0; i + 1U < nwords; i++) {
        uint32_t w0 = 0, w1 = 0;
        memcpy(&w0, code_buf + i * 4U, 4U);
        memcpy(&w1, code_buf + (i + 1U) * 4U, 4U);
        if (w0 == 0xd4001001U && w1 == 0xf84107f0U) {
            return true; /* svc #0x80; ldr x16, [sp], #0x10 */
        }
        if (w0 == 0xd2800350U && w1 == 0xd4001001U) {
            return true; /* mov x16, #0x1a; svc #0x80 (inline ptrace) */
        }
    }
    return false;
}
