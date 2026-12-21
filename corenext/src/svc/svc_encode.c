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

static uint32_t read_u32_le(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

void core_svc_find_obf_probe_sites(const uint8_t *code_buf, size_t code_size,
                                   size_t *out_sb_offs, size_t max_sb, size_t *out_sb_cnt,
                                   size_t *out_rl_offs, size_t max_rl, size_t *out_rl_cnt) {
    if (out_sb_cnt) *out_sb_cnt = 0;
    if (out_rl_cnt) *out_rl_cnt = 0;
    if (!code_buf || code_size < 32U) return;

    size_t nwords = code_size / 4U;
    size_t sb_cnt = 0;
    size_t rl_cnt = 0;

    for (size_t i = 4U; i < nwords; i++) {
        if ((!out_sb_offs || sb_cnt >= max_sb) && (!out_rl_offs || rl_cnt >= max_rl)) {
            break;
        }
        if (read_u32_le(code_buf + i * 4U) != 0xd4001001U) {
            continue;
        }

        if (out_sb_offs && sb_cnt < max_sb && i + 6U < nwords) {
            uint32_t wm1 = read_u32_le(code_buf + (i - 1U) * 4U);
            uint32_t wm2 = read_u32_le(code_buf + (i - 2U) * 4U);
            uint32_t wm3 = read_u32_le(code_buf + (i - 3U) * 4U);
            uint32_t wm4 = read_u32_le(code_buf + (i - 4U) * 4U);
            if ((wm1 & 0xffe0ffffU) == 0xaa0003f0U && /* mov x16, xN */
                (wm2 & 0xffc0001fU) == 0x91000002U && /* add x2, xM, #imm */
                (wm3 & 0xffc003ffU) == 0x91000000U && /* add x0, x0, #imm */
                (wm4 & 0x9f00001fU) == 0x90000000U) { /* adrp x0, page */
                for (size_t k = 2U; k <= 6U; k++) {
                    uint32_t nw = read_u32_le(code_buf + (i + k) * 4U);
                    if ((nw & 0xfffffc1fU) == 0xf27f781fU) { /* tst xR, #0xfffffffe */
                        uint32_t prev = read_u32_le(code_buf + (i + k - 1U) * 4U);
                        if ((prev & 0xffc00000U) == 0xf9400000U &&
                            ((prev >> 5) & 0x1fU) != 31U) {
                            out_sb_offs[sb_cnt++] = i * 4U;
                        }
                        break;
                    }
                }
            }
        }

        if (out_rl_offs && rl_cnt < max_rl && i >= 15U && i + 7U < nwords) {
            bool has_39 = false;
            bool has_ff = false;
            for (size_t k = 1U; k <= 15U; k++) {
                uint32_t pw = read_u32_le(code_buf + (i - k) * 4U);
                if ((pw & 0xffc00000U) == 0x91000000U) {
                    uint32_t imm = (pw >> 10) & 0xfffU;
                    if (imm == 0x39U) has_39 = true;
                    else if (imm == 0xffU) has_ff = true;
                }
            }
            if (has_39 && has_ff) {
                for (size_t k = 1U; k <= 7U; k++) {
                    uint32_t nw = read_u32_le(code_buf + (i + k) * 4U);
                    if ((nw & 0xfffffc00U) == 0xd37ffc00U) { /* lsr xD, xN, #63 */
                        out_rl_offs[rl_cnt++] = i * 4U;
                        break;
                    }
                }
            }
        }
    }

    if (out_sb_cnt) *out_sb_cnt = sb_cnt;
    if (out_rl_cnt) *out_rl_cnt = rl_cnt;
}
