#include "guard_sink_adapter.h"

#include <string.h>

#define MOVK_5ECC_LSL48_MASK 0xffffffe0U
#define MOVK_5ECC_LSL48_VAL  0xf2ebd980U

#define MOV_W1_9F0_OPCODE    0x52813e01U
#define MOV_W2_9F0_OPCODE    0x52813e02U
#define MOV_W2_9EF_OPCODE    0x52813de2U
#define MOV_W2_A5D_OPCODE    0x52814ba2U

static bool decode_adrp(uint32_t w, uint64_t pc, uint32_t *out_rd, uint64_t *out_page) {
    if ((w & 0x9f000000U) != 0x90000000U) return false;
    uint32_t rd = w & 0x1fU;
    uint64_t immlo = (uint64_t)((w >> 29) & 3U);
    uint64_t immhi = (uint64_t)((w >> 5) & 0x7ffffU);
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    *out_rd = rd;
    *out_page = (uint64_t)((int64_t)(pc & ~0xfffULL) + (imm << 12));
    return true;
}

static bool decode_add_imm12(uint32_t w, uint32_t *out_rd, uint32_t *out_rn, uint64_t *out_imm) {
    if ((w & 0xff800000U) != 0x91000000U) return false;
    uint64_t imm12 = (uint64_t)((w >> 10) & 0xfffU);
    if ((w >> 22) & 1U) imm12 <<= 12;
    *out_rd = w & 0x1fU;
    *out_rn = (w >> 5) & 0x1fU;
    *out_imm = imm12;
    return true;
}

static bool decode_ldr_uoff64(uint32_t w, uint32_t *out_rt, uint32_t *out_rn, uint64_t *out_off) {
    if ((w & 0xffc00000U) != 0xf9400000U) return false;
    *out_rt = w & 0x1fU;
    *out_rn = (w >> 5) & 0x1fU;
    *out_off = (uint64_t)((w >> 10) & 0xfffU) << 3;
    return true;
}

static bool decode_str_uoff64(uint32_t w, uint32_t *out_rn, uint64_t *out_off) {
    if ((w & 0xffc00000U) != 0xf9000000U) return false;
    *out_rn = (w >> 5) & 0x1fU;
    *out_off = (uint64_t)((w >> 10) & 0xfffU) << 3;
    return true;
}

static bool decode_ldr_uoff32(uint32_t w, uint32_t *out_rn, uint32_t *out_off) {
    if ((w & 0xffc00000U) != 0xb9400000U) return false;
    *out_rn = (w >> 5) & 0x1fU;
    *out_off = ((w >> 10) & 0xfffU) << 2;
    return true;
}

static bool decode_ldp_off32(uint32_t w, uint32_t *out_rn, int32_t *out_off) {
    if ((w & 0xffc00000U) != 0x29400000U) return false;
    int32_t imm7 = (int32_t)((w >> 15) & 0x7fU);
    if (imm7 & 0x40) imm7 -= 0x80;
    *out_rn = (w >> 5) & 0x1fU;
    *out_off = imm7 * 4;
    return true;
}

static bool is_tag_opcode(uint32_t w) {
    return w == MOV_W1_9F0_OPCODE || w == MOV_W2_9F0_OPCODE ||
           w == MOV_W2_9EF_OPCODE || w == MOV_W2_A5D_OPCODE;
}

static void add_ptr_slot(core_guard_sink_plan_t *plan, uint64_t slot_rva, uint32_t thresh_off) {
    for (size_t i = 0; i < plan->ptr_slot_count; i++) {
        if (plan->ptr_slots[i].slot_rva == slot_rva &&
            plan->ptr_slots[i].thresh_off == thresh_off) {
            return;
        }
    }
    if (plan->ptr_slot_count < CORE_GS_MAX_PTR_SLOTS) {
        plan->ptr_slots[plan->ptr_slot_count].slot_rva = slot_rva;
        plan->ptr_slots[plan->ptr_slot_count].thresh_off = thresh_off;
        plan->ptr_slot_count++;
    }
}

static void add_inline_thresh(core_guard_sink_plan_t *plan, uint64_t thresh_rva) {
    for (size_t i = 0; i < plan->inline_thresh_count; i++) {
        if (plan->inline_thresh_rvas[i] == thresh_rva) return;
    }
    if (plan->inline_thresh_count < CORE_GS_MAX_INLINE_SLOTS) {
        plan->inline_thresh_rvas[plan->inline_thresh_count++] = thresh_rva;
    }
}

bool core_guard_sink_find_anchor(const uint32_t *insns, size_t insn_count,
                                 uint64_t base_rva, uint64_t *out_movk_rva) {
    if (!insns || !out_movk_rva || insn_count < 2) return false;
    for (size_t i = 0; i < insn_count; i++) {
        if ((insns[i] & MOVK_5ECC_LSL48_MASK) != MOVK_5ECC_LSL48_VAL) continue;
        size_t end = (i + 16 < insn_count) ? (i + 16) : insn_count;
        for (size_t j = i + 1; j < end; j++) {
            if ((insns[j] & MOVK_5ECC_LSL48_MASK) == MOVK_5ECC_LSL48_VAL) {
                *out_movk_rva = base_rva + (uint64_t)i * 4ULL;
                return true;
            }
        }
    }
    return false;
}

void core_guard_sink_scan_chunk(const uint32_t *insns, size_t insn_count,
                                uint64_t base_rva, uint64_t anchor_movk_rva,
                                uint64_t data_lo_rva, uint64_t data_hi_rva,
                                core_guard_sink_plan_t *plan) {
    if (!insns || !plan || insn_count < 4 || anchor_movk_rva < 0x400ULL) return;
    if (data_hi_rva <= data_lo_rva) return;

    uint64_t fn_lo = anchor_movk_rva - 0x400ULL;
    uint64_t page_lo = (anchor_movk_rva >= 0x1000ULL) ? (anchor_movk_rva - 0x1000ULL) : 0ULL;

    for (size_t i = 0; i < insn_count; i++) {
        uint64_t pc = base_rva + (uint64_t)i * 4ULL;
        uint32_t w = insns[i];

        /* 1) Sink pointer initialization: adrp+add -> [fn_lo, anchor], followed by adrp+str into __DATA. */
        if (plan->c80_slot_rva == 0 && i + 8 < insn_count) {
            uint32_t rd = 0;
            uint64_t page = 0;
            if (decode_adrp(w, pc, &rd, &page) &&
                page >= page_lo && page <= anchor_movk_rva + 0x1000ULL) {
                uint32_t add_rd = 0, add_rn = 0;
                uint64_t add_imm = 0;
                if (decode_add_imm12(insns[i + 1], &add_rd, &add_rn, &add_imm) &&
                    add_rn == rd) {
                    uint64_t tgt = page + add_imm;
                    if (tgt >= fn_lo && tgt <= anchor_movk_rva) {
                        size_t kend = (i + 8 < insn_count) ? (i + 8) : insn_count;
                        for (size_t k = i + 2; k + 1 < kend; k++) {
                            uint32_t rd2 = 0, rn2 = 0;
                            uint64_t page2 = 0, off2 = 0;
                            if (decode_adrp(insns[k], base_rva + (uint64_t)k * 4ULL, &rd2, &page2) &&
                                decode_str_uoff64(insns[k + 1], &rn2, &off2) &&
                                rn2 == rd2) {
                                uint64_t slot = page2 + off2;
                                if (slot >= data_lo_rva && slot < data_hi_rva) {
                                    plan->sink_fn_rva = tgt;
                                    plan->c80_slot_rva = slot;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        /* 2) Threshold guards right before 0x9f0 / 0x9ef / 0xa5d report tags. */
        if (!is_tag_opcode(w)) continue;

        size_t w0 = (i > 0x58U) ? (i - 0x58U) : 0U; /* 0x160 bytes back */
        for (size_t p = w0; p < i; p++) {
            uint32_t rd = 0;
            uint64_t page = 0;
            if (!decode_adrp(insns[p], base_rva + (uint64_t)p * 4ULL, &rd, &page)) continue;
            if (page + 0x1000ULL <= data_lo_rva || page >= data_hi_rva + 0x1000ULL) continue;

            size_t qend = (p + 5 < i) ? (p + 5) : i;
            for (size_t q = p + 1; q < qend; q++) {
                uint32_t sreg = 0, rn = 0;
                uint64_t off64 = 0;
                if (decode_ldr_uoff64(insns[q], &sreg, &rn, &off64) && rn == rd) {
                    uint64_t slot = page + off64;
                    if (slot < data_lo_rva || slot >= data_hi_rva) continue;
                    uint32_t offs32[8];
                    size_t n32 = 0;
                    size_t rend = (q + 10 < i + 2 && q + 10 <= insn_count) ? (q + 10) : ((i + 2 <= insn_count) ? (i + 2) : insn_count);
                    for (size_t r = q + 1; r < rend && n32 < 8; r++) {
                        uint32_t rrn = 0, roff = 0;
                        if (decode_ldr_uoff32(insns[r], &rrn, &roff) && rrn == sreg) {
                            offs32[n32++] = roff;
                        }
                    }
                    for (size_t a = 0; a < n32; a++) {
                        if (offs32[a] < 0x100U) continue;
                        for (size_t b = 0; b < n32; b++) {
                            if (offs32[b] == offs32[a] + 4U) {
                                add_ptr_slot(plan, slot, offs32[b]);
                            }
                        }
                    }
                    continue;
                }

                uint32_t preg = 0, arn = 0;
                uint64_t imm = 0;
                if (decode_add_imm12(insns[q], &preg, &arn, &imm) && arn == rd) {
                    uint64_t pair = page + imm;
                    if (pair < data_lo_rva || pair + 8ULL > data_hi_rva) continue;
                    size_t rend = (q + 6 < i + 2 && q + 6 <= insn_count) ? (q + 6) : ((i + 2 <= insn_count) ? (i + 2) : insn_count);
                    for (size_t r = q + 1; r < rend; r++) {
                        uint32_t prn = 0;
                        int32_t poff = 0;
                        if (decode_ldp_off32(insns[r], &prn, &poff) && prn == preg && poff == 0) {
                            add_inline_thresh(plan, pair + 4ULL);
                            break;
                        }
                    }
                }
            }
        }
    }
}

bool core_guard_sink_discover(const uint32_t *insns, size_t insn_count,
                              uint64_t base_rva,
                              uint64_t data_lo_rva, uint64_t data_hi_rva,
                              core_guard_sink_plan_t *out_plan) {
    if (!out_plan) return false;
    memset(out_plan, 0, sizeof(*out_plan));
    uint64_t anchor = 0;
    if (!core_guard_sink_find_anchor(insns, insn_count, base_rva, &anchor)) {
        return false;
    }
    out_plan->found = true;
    out_plan->anchor_movk_rva = anchor;
    core_guard_sink_scan_chunk(insns, insn_count, base_rva, anchor,
                               data_lo_rva, data_hi_rva, out_plan);
    return true;
}
