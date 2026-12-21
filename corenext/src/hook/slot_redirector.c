#include "slot_redirector.h"

#include <string.h>

static uint32_t read_u32_le(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t read_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

size_t core_scan_svc_instructions(const uint8_t *text_buf, size_t text_size,
                                  core_svc_hit_t *hits, size_t max_hits) {
    if (!text_buf || text_size < 4) return 0;
    size_t count = 0;
    for (size_t off = 0; off + 4 <= text_size; off += 4) {
        uint32_t insn = read_u32_le(text_buf + off);
        if (insn == CORE_ARM64_SVC_0 || insn == CORE_ARM64_SVC_80) {
            if (hits && count < max_hits) {
                hits[count].offset = off;
                hits[count].insn = insn;
                hits[count].is_svc_0 = (insn == CORE_ARM64_SVC_0);
            }
            count++;
        }
    }
    return count;
}

size_t core_scan_dsc_data_slots(const uint8_t *data_buf, size_t data_size,
                                const uint64_t *gadget_vas, size_t num_gadgets,
                                uint64_t strip_pac_mask,
                                core_data_slot_hit_t *hits, size_t max_hits) {
    if (!data_buf || data_size < 8 || !gadget_vas || num_gadgets == 0) {
        return 0;
    }
    size_t count = 0;
    for (size_t off = 0; off + 8 <= data_size; off += 8) {
        uint64_t raw = read_u64_le(data_buf + off);
        uint64_t ptr = strip_pac_mask ? (raw & strip_pac_mask) : raw;
        for (size_t j = 0; j < num_gadgets; j++) {
            if (ptr == gadget_vas[j]) {
                if (hits && count < max_hits) {
                    hits[count].slot_offset = off;
                    hits[count].orig_target = raw;
                }
                count++;
                break;
            }
        }
    }
    return count;
}

bool core_apply_data_slot_redirect(uint64_t *slot_ptr, uint64_t expected_target,
                                   uint64_t redirect_target,
                                   core_slot_patch_record_t *out_rec) {
    if (!slot_ptr || *slot_ptr != expected_target) {
        return false;
    }
    if (out_rec) {
        out_rec->slot_addr = (void *)slot_ptr;
        out_rec->orig_value = expected_target;
        out_rec->new_value = redirect_target;
    }
    __atomic_store_n(slot_ptr, redirect_target, __ATOMIC_RELEASE);
    return true;
}

void core_rollback_data_slot_redirect(const core_slot_patch_record_t *rec) {
    if (!rec || !rec->slot_addr) return;
    __atomic_store_n((uint64_t *)rec->slot_addr, rec->orig_value, __ATOMIC_RELEASE);
}

bool core_arm64_insn_reloc_safe(uint32_t insn) {
    /* Reject function terminators (`ret`, `br`, `bl` tail) and direct PC branches. */
    if (insn == CORE_ARM64_RET || insn == 0xd65f0fffU /* retab */ || insn == 0xd65f0bffU /* retaa */) {
        return false;
    }
    /* B / BL imm26: bits [30:26] == 0b00101 */
    if ((insn & 0x7c000000U) == 0x14000000U) {
        return false;
    }
    /* B.cond / CBZ / CBNZ / TBZ / TBNZ: bits [30:25] == 0b010101.. or 0b01101.. */
    if ((insn & 0x7e000000U) == 0x34000000U ||
        (insn & 0x7e000000U) == 0x36000000U ||
        (insn & 0xff000010U) == 0x54000000U) {
        return false;
    }
    return true;
}

static bool insn_is_branch_or_term(uint32_t insn) {
    if (insn == CORE_ARM64_RET || insn == 0xd65f0fffU || insn == 0xd65f0bffU) return true;
    if ((insn & 0x7c000000U) == 0x14000000U) return true; /* b / bl */
    if ((insn & 0xfe000000U) == 0x54000000U) return true; /* b.cond */
    if ((insn & 0x7e000000U) == 0x34000000U || (insn & 0x7e000000U) == 0x36000000U) return true; /* cbz/tbz */
    if ((insn & 0xfffffc1fU) == 0xd61f0000U || (insn & 0xfffffc1fU) == 0xd63f0000U) return true; /* br/blr */
    return false;
}

bool core_svc_extract_static_sysno(const uint8_t *code_buf, size_t code_size,
                                   size_t svc_offset, int *out_sysno) {
    if (!code_buf || (svc_offset & 3U) != 0 || svc_offset + 4 > code_size) return false;
    if (read_u32_le(code_buf + svc_offset) != CORE_ARM64_SVC_80) return false;
    for (size_t back = 1; back <= 4 && svc_offset >= back * 4; back++) {
        uint32_t insn = read_u32_le(code_buf + svc_offset - back * 4);
        if (insn_is_branch_or_term(insn)) break;
        if ((insn & 0x7fe0001fU) == 0x52800010U) { /* movz w16/x16, #imm16, lsl #0 */
            if (out_sysno) *out_sysno = (int)((insn >> 5) & 0xffffU);
            return true;
        }
        /* Reject dynamic writes to x16/w16 before reaching a static movz. */
        if ((insn & 0xffe0ffffU) == 0xaa0003f0U || /* mov x16, xN */
            (insn & 0xffe0ffffU) == 0x2a0003f0U || /* mov w16, wN */
            (insn & 0x7f80001fU) == 0x12800010U || /* movn w16/x16 */
            (insn & 0x9f00001fU) == 0x90000010U || /* adrp x16 */
            (insn & 0xffc0001fU) == 0xf9400010U || /* ldr x16, [...] */
            (insn & 0xffc0001fU) == 0xb9400010U) { /* ldr w16, [...] */
            return false;
        }
    }
    return false;
}

bool core_svc_is_sensitive_sysno(int sysno) {
    switch (sysno) {
        case 2:   /* fork */
        case 5:   /* open */
        case 26:  /* ptrace */
        case 33:  /* access */
        case 39:  /* getppid */
        case 58:  /* readlink */
        case 59:  /* execve */
        case 66:  /* vfork */
        case 169: /* csops */
        case 170: /* csops_audittoken */
        case 202: /* sysctl */
        case 216: /* open_dprotected_np */
        case 244: /* posix_spawn */
        case 274: /* sysctlbyname */
        case 284: /* access_extended */
        case 336: /* proc_info */
        case 338: /* stat64 */
        case 340: /* lstat64 */
        case 345: /* statfs64 */
        case 347: /* getfsstat64 */
        case 381: /* __mac_syscall */
        case 398: /* open_nocancel */
        case 463: /* openat */
        case 464: /* openat_nocancel */
        case 466: /* faccessat */
        case 469: /* fstatat64 */
        case 473: /* readlinkat */
            return true;
        default:
            return false;
    }
}

size_t core_scan_sensitive_svc_instructions(const uint8_t *text_buf, size_t text_size,
                                            core_svc_hit_t *hits, size_t max_hits,
                                            size_t *out_total_svc,
                                            bool *out_has_svc0_or_cff) {
    if (out_total_svc) *out_total_svc = 0;
    if (out_has_svc0_or_cff) *out_has_svc0_or_cff = false;
    if (!text_buf || text_size < 4) return 0;

    size_t total = 0;
    size_t kept = 0;
    bool trap_like = false;
    for (size_t off = 0; off + 4 <= text_size; off += 4) {
        uint32_t insn = read_u32_le(text_buf + off);
        if (insn != CORE_ARM64_SVC_0 && insn != CORE_ARM64_SVC_80) continue;
        total++;
        if (insn == CORE_ARM64_SVC_0) {
            trap_like = true;
            continue;
        }
        if (off >= 4 && (read_u32_le(text_buf + off - 4) & 0xfc000000u) == 0x14000000u) {
            trap_like = true;
            continue;
        }
        int sysno = -1;
        if (core_svc_extract_static_sysno(text_buf, text_size, off, &sysno) &&
            core_svc_is_sensitive_sysno(sysno)) {
            if (hits && kept < max_hits) {
                hits[kept].offset = off;
                hits[kept].insn = insn;
                hits[kept].is_svc_0 = false;
            }
            kept++;
        }
    }
    if (out_total_svc) *out_total_svc = total;
    if (out_has_svc0_or_cff) *out_has_svc0_or_cff = trap_like;
    return kept;
}

bool core_svc_image_is_obfuscated(const uint8_t *code_buf, size_t code_size,
                                  const core_svc_hit_t *hits, size_t n,
                                  size_t *out_off) {
    if (!code_buf || !hits || n == 0) return false;
    for (size_t i = 0; i < n; i++) {
        size_t off = hits[i].offset;
        if (hits[i].is_svc_0) {
            if (out_off) *out_off = off;
            return true;
        }
        if (off >= 4 && off + 4 <= code_size) {
            uint32_t prev = read_u32_le(code_buf + off - 4);
            if ((prev & 0xffe0ffffu) == 0xaa0003f0u || /* mov x16, xN (dynamic syscall #) */
                (prev & 0xfc000000u) == 0x14000000u) { /* b <imm> into svc (CFF) */
                if (out_off) *out_off = off;
                return true;
            }
        }
        if (off + 8 <= code_size) {
            uint32_t next = read_u32_le(code_buf + off + 4);
            if ((next & 0xffc003ffu) == 0xf94003f0u || /* ldr x16, [sp, #imm] */
                (next & 0xffc07fffu) == 0xa94047f0u) { /* ldp x16, x17, [sp, #imm] */
                if (out_off) *out_off = off;
                return true;
            }
        }
    }
    return false;
}

bool core_svc_find_mov_x16_x3_svc80(const uint8_t *code_buf, size_t code_size,
                                    size_t *out_off) {
    if (!code_buf || code_size < 8) return false;
    for (size_t off = 0; off + 8 <= code_size; off += 4) {
        if (read_u32_le(code_buf + off) == 0xaa0303f0u &&
            read_u32_le(code_buf + off + 4) == CORE_ARM64_SVC_80) {
            if (out_off) *out_off = off;
            return true;
        }
    }
    return false;
}

size_t core_svc_select_svc0_cluster(const uint8_t *code_buf, size_t code_size,
                                    const core_svc_hit_t *hits, size_t hit_count,
                                    size_t *out_offsets, size_t max_out) {
    if (!code_buf || code_size < 8 || !hits || hit_count == 0 || !out_offsets || max_out == 0) {
        return 0;
    }
    size_t cset_offs[64];
    size_t cn = 0;
    for (size_t i = 0; i < hit_count && cn < 64; i++) {
        if (hits[i].is_svc_0 && hits[i].offset + 8 <= code_size) {
            uint32_t nxt = read_u32_le(code_buf + hits[i].offset + 4);
            if (nxt == 0x1a9f37e8U) { /* cset w8, hs */
                cset_offs[cn++] = hits[i].offset;
            }
        }
    }
    if (cn < 5 || (cset_offs[cn - 1] - cset_offs[cn - 2]) <= 0x10000ULL) {
        return 0;
    }
    size_t written = 0;
    for (size_t k = cn - 5; k < cn - 1 && written < max_out; k++) {
        out_offsets[written++] = cset_offs[k];
    }
    return written;
}

bool core_macho_is_encrypted(const void *mh) {
    if (!mh) return false;
    const uint8_t *base = (const uint8_t *)mh;
    uint32_t magic = read_u32_le(base);
    if (magic != 0xfeedfacfu) return false;
    uint32_t ncmds = read_u32_le(base + 16);
    uint32_t sizeofcmds = read_u32_le(base + 20);
    if (ncmds > 4096 || sizeofcmds > 0x100000u) return false;

    const uint8_t *lc = base + 32;
    const uint8_t *end = lc + sizeofcmds;
    for (uint32_t i = 0; i < ncmds && lc + 8 <= end; i++) {
        uint32_t cmd = read_u32_le(lc);
        uint32_t cmdsize = read_u32_le(lc + 4);
        if (cmdsize < 8 || lc + cmdsize > end) break;
        if ((cmd == 0x2cu && cmdsize >= 24) || (cmd == 0x21u && cmdsize >= 20)) {
            uint32_t cryptid = read_u32_le(lc + 16);
            if (cryptid != 0) return true;
        }
        lc += cmdsize;
    }
    return false;
}

static bool is_br_or_blr_reg(uint32_t insn, uint32_t reg) {
    return insn == (0xd63f0000U | (reg << 5)) || insn == (0xd61f0000U | (reg << 5));
}

uintptr_t core_svc_find_indirect_slot_va(const uint8_t *text_buf, size_t text_size,
                                           uint64_t text_va,
                                           uint64_t data_start, uint64_t data_end) {
    if (!text_buf || text_size < 12) return 0;
    for (size_t off = 0; off + 12 <= text_size; off += 4) {
        uint32_t w0 = read_u32_le(text_buf + off);
        if ((w0 & 0x9f000000U) != 0x90000000U) continue;
        uint32_t rd = w0 & 0x1fU;
        if (rd != 16U && rd != 17U) continue;

        int64_t immlo = (int64_t)((w0 >> 29) & 3U);
        int64_t immhi = (int64_t)((w0 >> 5) & 0x7ffffU);
        int64_t page_off = ((immhi << 2) | immlo) << 12;
        if (page_off & (1LL << 32)) page_off -= (1LL << 33);
        uint64_t pc = text_va + (uint64_t)off;
        uint64_t page_va = (uint64_t)((int64_t)(pc & ~0xfffULL) + page_off);

        uint32_t w1 = read_u32_le(text_buf + off + 4);
        uint32_t w2 = read_u32_le(text_buf + off + 8);
        uint64_t cand = 0;

        if (off + 16 <= text_size) {
            uint32_t w3 = read_u32_le(text_buf + off + 12);
            if ((w1 & 0xffc003ffU) == (0x91000000U | (rd << 5) | rd) &&
                w2 == (0xf9400000U | (rd << 5) | rd) &&
                is_br_or_blr_reg(w3, rd)) {
                cand = page_va + (uint64_t)((w1 >> 10) & 0xfffU);
            }
        }
        if (cand == 0 &&
            (w1 & 0xffc003ffU) == (0xf9400000U | (rd << 5) | rd) &&
            is_br_or_blr_reg(w2, rd)) {
            cand = page_va + (uint64_t)((w1 >> 10) & 0xfffU) * 8ULL;
        }
        if (cand != 0 &&
            (data_end <= data_start || (cand >= data_start && cand + 8 <= data_end))) {
            return (uintptr_t)cand;
        }
    }
    return 0;
}
