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
