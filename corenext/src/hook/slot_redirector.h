#ifndef CORE_NEXT_SLOT_REDIRECTOR_H
#define CORE_NEXT_SLOT_REDIRECTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CORE_ARM64_SVC_0    0xd4000001U
#define CORE_ARM64_SVC_80   0xd4001001U
#define CORE_ARM64_RET      0xd65f03c0U

typedef struct {
    size_t offset;
    uint32_t insn;
    bool is_svc_0;
} core_svc_hit_t;

typedef struct {
    size_t slot_offset;
    uint64_t orig_target;
} core_data_slot_hit_t;

typedef struct {
    void *slot_addr;
    uint64_t orig_value;
    uint64_t new_value;
} core_slot_patch_record_t;

/**
 * Scan raw __TEXT instruction buffer for direct `svc #0` and `svc #0x80` sites.
 * Returns total matches found (writing up to `max_hits` entries into `hits`).
 */
size_t core_scan_svc_instructions(const uint8_t *text_buf, size_t text_size,
                                  core_svc_hit_t *hits, size_t max_hits);

/**
 * Scan raw __DATA pointer table buffer for 8-byte aligned slots matching any
 * target gadget VA inside `gadget_vas` (e.g. libsystem_kernel.dylib+0xb3c).
 * Note: strips high pointer auth / chained fixup metadata when `strip_pac_mask != 0`.
 */
size_t core_scan_dsc_data_slots(const uint8_t *data_buf, size_t data_size,
                                const uint64_t *gadget_vas, size_t num_gadgets,
                                uint64_t strip_pac_mask,
                                core_data_slot_hit_t *hits, size_t max_hits);

/**
 * Atomically redirect a writable 64-bit slot in memory and save rollback state.
 */
bool core_apply_data_slot_redirect(uint64_t *slot_ptr, uint64_t expected_target,
                                   uint64_t redirect_target,
                                   core_slot_patch_record_t *out_rec);

/**
 * Restore a previously redirected slot using its recorded rollback entry.
 */
void core_rollback_data_slot_redirect(const core_slot_patch_record_t *rec);

/**
 * Quick ARM64 instruction safety check before inline trampoline patching:
 * returns false if instruction is terminator (`ret`) or PC-relative branch
 * that cannot be safely displaced in a single-instruction entry patch.
 */
bool core_arm64_insn_reloc_safe(uint32_t insn);

#endif
