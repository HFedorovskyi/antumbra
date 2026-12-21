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

/**
 * Decode a static `movz w16/x16, #sysno` immediately preceding an `svc #0x80`
 * instruction within 1..4 instructions. Returns false if dynamic/unknown.
 */
bool core_svc_extract_static_sysno(const uint8_t *code_buf, size_t code_size,
                                   size_t svc_offset, int *out_sysno);

/**
 * Return true if `sysno` (Darwin ARM64) is a filesystem, process, sysctl, or
 * integrity syscall monitored by CoreNext's inline SVC dispatcher.
 */
bool core_svc_is_sensitive_sysno(int sysno);

/**
 * Scan `__TEXT` for `svc #0x80` calls whose static syscall number matches
 * `core_svc_is_sensitive_sysno`, used as fallback when an image has >128
 * benign I/O/socket `svc` sites.
 */
size_t core_scan_sensitive_svc_instructions(const uint8_t *text_buf, size_t text_size,
                                            core_svc_hit_t *hits, size_t max_hits,
                                            size_t *out_total_svc,
                                            bool *out_has_svc0_or_cff);

/**
 * Heuristic check on __TEXT instructions around `svc` sites to identify
 * obfuscated/anti-tamper patterns (`svc #0`, dynamic `mov x16, xN`, CFF branch,
 * stack-restored `x16`) that must skip __TEXT code patching.
 */
bool core_svc_image_is_obfuscated(const uint8_t *code_buf, size_t code_size,
                                  const core_svc_hit_t *hits, size_t n,
                                  size_t *out_off);

/**
 * Pattern scan __TEXT for `mov x16, x3; svc #0x80` thunk (0xaa0303f0, 0xd4001001).
 */
bool core_svc_find_mov_x16_x3_svc80(const uint8_t *code_buf, size_t code_size,
                                    size_t *out_off);

/**
 * Select up to `max_out` `svc #0; cset w8, hs` cluster offsets for
 * raw-syscall monitoring before the trailing outlier site.
 */
size_t core_svc_select_svc0_cluster(const uint8_t *code_buf, size_t code_size,
                                    const core_svc_hit_t *hits, size_t hit_count,
                                    size_t *out_offsets, size_t max_out);

/**
 * Inspect Mach-O64 load commands for active FairPlay encryption (`cryptid != 0`).
 */
bool core_macho_is_encrypted(const void *mh);

/**
 * Scan `__text` for indirect syscall-slot call sequences
 * (`adrp xR; add xR; ldr xR, [xR]; blr/br xR` or relaxed `adrp+ldr+blr/br`, R in {16, 17})
 * whose computed slot VA falls in `[data_start, data_end)` (when non-empty).
 */
uintptr_t core_svc_find_indirect_slot_va(const uint8_t *text_buf, size_t text_size,
                                           uint64_t text_va,
                                           uint64_t data_start, uint64_t data_end);

#endif
