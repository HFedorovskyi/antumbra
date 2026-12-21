#ifndef CORE_NEXT_INTEGRITY_ADAPTER_H
#define CORE_NEXT_INTEGRITY_ADAPTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../policy/vm_guard.h"

typedef struct {
    uint32_t offset;
    uint8_t prologue[8];
    uint32_t replacement;
} core_integ_patch_t;

typedef struct {
    uint32_t slot_offset;
    uint32_t bad_target_offset;
    uint32_t good_target_offset;
} core_integ_data_patch_t;

typedef struct {
    uint64_t suffix2_hash;
    uint8_t uuid[16];
    const core_integ_patch_t *patches;
    size_t patch_count;
    const core_integ_data_patch_t *data_patches;
    size_t data_patch_count;
    bool svc_image_guard;
} core_integ_image_desc_t;

/**
 * Match a loaded Mach-O image (via hashed path suffix and LC_UUID) against
 * verified integrity-checked module descriptors. Returns NULL if unrecognized.
 */
const core_integ_image_desc_t *core_integrity_match(const void *mh, const char *path);

/**
 * Returns true when raw SVC patching must stay disabled for this image
 * because the module checks its own __TEXT hashes outside targeted slots.
 */
bool core_integrity_should_skip_svc(const void *mh, const char *path);

/**
 * Apply UUID- and prologue-verified patches to an integrity-checked image on
 * iOS using whole-__TEXT VM_PROT_COPY inside a scoped internal vm_guard window.
 * Returns number of instructions patched (0 on mismatch or host build).
 */
size_t core_integrity_apply(void *mh, const char *path, core_vm_guard_t *guard);

/**
 * Restore verified __DATA pointer slots that were overwritten at runtime to
 * bad_target_offset back to good_target_offset without modifying __TEXT.
 * Returns number of __DATA slots restored.
 */
size_t core_integrity_apply_data(void *mh, const char *path);

#define CORE_INTEG_MAX_WATCH_SLOTS   128
#define CORE_INTEG_MAX_WATCH_WINDOWS 4

typedef struct {
    uintptr_t slot_va;
    uint64_t init_val;
} core_integ_watch_slot_t;

typedef struct {
    core_integ_watch_slot_t slots[CORE_INTEG_MAX_WATCH_SLOTS];
    size_t count;
} core_integ_watch_table_t;

typedef struct {
    uintptr_t base;
    uint32_t mask_bits;
} core_integ_watch_window_t;

/**
 * Pack registered slot addresses into up to `max_out` aligned power-of-2
 * hardware watchpoint windows ([base, base + (1ULL << mask_bits))).
 * Returns number of windows written to `out`.
 */
size_t core_integrity_compute_watch_windows(const core_integ_watch_table_t *table,
                                            core_integ_watch_window_t *out,
                                            size_t max_out);

/**
 * Look up `fault_addr` (aligned down to 8 bytes) in `table`. Returns true and
 * writes load-time `init_val` if `fault_addr` hits a registered slot exactly.
 */
bool core_integrity_find_slot(const core_integ_watch_table_t *table,
                              uintptr_t fault_addr,
                              uint64_t *out_init_val);

/**
 * Reconstruct a full 64-bit address from a 32-bit truncated Mach exception
 * fault address `fa32` by matching it against armed watchpoint `windows`.
 * Returns true if a window matched, writing `out_full_va` and `out_win_idx`.
 */
bool core_integrity_match_window32(const core_integ_watch_window_t *windows,
                                   size_t win_count,
                                   uint32_t fa32,
                                   uint64_t *out_full_va,
                                   size_t *out_win_idx);

/**
 * Scan a loaded Mach-O image for anti-tamper __DATA.__data function-pointer
 * slots (written via ADRP+[ADD]+STR followed by ADRP+[ADD]+LDRB into __bss/__common)
 * whose load-time target begins with an ARM64 ldaxrb/stlxrb atomic init guard.
 * Appends newly discovered slots to `table` and returns the count added.
 */
size_t core_integrity_discover_slots(const void *mh, core_integ_watch_table_t *table);

/**
 * Check all slots registered in `table` and restore any modified slot back to
 * its load-time `init_val` without modifying __TEXT. Returns slots restored.
 */
size_t core_integrity_restore_slots(core_integ_watch_table_t *table);

#endif
