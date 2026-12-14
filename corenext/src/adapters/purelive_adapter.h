#ifndef CORE_NEXT_PURELIVE_ADAPTER_H
#define CORE_NEXT_PURELIVE_ADAPTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../policy/vm_guard.h"

typedef struct {
    uint32_t offset;
    uint8_t prologue[8];
    uint32_t replacement;
} core_pl_patch_t;

typedef struct {
    uint32_t slot_offset;
    uint32_t bad_target_offset;
    uint32_t good_target_offset;
} core_pl_data_patch_t;

typedef struct {
    const char *image_suffix;
    uint8_t uuid[16];
    const core_pl_patch_t *patches;
    size_t patch_count;
    const core_pl_data_patch_t *data_patches;
    size_t data_patch_count;
    bool svc_image_guard;
} core_pl_image_desc_t;

/**
 * Match a loaded Mach-O image (via path suffix and LC_UUID) against verified
 * PureLiveSDK / FaceTecSDK descriptors. Returns NULL if unrecognized.
 */
const core_pl_image_desc_t *core_purelive_match(const void *mh, const char *path);

/**
 * Returns true when raw SVC patching must stay disabled for this image
 * because the SDK checks its own __TEXT hashes outside targeted slots.
 */
bool core_purelive_should_skip_svc(const void *mh, const char *path);

/**
 * Apply UUID- and prologue-verified patches to PureLiveSDK / FaceTecSDK on iOS
 * using whole-__TEXT VM_PROT_COPY inside a scoped internal vm_guard window.
 * Returns number of instructions patched (0 on mismatch or host build).
 */
size_t core_purelive_apply(void *mh, const char *path, core_vm_guard_t *guard);

/**
 * Restore verified __DATA pointer slots that were overwritten at runtime to
 * bad_target_offset back to good_target_offset without modifying __TEXT.
 * Returns number of __DATA slots restored.
 */
size_t core_purelive_apply_data(void *mh, const char *path);

#endif
