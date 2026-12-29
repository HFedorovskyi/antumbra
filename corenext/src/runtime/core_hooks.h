#ifndef CORE_NEXT_HOOKS_H
#define CORE_NEXT_HOOKS_H

#include <stdbool.h>
#include <stddef.h>

#include "../../include/core_config.h"
#include "../hook/pointer_stealth.h"
#include "../policy/sysctl_tracker.h"
#include "../policy/vm_guard.h"

void core_hooks_init(const core_profile_t *profile,
                     core_vm_guard_t *vm_guard,
                     core_sysctl_tracker_t *sysctl_tracker,
                     core_pointer_stealth_t *ptr_stealth,
                     core_diag_ring_t *diag_ring,
                     const void *self_mh);

size_t core_hooks_bind_image(const void *mh, const char *path);
size_t core_hooks_bind_image_ex(const void *mh, const char *path, bool allow_got_by_addr);
size_t core_hooks_rebind_data_stubs(void);
void core_dyld_sync_all_image_infos(void);

void *core_next_dlsym_stealth(const char *symbol, const void *caller);
void core_next_set_shim_range(uintptr_t start, uintptr_t end);
void core_next_set_tweak_loading(bool loading);
bool core_next_is_tweak_loading(void);
void core_next_register_hidden_image(const char *path, uintptr_t mh);
int core_next_load_late_tweaks(int mode, const char *custom_csv, const char *jb_root);
bool core_next_is_hidden_image(const char *path);
void core_next_set_dyld_raws(uint32_t (*raw_count)(void),
                             const char *(*raw_name)(uint32_t),
                             const void *(*raw_hdr)(uint32_t),
                             intptr_t (*raw_slide)(uint32_t),
                             int (*raw_dladdr)(const void *, void *));
int core_next_dladdr_post(const void *addr, void *info, int raw_ret);

#endif
