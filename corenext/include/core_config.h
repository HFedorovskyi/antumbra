#ifndef CORE_NEXT_CONFIG_H
#define CORE_NEXT_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    CORE_MODE_OFF = 0,
    CORE_MODE_SHIM_STEALTH = 1,
    CORE_MODE_KERNEL_ASSIST = 2
} core_mode_t;

typedef struct {
    core_mode_t mode;
    bool hook_mainexe_svc;
    bool hook_dsc_slots;
    bool path_canonicalize;
    bool sysctl_oid_track;
    bool vm_protect_guard;
    bool dlsym_stealth;
    bool adapter_purelive;
    bool adapter_ios_runtime;
    bool adapter_promon;
} core_profile_t;

/*
 * Build-calibrated constants / unresolved markers.
 * Any target-specific VA/RVA resolved dynamically or pending verification
 * is kept explicit with 0xFFFFFFFFFFFFFFFFULL sentinel for unresolved offsets.
 */
#define CORE_OFFSET_UNRESOLVED 0xFFFFFFFFFFFFFFFFULL

typedef struct {
    const char *bundle_id;
    const char *module_name;
    const char *build_tag;
    uint64_t check_jailbreak_rva; /* e.g. Revolut +[CheckJailbreak isJailBrokenFilesPresentInTheDirectory] */
    uint64_t dsc_syscall_slot_rva; /* e.g. pushTanAppx __DATA pointer slot to libsystem_kernel+0xb3c */
} core_target_calibration_t;

static inline core_profile_t core_profile_default_stealth(void) {
    core_profile_t p = {
        .mode = CORE_MODE_SHIM_STEALTH,
        .hook_mainexe_svc = true,
        .hook_dsc_slots = true,
        .path_canonicalize = true,
        .sysctl_oid_track = true,
        .vm_protect_guard = true,
        .dlsym_stealth = true,
        .adapter_purelive = true,
        .adapter_ios_runtime = true,
        .adapter_promon = true,
    };
    return p;
}

#endif
