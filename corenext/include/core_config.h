#ifndef CORE_NEXT_CONFIG_H
#define CORE_NEXT_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    CORE_MODE_OFF = 0,
    CORE_MODE_STANDARD = 1,
    CORE_MODE_SHIM_STEALTH = 2,
    CORE_MODE_HARDENED = CORE_MODE_SHIM_STEALTH,
    CORE_MODE_KERNEL_ASSIST = 3
} core_mode_t;

typedef struct {
    core_mode_t mode;
    bool hook_mainexe_svc;
    bool hook_framework_svc;
    bool hook_dsc_slots;
    bool hook_hw_bp;
    bool path_canonicalize;
    bool sysctl_oid_track;
    bool vm_protect_guard;
    bool dlsym_stealth;
    bool adapter_integrity;
    bool adapter_cluster_svc;
    bool adapter_indirect_slot;
} core_profile_t;

/* Non-destructive stealth profile: zero __TEXT patching, zero DSC slot writes, zero HW-BP threads. */
static inline core_profile_t core_profile_default_standard(void) {
    core_profile_t p = {
        .mode = CORE_MODE_STANDARD,
        .hook_mainexe_svc = false,
        .hook_framework_svc = false,
        .hook_dsc_slots = false,
        .hook_hw_bp = false,
        .path_canonicalize = true,
        .sysctl_oid_track = true,
        .vm_protect_guard = true,
        .dlsym_stealth = true,
        .adapter_integrity = false,
        .adapter_cluster_svc = false,
        .adapter_indirect_slot = false,
    };
    return p;
}

/* Full stealth profile (Hardened): Standard hooks plus inline SVC, DSC slots, HW-BP, and integrity adapters. */
static inline core_profile_t core_profile_default_stealth(void) {
    core_profile_t p = {
        .mode = CORE_MODE_SHIM_STEALTH,
        .hook_mainexe_svc = true,
        .hook_framework_svc = true,
        .hook_dsc_slots = true,
        .hook_hw_bp = true,
        .path_canonicalize = true,
        .sysctl_oid_track = true,
        .vm_protect_guard = true,
        .dlsym_stealth = true,
        .adapter_integrity = true,
        .adapter_cluster_svc = true,
        .adapter_indirect_slot = true,
    };
    return p;
}

#endif
