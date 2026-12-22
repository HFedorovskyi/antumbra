#ifndef CORE_NEXT_SVC_ENGINE_H
#define CORE_NEXT_SVC_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../../include/core_config.h"
#include "../adapters/integrity_adapter.h"
#include "../hook/pointer_stealth.h"
#include "../policy/sysctl_tracker.h"
#include "../policy/vm_guard.h"

#define CORE_SVC_STUB_BYTES 40U

typedef struct {
    uint64_t x[16];      /* 0..120: x0..x15 */
    uint64_t x16;        /* 128 */
    uint64_t x17;        /* 136 */
    uint64_t x18;        /* 144 */
    uint64_t lr;         /* 152 */
    uint64_t sysno;      /* 160 */
    uint64_t site;       /* 168 */
    uint64_t out_carry;  /* 176 */
    uint64_t pad;        /* 184 */
} core_svc_frame_t;      /* sizeof == 192 */

/**
 * Pure C encoder for the 40-byte ARM64 continuation stub placed within +/-128MB
 * of `site`. Returns true if branch displacement fits in 26-bit B imm26.
 */
bool core_svc_encode_stub(uint8_t out_stub[CORE_SVC_STUB_BYTES],
                          uint64_t stub_va, uint64_t site_va,
                          uint64_t tramp_entry_va);

/**
 * Pure C encoder for ARM64 `B target_va` from `site_va`.
 */
bool core_svc_encode_branch(uint64_t site_va, uint64_t target_va, uint32_t *out_insn);

/**
 * Scan raw __TEXT,__text instructions for inline anti-tamper traps
 * (`svc #0x80; ldr x16, [sp], #0x10` or `mov x16, #0x1a; svc #0x80`
 * inline PT_DENY_ATTACH) whose images enforce __TEXT checksums and
 * must skip inline __TEXT patching.
 */
bool core_svc_has_antitamper_trap(const uint8_t *code_buf, size_t code_size);

/**
 * Scan __TEXT,__text for indirect `SYS_syscall` dispatcher thunks
 * (`mov x16, #0; svc #0x80` reached via `BL`/`B`) and inline `ptrace` traps
 * (`mov x16, #0x1a; svc #0x80`) for non-modifying HW-BP interception.
 */
size_t core_svc_find_trap_svc_sites(const uint8_t *code_buf, size_t code_size,
                                    size_t *out_offs, size_t max_offs);

void core_svc_arm_trap_hw(const void *mh, const char *path);

/**
 * Scan __TEXT,__text instructions of an encrypted/anti-tamper image for
 * MBA-obfuscated inline `svc #0x80` Sandbox and readlink probes that require
 * non-modifying hardware breakpoint interception.
 */
void core_svc_find_obf_probe_sites(const uint8_t *code_buf, size_t code_size,
                                   size_t *out_sb_offs, size_t max_sb, size_t *out_sb_cnt,
                                   size_t *out_rl_offs, size_t max_rl, size_t *out_rl_cnt);

void core_svc_init(const core_profile_t *profile,
                   core_vm_guard_t *vm_guard,
                   core_sysctl_tracker_t *sysctl_tracker,
                   core_diag_ring_t *diag_ring,
                   const void *self_mh);

/**
 * Patch all direct `svc #0` / `svc #0x80` sites inside `mh` (`path`).
 * Returns number of patched sites.
 */
size_t core_svc_patch_image(const void *mh, const char *path);

/**
 * Redirect __DATA / __DATA_CONST indirect DSC syscall slots inside `mh`
 * matching any address in `gadget_vas` to our DSC syscall trampoline.
 */
size_t core_svc_patch_dsc_slots(const void *mh, const char *path,
                                const uint64_t *gadget_vas, size_t num_gadgets);

/**
 * C dispatcher called from svc_trampoline.S (returns 1 if handled with
 * frame->x[0] & frame->out_carry set; returns 0 to fall through to native svc).
 */
int core_svc_dispatch(core_svc_frame_t *frame);

/**
 * Arm hardware debug breakpoint forge on an integrity-checked module's inline
 * syscall thunk when a calibrated build loads.
 */
void core_svc_arm_thunk_hwforge(const void *mh, const char *path);
void core_svc_arm_integ_watch(const core_integ_watch_slot_t *slots, size_t count);
void core_svc_arm_cluster_hw(const void *mh, const char *path);
void core_svc_arm_indirect_slot_hw(const void *mh, const char *path);
void core_svc_arm_obf_sandbox_hw(const void *mh, const char *path);
void core_svc_on_ifaddrs_probe(uintptr_t caller);
void core_svc_on_freeifaddrs_probe(uintptr_t caller);
bool core_svc_arm_guard_sink(const void *mh, const char *path);
bool core_svc_is_indirect_slot_image(const void *mh);
bool core_svc_has_indirect_slot_target(void);
bool core_svc_is_indirect_slot_caller(uintptr_t caller);
const void *core_svc_indirect_slot_mh(void);
size_t core_svc_unpatch_all(void);
bool core_svc_hw_active(void);

#endif
