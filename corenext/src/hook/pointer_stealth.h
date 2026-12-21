#ifndef CORE_NEXT_POINTER_STEALTH_H
#define CORE_NEXT_POINTER_STEALTH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CORE_STEALTH_MAX_SYMS 128
#define CORE_DIAG_RING_CAP 256
#define CORE_DIAG_LINE_MAX 192

typedef struct {
    char sym_name[64];
    uintptr_t orig_addr;
    uintptr_t hook_addr;
    char spoof_fname[128];
    uintptr_t spoof_fbase;
} core_stealth_sym_t;

typedef struct {
    core_stealth_sym_t syms[CORE_STEALTH_MAX_SYMS];
    size_t count;
} core_pointer_stealth_t;

typedef struct {
    char lines[CORE_DIAG_RING_CAP][CORE_DIAG_LINE_MAX];
    uint32_t write_idx;
} core_diag_ring_t;

void core_pointer_stealth_init(core_pointer_stealth_t *ps);

bool core_pointer_stealth_register(core_pointer_stealth_t *ps,
                                   const char *sym_name,
                                   uintptr_t orig_addr,
                                   uintptr_t hook_addr,
                                   const char *spoof_fname,
                                   uintptr_t spoof_fbase);

/**
 * Resolve a hook address back to its clean spoofed origin metadata when
 * an external caller inspects the returned pointer via dladdr().
 */
const core_stealth_sym_t *core_pointer_stealth_lookup_hook(const core_pointer_stealth_t *ps,
                                                           uintptr_t addr);

/**
 * Find whether a requested symbol has a registered wrapper/hook.
 */
const core_stealth_sym_t *core_pointer_stealth_lookup_name(const core_pointer_stealth_t *ps,
                                                           const char *sym_name);

void core_diag_ring_init(core_diag_ring_t *r);
void core_diag_ring_push(core_diag_ring_t *r, const char *line);
size_t core_diag_ring_snapshot(const core_diag_ring_t *r,
                               char out_lines[][CORE_DIAG_LINE_MAX],
                               size_t max_out);

#endif
