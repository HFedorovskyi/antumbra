#include "pointer_stealth.h"

#include <string.h>

static void safe_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void core_pointer_stealth_init(core_pointer_stealth_t *ps) {
    if (!ps) return;
    memset(ps, 0, sizeof(*ps));
}

bool core_pointer_stealth_register(core_pointer_stealth_t *ps,
                                   const char *sym_name,
                                   uintptr_t orig_addr,
                                   uintptr_t hook_addr,
                                   const char *spoof_fname,
                                   uintptr_t spoof_fbase) {
    if (!ps || !sym_name || hook_addr == 0 || ps->count >= CORE_STEALTH_MAX_SYMS) {
        return false;
    }
    core_stealth_sym_t *e = &ps->syms[ps->count++];
    safe_copy(e->sym_name, sizeof(e->sym_name), sym_name);
    e->orig_addr = orig_addr;
    e->hook_addr = hook_addr;
    safe_copy(e->spoof_fname, sizeof(e->spoof_fname), spoof_fname);
    e->spoof_fbase = spoof_fbase;
    return true;
}

const core_stealth_sym_t *core_pointer_stealth_lookup_hook(const core_pointer_stealth_t *ps,
                                                           uintptr_t addr) {
    if (!ps || addr == 0) return NULL;
    for (size_t i = 0; i < ps->count; i++) {
        if (ps->syms[i].hook_addr == addr) {
            return &ps->syms[i];
        }
    }
    return NULL;
}

const core_stealth_sym_t *core_pointer_stealth_lookup_name(const core_pointer_stealth_t *ps,
                                                           const char *sym_name) {
    if (!ps || !sym_name) return NULL;
    for (size_t i = 0; i < ps->count; i++) {
        if (strcmp(ps->syms[i].sym_name, sym_name) == 0) {
            return &ps->syms[i];
        }
    }
    return NULL;
}

void core_diag_ring_init(core_diag_ring_t *r) {
    if (!r) return;
    memset(r, 0, sizeof(*r));
}

void core_diag_ring_push(core_diag_ring_t *r, const char *line) {
    if (!r || !line) return;
    uint32_t idx = __atomic_fetch_add(&r->write_idx, 1U, __ATOMIC_RELAXED);
    safe_copy(r->lines[idx % CORE_DIAG_RING_CAP], CORE_DIAG_LINE_MAX, line);
}

size_t core_diag_ring_snapshot(const core_diag_ring_t *r,
                               char out_lines[][CORE_DIAG_LINE_MAX],
                               size_t max_out) {
    if (!r || !out_lines || max_out == 0) return 0;
    uint32_t total = __atomic_load_n(&r->write_idx, __ATOMIC_ACQUIRE);
    uint32_t avail = total < CORE_DIAG_RING_CAP ? total : CORE_DIAG_RING_CAP;
    uint32_t to_copy = avail < max_out ? avail : (uint32_t)max_out;
    uint32_t start = total - to_copy;
    for (uint32_t i = 0; i < to_copy; i++) {
        safe_copy(out_lines[i], CORE_DIAG_LINE_MAX, r->lines[(start + i) % CORE_DIAG_RING_CAP]);
    }
    return to_copy;
}
