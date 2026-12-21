#include "vm_guard.h"

#include <string.h>

void core_vm_guard_init(core_vm_guard_t *g) {
    if (!g) return;
    memset(g, 0, sizeof(*g));
}

bool core_vm_guard_add_code_range(core_vm_guard_t *g, uint64_t start, uint64_t size) {
    if (!g || size == 0 || g->num_ranges >= CORE_VM_MAX_CODE_RANGES) {
        return false;
    }
    uint64_t end = start + size;
    if (end < start) return false;
    g->code_ranges[g->num_ranges].start = start;
    g->code_ranges[g->num_ranges].end = end;
    g->num_ranges++;
    return true;
}

void core_vm_guard_enter_internal(core_vm_guard_t *g) {
    if (g) g->internal_patch_depth++;
}

void core_vm_guard_leave_internal(core_vm_guard_t *g) {
    if (g && g->internal_patch_depth > 0) g->internal_patch_depth--;
}

bool core_vm_guard_allow_protect(const core_vm_guard_t *g, uint64_t addr,
                                 uint64_t size, int32_t new_prot,
                                 bool caller_is_external) {
    if (!g || !caller_is_external || g->internal_patch_depth > 0) {
        return true;
    }
    if ((new_prot & CORE_VM_PROT_WRITE) == 0) {
        return true;
    }
    if (size == 0) {
        size = 1;
    }
    uint64_t req_end = addr + size;
    if (req_end < addr) req_end = UINT64_MAX;

    for (size_t i = 0; i < g->num_ranges; i++) {
        uint64_t s = g->code_ranges[i].start;
        uint64_t e = g->code_ranges[i].end;
        if (addr < e && req_end > s) {
            return false;
        }
    }
    return true;
}
