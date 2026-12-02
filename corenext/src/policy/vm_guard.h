#ifndef CORE_NEXT_VM_GUARD_H
#define CORE_NEXT_VM_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CORE_VM_PROT_READ
#define CORE_VM_PROT_READ 1
#define CORE_VM_PROT_WRITE 2
#define CORE_VM_PROT_EXECUTE 4
#endif

#define CORE_VM_MAX_CODE_RANGES 32

typedef struct {
    uint64_t start;
    uint64_t end;
} core_vm_range_t;

typedef struct {
    core_vm_range_t code_ranges[CORE_VM_MAX_CODE_RANGES];
    size_t num_ranges;
    uint32_t internal_patch_depth;
} core_vm_guard_t;

void core_vm_guard_init(core_vm_guard_t *g);
bool core_vm_guard_add_code_range(core_vm_guard_t *g, uint64_t start, uint64_t size);
void core_vm_guard_enter_internal(core_vm_guard_t *g);
void core_vm_guard_leave_internal(core_vm_guard_t *g);

/**
 * Returns true if the requested vm_protect should be allowed, false if an
 * external caller is attempting to add write permissions (or modify max_prot)
 * on a protected __TEXT range.
 */
bool core_vm_guard_allow_protect(const core_vm_guard_t *g, uint64_t addr,
                                 uint64_t size, int32_t new_prot,
                                 bool caller_is_external);

#endif
