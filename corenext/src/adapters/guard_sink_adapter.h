#ifndef CORE_NEXT_GUARD_SINK_ADAPTER_H
#define CORE_NEXT_GUARD_SINK_ADAPTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CORE_GS_MAX_PTR_SLOTS    16U
#define CORE_GS_MAX_INLINE_SLOTS 32U

typedef struct {
    uint64_t slot_rva;
    uint32_t thresh_off;
} core_gs_ptr_slot_t;

typedef struct {
    bool found;
    uint64_t anchor_movk_rva;
    uint64_t sink_fn_rva;
    uint64_t c80_slot_rva;
    core_gs_ptr_slot_t ptr_slots[CORE_GS_MAX_PTR_SLOTS];
    size_t ptr_slot_count;
    uint64_t inline_thresh_rvas[CORE_GS_MAX_INLINE_SLOTS];
    size_t inline_thresh_count;
} core_guard_sink_plan_t;

/**
 * Locate the paired `movk x*, #0x5ecc, lsl #48` crash-sink sentinel inside an
 * ARM64 instruction window. Returns true and writes the first matching RVA.
 */
bool core_guard_sink_find_anchor(const uint32_t *insns, size_t insn_count,
                                 uint64_t base_rva, uint64_t *out_movk_rva);

/**
 * Scan one chunk of ARM64 instructions (sliding-window compatible with >=0x400
 * byte overlap) to recover the crash-sink pointer holder and threshold globals
 * in `[data_lo_rva, data_hi_rva)` relative to the executable base.
 */
void core_guard_sink_scan_chunk(const uint32_t *insns, size_t insn_count,
                                uint64_t base_rva, uint64_t anchor_movk_rva,
                                uint64_t data_lo_rva, uint64_t data_hi_rva,
                                core_guard_sink_plan_t *plan);

/**
 * Convenience single-buffer wrapper running anchor detection followed by
 * full-buffer sink/threshold discovery. Returns true when an anchor is found.
 */
bool core_guard_sink_discover(const uint32_t *insns, size_t insn_count,
                              uint64_t base_rva,
                              uint64_t data_lo_rva, uint64_t data_hi_rva,
                              core_guard_sink_plan_t *out_plan);

#endif
