#include "purelive_adapter.h"

#include <string.h>

#include "../hook/macho_rebind.h"

#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#endif

static const core_pl_patch_t g_purelive_patches[] = {
    { 0xfe14u,   { 0x28, 0x01, 0x00, 0xf9, 0x28, 0x83, 0x00, 0xd0 }, 0xd503201fu },
    { 0x21da4u,  { 0x28, 0x01, 0x00, 0xf9, 0xa8, 0x82, 0x00, 0x90 }, 0xd503201fu },
    { 0x12f88u,  { 0x28, 0x01, 0x00, 0xf9, 0x68, 0x49, 0x00, 0xb0 }, 0xd503201fu },
    { 0x6c3510u, { 0x28, 0x01, 0x00, 0xf9, 0x88, 0x4d, 0x00, 0xd0 }, 0xd503201fu },
    { 0x6dba04u, { 0x48, 0x00, 0x00, 0x36, 0x84, 0x7b, 0xff, 0x17 }, 0x14000002u },
    { 0x36ad8u,  { 0x1c, 0xfc, 0x7f, 0xd3, 0x55, 0xe7, 0x90, 0x52 }, 0xd280003cu },
    { 0x1587cu,  { 0xfc, 0x17, 0x9f, 0x1a, 0xb5, 0x9d, 0x8b, 0x52 }, 0x5280003cu },
};

static const core_pl_patch_t g_facetec_patches[] = {
    { 0x347ee4u, { 0xe8, 0x27, 0x9f, 0x1a, 0x08, 0x01, 0x00, 0x12 }, 0x52800008u },
};

/* FaceTecSDK 9.7.151 (UUID 86C09DD4-4840-3E9B-852C-A855C0A47272):
 * __TEXT is integrity-checked; runtime __DATA slot +0x655008 is overwritten
 * from base+0x342ba0 to base+0x304898 post-launch. */
static const core_pl_data_patch_t g_facetec_97151_data_patches[] = {
    { 0x655008u, 0x304898u, 0x342ba0u },
};

static const core_pl_image_desc_t g_pl_images[] = {
    {
        .image_suffix = "/PureLiveSDK.framework/PureLiveSDK",
        .uuid = { 0x1d, 0xf2, 0xb2, 0x56, 0x70, 0x76, 0x31, 0x12,
                  0x87, 0x3b, 0x19, 0x91, 0xb6, 0x67, 0x91, 0xda },
        .patches = g_purelive_patches,
        .patch_count = sizeof(g_purelive_patches) / sizeof(g_purelive_patches[0]),
        .data_patches = NULL,
        .data_patch_count = 0,
        .svc_image_guard = true,
    },
    {
        .image_suffix = "/FaceTecSDK.framework/FaceTecSDK",
        .uuid = { 0xab, 0x90, 0x39, 0x1b, 0x3e, 0x01, 0x33, 0xdc,
                  0x9f, 0xcd, 0x47, 0x41, 0xba, 0x60, 0x43, 0xe7 },
        .patches = g_facetec_patches,
        .patch_count = sizeof(g_facetec_patches) / sizeof(g_facetec_patches[0]),
        .data_patches = NULL,
        .data_patch_count = 0,
        .svc_image_guard = true,
    },
    {
        .image_suffix = "/FaceTecSDK.framework/FaceTecSDK",
        .uuid = { 0x86, 0xc0, 0x9d, 0xd4, 0x48, 0x40, 0x3e, 0x9b,
                  0x85, 0x2c, 0xa8, 0x55, 0xc0, 0xa4, 0x72, 0x72 },
        .patches = NULL,
        .patch_count = 0,
        .data_patches = g_facetec_97151_data_patches,
        .data_patch_count = sizeof(g_facetec_97151_data_patches) / sizeof(g_facetec_97151_data_patches[0]),
        .svc_image_guard = true,
    },
};

static bool ends_with(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    size_t sl = strlen(s), xl = strlen(suffix);
    return sl >= xl && strcmp(s + (sl - xl), suffix) == 0;
}

const core_pl_image_desc_t *core_purelive_match(const void *mh, const char *path) {
    if (!mh) return NULL;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    if (!img.has_uuid) return NULL;

    for (size_t i = 0; i < sizeof(g_pl_images) / sizeof(g_pl_images[0]); i++) {
        if (path && !ends_with(path, g_pl_images[i].image_suffix)) {
            continue;
        }
        if (memcmp(img.uuid, g_pl_images[i].uuid, 16) == 0) {
            return &g_pl_images[i];
        }
    }
    return NULL;
}

bool core_purelive_should_skip_svc(const void *mh, const char *path) {
    const core_pl_image_desc_t *d = core_purelive_match(mh, path);
    return d && d->svc_image_guard;
}

size_t core_purelive_apply(void *mh, const char *path, core_vm_guard_t *guard) {
#ifdef __APPLE__
    const core_pl_image_desc_t *desc = core_purelive_match(mh, path);
    if (!desc) return 0;

    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    const core_segment64_t *text_seg = NULL;
    for (uint32_t i = 0; i < img.nseg; i++) {
        if (strncmp(img.seg[i]->segname, "__TEXT", 6) == 0) {
            text_seg = img.seg[i];
            break;
        }
    }
    if (!text_seg || text_seg->vmsize == 0) return 0;

    uint8_t *base = (uint8_t *)mh;
    /* Pre-check 8-byte expected bytes before requesting COW over whole __TEXT. */
    size_t matched = 0;
    for (size_t i = 0; i < desc->patch_count; i++) {
        uint32_t off = desc->patches[i].offset;
        if ((uint64_t)off + 8 <= text_seg->vmsize &&
            memcmp(base + off, desc->patches[i].prologue, 8) == 0) {
            matched++;
        }
    }
    if (matched == 0) return 0;

    vm_address_t seg_addr = (vm_address_t)((intptr_t)text_seg->vmaddr + (intptr_t)img.slide);
    vm_size_t seg_size = (vm_size_t)text_seg->vmsize;

    if (guard) core_vm_guard_enter_internal(guard);
    kern_return_t kr = vm_protect(mach_task_self(), seg_addr, seg_size, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    size_t patched = 0;
    if (kr == KERN_SUCCESS) {
        for (size_t i = 0; i < desc->patch_count; i++) {
            uint32_t off = desc->patches[i].offset;
            if ((uint64_t)off + 8 <= text_seg->vmsize &&
                memcmp(base + off, desc->patches[i].prologue, 8) == 0) {
                *(volatile uint32_t *)(base + off) = desc->patches[i].replacement;
                sys_icache_invalidate(base + off, sizeof(uint32_t));
                patched++;
            }
        }
        vm_protect(mach_task_self(), seg_addr, seg_size, FALSE,
                   VM_PROT_READ | VM_PROT_EXECUTE);
    }
    if (guard) core_vm_guard_leave_internal(guard);
    return patched;
#else
    (void)mh;
    (void)path;
    (void)guard;
    return 0;
#endif
}

size_t core_purelive_apply_data(void *mh, const char *path) {
    const core_pl_image_desc_t *desc = core_purelive_match(mh, path);
    if (!desc || !desc->data_patches || desc->data_patch_count == 0) return 0;

    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    uintptr_t data_start = 0, data_end = 0;
    for (uint32_t i = 0; i < img.nseg; i++) {
        if (strcmp(img.seg[i]->segname, "__DATA") == 0) {
            data_start = (uintptr_t)((intptr_t)img.seg[i]->vmaddr + (intptr_t)img.slide);
            data_end = data_start + (uintptr_t)img.seg[i]->vmsize;
            break;
        }
    }
    if (data_end <= data_start) return 0;

    uintptr_t base = (uintptr_t)mh;
    size_t restored = 0;
    for (size_t i = 0; i < desc->data_patch_count; i++) {
        const core_pl_data_patch_t *dp = &desc->data_patches[i];
        uintptr_t slot = base + (uintptr_t)dp->slot_offset;
        if (slot < data_start || slot + sizeof(uint64_t) > data_end) continue;
        uint64_t bad = (uint64_t)base + (uint64_t)dp->bad_target_offset;
        uint64_t good = (uint64_t)base + (uint64_t)dp->good_target_offset;
        uint64_t cur = 0;
        if ((slot & 7U) == 0) {
            cur = __atomic_load_n((const volatile uint64_t *)slot, __ATOMIC_ACQUIRE);
            if (cur == bad) {
                __atomic_store_n((volatile uint64_t *)slot, good, __ATOMIC_RELEASE);
                restored++;
            }
        } else {
            memcpy(&cur, (const void *)slot, sizeof(cur));
            if (cur == bad) {
                memcpy((void *)slot, &good, sizeof(good));
                restored++;
            }
        }
    }
    return restored;
}

static bool pl_decode_adrp(uint32_t w, uint64_t pc, uint32_t *out_rd, uint64_t *out_page) {
    if ((w & 0x9f000000U) != 0x90000000U) return false;
    uint32_t rd = w & 0x1fU;
    if (rd == 31U) return false;
    uint64_t immlo = (uint64_t)((w >> 29) & 3U);
    uint64_t immhi = (uint64_t)((w >> 5) & 0x7ffffU);
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    *out_rd = rd;
    *out_page = (uint64_t)((int64_t)(pc & ~0xfffULL) + (imm << 12));
    return true;
}

static bool pl_decode_add_imm12(uint32_t w, uint32_t *out_rd, uint32_t *out_rn, uint64_t *out_imm) {
    if ((w & 0xff800000U) != 0x91000000U) return false;
    uint64_t imm12 = (uint64_t)((w >> 10) & 0xfffU);
    if ((w >> 22) & 1U) imm12 <<= 12;
    *out_rd = w & 0x1fU;
    *out_rn = (w >> 5) & 0x1fU;
    *out_imm = imm12;
    return true;
}

static bool pl_resolve_slot_store(const uint32_t *words, size_t nwords, size_t idx,
                                  uintptr_t text_start, uintptr_t data_start, uintptr_t data_end,
                                  size_t *out_next_idx, uintptr_t *out_slot_va) {
    uint32_t base_reg = 0;
    uint64_t page = 0;
    uint64_t pc0 = (uint64_t)(text_start + idx * 4U);
    if (!pl_decode_adrp(words[idx], pc0, &base_reg, &page)) return false;
    if (page + 0x1000ULL <= (uint64_t)data_start || page >= (uint64_t)data_end) return false;

    for (size_t j = 1; j <= 2 && idx + j < nwords; j++) {
        uint32_t wj = words[idx + j];
        if ((wj & 0xffc00000U) == 0xf9000000U && ((wj >> 5) & 0x1fU) == base_reg) {
            uint64_t va = page + ((uint64_t)((wj >> 10) & 0xfffU) << 3);
            if (va >= (uint64_t)data_start && va + 8ULL <= (uint64_t)data_end && (va & 7ULL) == 0) {
                *out_next_idx = idx + j + 1U;
                *out_slot_va = (uintptr_t)va;
                return true;
            }
            return false;
        }
        uint32_t add_rd = 0, add_rn = 0;
        uint64_t add_imm = 0;
        if (j == 1 && pl_decode_add_imm12(wj, &add_rd, &add_rn, &add_imm) &&
            add_rn == base_reg && add_rd < 31U && idx + 2 < nwords) {
            uint32_t w2 = words[idx + 2];
            if ((w2 & 0xffc00000U) == 0xf9000000U && ((w2 >> 5) & 0x1fU) == add_rd) {
                uint64_t va = page + add_imm + ((uint64_t)((w2 >> 10) & 0xfffU) << 3);
                if (va >= (uint64_t)data_start && va + 8ULL <= (uint64_t)data_end && (va & 7ULL) == 0) {
                    *out_next_idx = idx + 3U;
                    *out_slot_va = (uintptr_t)va;
                    return true;
                }
            }
            return false;
        }
    }
    return false;
}

static bool pl_has_following_bss_ldrb(const uint32_t *words, size_t nwords,
                                      size_t start_idx, uintptr_t text_start,
                                      uintptr_t bss_start, uintptr_t bss_end) {
    size_t limit = start_idx + 4U;
    if (limit > nwords) limit = nwords;
    for (size_t k = start_idx; k + 1U < limit; k++) {
        uint32_t base_reg = 0;
        uint64_t page = 0;
        uint64_t pck = (uint64_t)(text_start + k * 4U);
        if (!pl_decode_adrp(words[k], pck, &base_reg, &page)) continue;
        if (page + 0x1000ULL <= (uint64_t)bss_start || page >= (uint64_t)bss_end) continue;

        for (size_t m = 1; m <= 2 && k + m < nwords; m++) {
            uint32_t wm = words[k + m];
            if ((wm & 0xffc00000U) == 0x39400000U && ((wm >> 5) & 0x1fU) == base_reg) {
                uint64_t flag_va = page + (uint64_t)((wm >> 10) & 0xfffU);
                if (flag_va >= (uint64_t)bss_start && flag_va < (uint64_t)bss_end) return true;
            }
            uint32_t add_rd = 0, add_rn = 0;
            uint64_t add_imm = 0;
            if (m == 1 && pl_decode_add_imm12(wm, &add_rd, &add_rn, &add_imm) &&
                add_rn == base_reg && add_rd < 31U && k + 2 < nwords) {
                uint32_t w2 = words[k + 2];
                if ((w2 & 0xffc00000U) == 0x39400000U && ((w2 >> 5) & 0x1fU) == add_rd) {
                    uint64_t flag_va = page + add_imm + (uint64_t)((w2 >> 10) & 0xfffU);
                    if (flag_va >= (uint64_t)bss_start && flag_va < (uint64_t)bss_end) return true;
                }
            }
        }
    }
    return false;
}

static bool pl_target_is_spinlock_init(uint64_t raw_val, uintptr_t text_start, uintptr_t text_end) {
    uintptr_t target = ((uintptr_t)raw_val >= text_start && (uintptr_t)raw_val < text_end)
                           ? (uintptr_t)raw_val
                           : core_strip_u64(raw_val);
    if ((target & 3U) != 0 || target < text_start || text_end <= target ||
        (text_end - target) < 48U) {
        return false;
    }
    const uint32_t *fn = (const uint32_t *)target;
    bool has_ldaxrb = false;
    bool has_stlxrb = false;
    for (size_t i = 0; i < 12; i++) {
        uint32_t w = fn[i];
        if ((w & 0xfffffc00U) == 0x085ffc00U) has_ldaxrb = true;
        if ((w & 0xffe0fc00U) == 0x0800fc00U) has_stlxrb = true;
        if (has_ldaxrb && has_stlxrb) return true;
    }
    return false;
}

static bool pl_watch_table_add(core_pl_watch_table_t *table, uintptr_t slot_va, uint64_t init_val) {
    for (size_t i = 0; i < table->count; i++) {
        if (table->slots[i].slot_va == slot_va) return false;
    }
    if (table->count >= CORE_PL_MAX_WATCH_SLOTS) return false;
    table->slots[table->count].slot_va = slot_va;
    table->slots[table->count].init_val = init_val;
    table->count++;
    return true;
}

size_t core_purelive_discover_slots(const void *mh, core_pl_watch_table_t *table) {
    if (!mh || !table) return 0;

    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    if (img.nseg == 0) return 0;

    uintptr_t text_start = 0, text_end = 0;
    uintptr_t data_start = 0, data_end = 0;
    uintptr_t bss_start = 0, bss_end = 0;

    for (uint32_t i = 0; i < img.nseg; i++) {
        const core_segment64_t *seg = img.seg[i];
        if (seg->cmdsize < sizeof(*seg) ||
            seg->nsects > (seg->cmdsize - sizeof(*seg)) / sizeof(core_section64_t)) {
            continue;
        }
        const core_section64_t *sec = (const core_section64_t *)((const uint8_t *)seg + sizeof(*seg));
        for (uint32_t si = 0; si < seg->nsects; si++) {
            if (sec[si].size == 0) continue;
            uintptr_t s_start = (uintptr_t)((intptr_t)sec[si].addr + (intptr_t)img.slide);
            uintptr_t s_end = s_start + (uintptr_t)sec[si].size;
            if (s_end <= s_start) continue;
            if (strncmp(sec[si].segname, "__TEXT", 6) == 0 &&
                strncmp(sec[si].sectname, "__text", 6) == 0) {
                text_start = s_start;
                text_end = s_end;
            } else if (strncmp(sec[si].segname, "__DATA", 6) == 0 &&
                       strncmp(sec[si].sectname, "__data", 6) == 0) {
                data_start = s_start;
                data_end = s_end;
            } else if (strncmp(sec[si].segname, "__DATA", 6) == 0 &&
                       (strncmp(sec[si].sectname, "__bss", 5) == 0 ||
                        strncmp(sec[si].sectname, "__common", 8) == 0)) {
                if (bss_start == 0 || s_start < bss_start) bss_start = s_start;
                if (s_end > bss_end) bss_end = s_end;
            }
        }
    }

    if (text_end <= text_start || (text_end - text_start) > (192ULL * 1024ULL * 1024ULL) ||
        data_end <= data_start + 8ULL || bss_end <= bss_start || (text_start & 3U) != 0) {
        return 0;
    }

    const uint32_t *words = (const uint32_t *)text_start;
    size_t nwords = (text_end - text_start) / 4U;
    if (nwords < 6U) return 0;

    size_t added = 0;
    for (size_t idx = 0; idx + 5U < nwords; idx++) {
        size_t next_idx = 0;
        uintptr_t slot_va = 0;
        if (!pl_resolve_slot_store(words, nwords, idx, text_start, data_start, data_end,
                                   &next_idx, &slot_va)) {
            continue;
        }
        if (!pl_has_following_bss_ldrb(words, nwords, next_idx, text_start, bss_start, bss_end)) {
            continue;
        }
        uint64_t raw_val = __atomic_load_n((const volatile uint64_t *)slot_va, __ATOMIC_ACQUIRE);
        if (!pl_target_is_spinlock_init(raw_val, text_start, text_end)) {
            continue;
        }
        if (pl_watch_table_add(table, slot_va, raw_val)) {
            added++;
        }
    }
    return added;
}

size_t core_purelive_restore_slots(core_pl_watch_table_t *table) {
    if (!table) return 0;
    size_t restored = 0;
    for (size_t i = 0; i < table->count; i++) {
        uintptr_t slot = table->slots[i].slot_va;
        uint64_t good = table->slots[i].init_val;
        if (!slot || (slot & 7U) != 0) continue;
        uint64_t cur = __atomic_load_n((const volatile uint64_t *)slot, __ATOMIC_ACQUIRE);
        if (cur != good) {
            __atomic_store_n((volatile uint64_t *)slot, good, __ATOMIC_RELEASE);
            restored++;
        }
    }
    return restored;
}

static void pl_span_window(uintptr_t lo, uintptr_t hi, core_pl_watch_window_t *win) {
    uint32_t bits = 3;
    while (bits < 12) {
        uint64_t mask = (1ULL << bits) - 1ULL;
        uintptr_t base = (uintptr_t)((uint64_t)lo & ~mask);
        if ((uint64_t)hi < (uint64_t)base + (1ULL << bits)) {
            win->base = base;
            win->mask_bits = bits;
            return;
        }
        bits++;
    }
    win->base = (uintptr_t)((uint64_t)lo & ~((1ULL << 12) - 1ULL));
    win->mask_bits = 12;
}

size_t core_purelive_compute_watch_windows(const core_pl_watch_table_t *table,
                                           core_pl_watch_window_t *out,
                                           size_t max_out) {
    if (!table || !out || max_out == 0 || table->count == 0) return 0;

    uintptr_t addrs[CORE_PL_MAX_WATCH_SLOTS];
    size_t n = 0;
    size_t limit = table->count < CORE_PL_MAX_WATCH_SLOTS ? table->count : CORE_PL_MAX_WATCH_SLOTS;
    for (size_t i = 0; i < limit; i++) {
        uintptr_t a = table->slots[i].slot_va & ~(uintptr_t)7U;
        if (a == 0) continue;
        addrs[n++] = a;
    }
    if (n == 0) return 0;

    for (size_t i = 1; i < n; i++) {
        uintptr_t key = addrs[i];
        size_t j = i;
        while (j > 0 && addrs[j - 1] > key) {
            addrs[j] = addrs[j - 1];
            j--;
        }
        addrs[j] = key;
    }

    size_t uniq = 0;
    for (size_t i = 0; i < n; i++) {
        if (uniq == 0 || addrs[i] != addrs[uniq - 1]) {
            addrs[uniq++] = addrs[i];
        }
    }

    typedef struct {
        uintptr_t lo;
        uintptr_t hi;
        core_pl_watch_window_t win;
    } pl_cluster_t;

    pl_cluster_t clusters[CORE_PL_MAX_WATCH_SLOTS];
    size_t nc = uniq;
    for (size_t i = 0; i < nc; i++) {
        clusters[i].lo = addrs[i];
        clusters[i].hi = addrs[i] + 7U;
        pl_span_window(clusters[i].lo, clusters[i].hi, &clusters[i].win);
    }

    while (nc > max_out) {
        size_t best_idx = SIZE_MAX;
        uint32_t best_bits = 64;
        uint64_t best_span = UINT64_MAX;
        for (size_t i = 0; i + 1 < nc; i++) {
            core_pl_watch_window_t cand;
            pl_span_window(clusters[i].lo, clusters[i + 1].hi, &cand);
            uint64_t wend = (uint64_t)cand.base + (1ULL << cand.mask_bits);
            if ((uint64_t)clusters[i + 1].hi >= wend) continue;
            uint64_t span = (uint64_t)(clusters[i + 1].hi - clusters[i].lo);
            if (cand.mask_bits < best_bits ||
                (cand.mask_bits == best_bits && span < best_span)) {
                best_bits = cand.mask_bits;
                best_span = span;
                best_idx = i;
            }
        }
        if (best_idx == SIZE_MAX) {
            nc = max_out;
            break;
        }
        clusters[best_idx].hi = clusters[best_idx + 1].hi;
        pl_span_window(clusters[best_idx].lo, clusters[best_idx].hi, &clusters[best_idx].win);

        /* Absorb adjacent clusters that already fall inside the new aligned window. */
        uintptr_t wend = (uintptr_t)((uint64_t)clusters[best_idx].win.base +
                                     (1ULL << clusters[best_idx].win.mask_bits));
        size_t drop_end = best_idx + 2;
        while (drop_end < nc && clusters[drop_end].hi < wend) {
            clusters[best_idx].hi = clusters[drop_end].hi;
            drop_end++;
        }
        size_t removed = drop_end - (best_idx + 1);
        memmove(&clusters[best_idx + 1], &clusters[drop_end],
                (nc - drop_end) * sizeof(clusters[0]));
        nc -= removed;
    }

    for (size_t i = 0; i < nc; i++) {
        out[i] = clusters[i].win;
    }
    return nc;
}

bool core_purelive_find_slot(const core_pl_watch_table_t *table,
                             uintptr_t fault_addr,
                             uint64_t *out_init_val) {
    if (!table || fault_addr == 0) return false;
    uintptr_t aligned = fault_addr & ~(uintptr_t)7U;
    size_t limit = table->count < CORE_PL_MAX_WATCH_SLOTS ? table->count : CORE_PL_MAX_WATCH_SLOTS;
    for (size_t i = 0; i < limit; i++) {
        if (table->slots[i].slot_va == aligned) {
            if (out_init_val) *out_init_val = table->slots[i].init_val;
            return true;
        }
    }
    return false;
}

bool core_purelive_match_window32(const core_pl_watch_window_t *windows,
                                  size_t win_count,
                                  uint32_t fa32,
                                  uint64_t *out_full_va,
                                  size_t *out_win_idx) {
    if (!windows || win_count == 0) return false;
    size_t limit = win_count < CORE_PL_MAX_WATCH_WINDOWS ? win_count : CORE_PL_MAX_WATCH_WINDOWS;
    for (size_t i = 0; i < limit; i++) {
        uint64_t wbase = (uint64_t)windows[i].base;
        uint32_t mb = windows[i].mask_bits;
        if (mb >= 32U) continue;
        uint32_t span_mask = (1U << mb) - 1U;
        if ((fa32 & ~span_mask) == ((uint32_t)wbase & ~span_mask)) {
            if (out_full_va) *out_full_va = (wbase & ~0xffffffffULL) | (uint64_t)fa32;
            if (out_win_idx) *out_win_idx = i;
            return true;
        }
    }
    /* Fallback for a multi-byte store straddling up to 16 bytes before a window base. */
    for (size_t i = 0; i < limit; i++) {
        uint64_t wbase = (uint64_t)windows[i].base;
        uint32_t wb32 = (uint32_t)wbase;
        if (wb32 >= fa32 && (wb32 - fa32) <= 16U) {
            if (out_full_va) *out_full_va = wbase - (uint64_t)(wb32 - fa32);
            if (out_win_idx) *out_win_idx = i;
            return true;
        }
    }
    return false;
}
