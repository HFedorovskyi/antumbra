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
