#import "svc_engine.h"

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/loader.h>
#include <mach/arm/thread_status.h>
#include <mach/exc.h>
#include <mach/mach.h>
#include <pthread.h>
#include <pthread/introspection.h>
#include <stdatomic.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "../adapters/guard_sink_adapter.h"
#include "../hook/macho_rebind.h"
#include "../hook/slot_redirector.h"
#include "../policy/path_norm.h"
#include "../runtime/core_hooks.h"

#define CORE_CS_VALID          0x00000001U
#define CORE_CS_DEBUGGED       0x10000000U
#define CORE_P_LTRACED         0x00000800
#define CORE_AT_FDCWD          (-2)
#define CORE_PT_DENY_ATTACH    31
#define CORE_JBSERVER_MAGIC    0x444F50414D494E45ULL
#ifndef SYS_csops_audittoken
#define SYS_csops_audittoken   170
#endif
#ifndef SYS___mac_syscall
#define SYS___mac_syscall      381
#endif
#ifndef SYS_connect
#define SYS_connect            98
#endif
#ifndef SYS_proc_info
#define SYS_proc_info          336
#endif

extern long core_raw_syscall6(uint64_t sysno, uint64_t a0, uint64_t a1,
                              uint64_t a2, uint64_t a3, uint64_t a4,
                              uint64_t a5, uint32_t *out_carry);
extern long core_raw_syscall8(uint64_t sysno, const uint64_t args[8],
                              uint32_t *out_carry);
extern void core_svc_trampoline_dsc(void);
extern void core_svc_trampoline_stub_entry(void);

#define CORE_STATIC_ARENA_PAGES 8U
#define CORE_PAGE_SZ 0x4000U
#define CORE_STATIC_ARENA_RAW_BYTES ((CORE_STATIC_ARENA_PAGES + 2U) * CORE_PAGE_SZ)
__attribute__((section("__TEXT,__svcstub"), used, aligned(16384)))
static uint8_t g_static_svc_arena_raw[CORE_STATIC_ARENA_RAW_BYTES];
static uintptr_t g_static_arena_start = 0;
static size_t g_static_arena_bytes = 0;
static size_t g_static_arena_used = 0;

extern void core_next_flush_diag_now(void);

static uintptr_t g_adv_sites[64];
static size_t g_adv_total = 0;
static _Atomic size_t g_adv_cursor = 0;
static _Atomic bool g_adv_active = false;
static uintptr_t g_adv_base = 0;
static _Atomic uintptr_t g_selfcheck_mh = 0;
static _Atomic uintptr_t g_selfcheck_end = 0;
static uintptr_t g_hw_retired[64];
static _Atomic size_t g_hw_retired_cnt = 0;

static void hw_record_retired(uintptr_t site) {
    if (!site) return;
    size_t n = atomic_load_explicit(&g_hw_retired_cnt, memory_order_relaxed);
    for (size_t i = 0; i < n && i < 64U; i++) {
        if (g_hw_retired[i] == site) return;
    }
    if (n < 64U) {
        g_hw_retired[n] = site;
        atomic_store_explicit(&g_hw_retired_cnt, n + 1U, memory_order_release);
    }
}

static bool hw_is_retired_site(uintptr_t site) {
    size_t n = atomic_load_explicit(&g_hw_retired_cnt, memory_order_acquire);
    if (n > 64U) n = 64U;
    for (size_t i = 0; i < n; i++) {
        if (g_hw_retired[i] == site) return true;
    }
    return false;
}

static exception_mask_t hw_task_exc_mask(void) {
    return EXC_MASK_BREAKPOINT;
}

#define CORE_NEAR_ARENAS_MAX 16
#define CORE_NEAR_ARENA_BYTES 0x8000U
typedef struct {
    vm_address_t base;
    size_t size;
    size_t used;
} core_near_arena_t;
static core_near_arena_t g_near_arenas[CORE_NEAR_ARENAS_MAX];
static size_t g_near_arena_count = 0;

static core_profile_t g_svc_prof;
static core_vm_guard_t *g_svc_vmg = NULL;
static core_sysctl_tracker_t *g_svc_sct = NULL;
static core_diag_ring_t *g_svc_diag = NULL;
static uintptr_t g_svc_self_start = 0;
static uintptr_t g_svc_self_end = 0;
static bool g_trace_svc = false;
static pthread_mutex_t g_svc_patch_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_svc_ctl_lock = PTHREAD_MUTEX_INITIALIZER;

#define CORE_SVC_STACK_SLOTS 16U
#define CORE_SVC_STACK_SIZE  0x40000U
static uint8_t *g_svc_stack_pool = NULL;
static _Atomic uint32_t g_svc_stack_busy[CORE_SVC_STACK_SLOTS];

uintptr_t core_svc_acquire_stack(uint32_t *out_slot) {
    if (!g_svc_stack_pool || !out_slot) return 0;
    for (uint32_t i = 0; i < CORE_SVC_STACK_SLOTS; i++) {
        uint32_t exp = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_svc_stack_busy[i], &exp, 1U,
                memory_order_acquire, memory_order_relaxed)) {
            *out_slot = i;
            return (uintptr_t)(g_svc_stack_pool + ((size_t)(i + 1U) * CORE_SVC_STACK_SIZE));
        }
    }
    return 0;
}

void core_svc_release_stack(uint32_t slot) {
    if (slot < CORE_SVC_STACK_SLOTS) {
        atomic_store_explicit(&g_svc_stack_busy[slot], 0U, memory_order_release);
    }
}

static _Atomic mach_port_t g_hw_exc_port = MACH_PORT_NULL;
static _Atomic uintptr_t g_slot_img_mh = 0;
static _Atomic uintptr_t g_slot_img_end = 0;

#define CORE_PATCHED_SVC_MAX 1024U
typedef struct {
    uint64_t site;
    uint32_t orig_insn;
} core_patched_svc_rec_t;
static core_patched_svc_rec_t g_patched_svcs[CORE_PATCHED_SVC_MAX];
static size_t g_patched_svc_cnt = 0;

static void svc_logf(const char *fmt, ...) __attribute__((noinline, format(printf, 1, 2)));
static void svc_logf(const char *fmt, ...) {
    if (!g_svc_diag) return;
    char buf[CORE_DIAG_LINE_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    core_diag_ring_push(g_svc_diag, buf);
}

void core_svc_init(const core_profile_t *profile,
                   core_vm_guard_t *vm_guard,
                   core_sysctl_tracker_t *sysctl_tracker,
                   core_diag_ring_t *diag_ring,
                   const void *self_mh) {
    g_svc_prof = *profile;
    g_svc_vmg = vm_guard;
    g_svc_sct = sysctl_tracker;
    g_svc_diag = diag_ring;
    g_trace_svc = (access("/tmp/cn_trace_svc", F_OK) == 0);

    if (!g_svc_stack_pool) {
        void *p = mmap(NULL, (size_t)CORE_SVC_STACK_SLOTS * CORE_SVC_STACK_SIZE,
                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p != MAP_FAILED) {
            g_svc_stack_pool = (uint8_t *)p;
        }
    }

    uintptr_t raw_start = (uintptr_t)g_static_svc_arena_raw;
    uintptr_t raw_end = raw_start + sizeof(g_static_svc_arena_raw);
    uintptr_t p_start = (raw_start + (CORE_PAGE_SZ - 1U)) & ~(uintptr_t)(CORE_PAGE_SZ - 1U);
    uintptr_t p_end = raw_end & ~(uintptr_t)(CORE_PAGE_SZ - 1U);
    if (p_end > p_start) {
        g_static_arena_start = p_start;
        g_static_arena_bytes = (size_t)(p_end - p_start);
    }

    if (self_mh) {
        core_rebind_image_t simg;
        core_rebind_parse_image(&simg, self_mh);
        for (uint32_t i = 0; i < simg.nseg; i++) {
            if (strncmp(simg.seg[i]->segname, "__TEXT", 6) == 0) {
                g_svc_self_start = (uintptr_t)((intptr_t)simg.seg[i]->vmaddr + (intptr_t)simg.slide);
                g_svc_self_end = g_svc_self_start + (uintptr_t)simg.seg[i]->vmsize;
                break;
            }
        }
    }
}

static bool in_range_128mb(uint64_t a, uint64_t b) {
    int64_t d = (int64_t)a - (int64_t)b;
    return d >= -0x7800000LL && d <= 0x7800000LL;
}

static uint64_t alloc_near_stub(uint64_t site_va) {
    /* 1. Try page-isolated __TEXT,__svcstub arena if within +/-120MB of site */
    if (g_static_arena_start != 0 &&
        in_range_128mb((uint64_t)g_static_arena_start + g_static_arena_used, site_va) &&
        g_static_arena_used + CORE_SVC_STUB_BYTES <= g_static_arena_bytes) {
        uint64_t slot = (uint64_t)g_static_arena_start + g_static_arena_used;
        if (vm_protect(mach_task_self(), (vm_address_t)g_static_arena_start,
                       (vm_size_t)g_static_arena_bytes, FALSE,
                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
            uint8_t stub[CORE_SVC_STUB_BYTES];
            if (core_svc_encode_stub(stub, slot, site_va,
                                     (uint64_t)(uintptr_t)&core_svc_trampoline_stub_entry)) {
                memcpy((void *)(uintptr_t)slot, stub, CORE_SVC_STUB_BYTES);
                sys_icache_invalidate((void *)(uintptr_t)slot, CORE_SVC_STUB_BYTES);
                g_static_arena_used += CORE_SVC_STUB_BYTES;
                vm_protect(mach_task_self(), (vm_address_t)g_static_arena_start,
                           (vm_size_t)g_static_arena_bytes, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
                return slot;
            }
            vm_protect(mach_task_self(), (vm_address_t)g_static_arena_start,
                       (vm_size_t)g_static_arena_bytes, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
        }
    }

    /* 2. Reuse existing near arena within +/-120MB */
    for (size_t i = 0; i < g_near_arena_count; i++) {
        core_near_arena_t *na = &g_near_arenas[i];
        if (na->used + CORE_SVC_STUB_BYTES <= na->size &&
            in_range_128mb((uint64_t)na->base + na->used, site_va)) {
            uint64_t slot = (uint64_t)na->base + na->used;
            if (vm_protect(mach_task_self(), na->base, na->size, FALSE,
                           VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                uint8_t stub[CORE_SVC_STUB_BYTES];
                if (core_svc_encode_stub(stub, slot, site_va,
                                         (uint64_t)(uintptr_t)&core_svc_trampoline_stub_entry)) {
                    memcpy((void *)(uintptr_t)slot, stub, CORE_SVC_STUB_BYTES);
                    sys_icache_invalidate((void *)(uintptr_t)slot, CORE_SVC_STUB_BYTES);
                    na->used += CORE_SVC_STUB_BYTES;
                    vm_protect(mach_task_self(), na->base, na->size, FALSE,
                               VM_PROT_READ | VM_PROT_EXECUTE);
                    return slot;
                }
                vm_protect(mach_task_self(), na->base, na->size, FALSE,
                           VM_PROT_READ | VM_PROT_EXECUTE);
            }
        }
    }

    /* 3. Allocate a new 32KB page pair within +/-104MB of site_va */
    if (g_near_arena_count < CORE_NEAR_ARENAS_MAX) {
        static const int64_t offsets[] = {
            -0x1000000LL, 0x1000000LL, -0x3000000LL, 0x3000000LL,
            -0x5000000LL, 0x5000000LL, -0x6800000LL, 0x6800000LL
        };
        uint64_t aligned_site = site_va & ~0x3fffULL;
        for (size_t oi = 0; oi < sizeof(offsets) / sizeof(offsets[0]); oi++) {
            vm_address_t cand = (vm_address_t)((int64_t)aligned_site + offsets[oi]);
            if (vm_allocate(mach_task_self(), &cand, CORE_NEAR_ARENA_BYTES, VM_FLAGS_FIXED) == KERN_SUCCESS) {
                if (vm_protect(mach_task_self(), cand, CORE_NEAR_ARENA_BYTES, FALSE,
                               VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                    core_near_arena_t *na = &g_near_arenas[g_near_arena_count++];
                    na->base = cand;
                    na->size = CORE_NEAR_ARENA_BYTES;
                    na->used = 0;
                    uint64_t slot = (uint64_t)cand;
                    uint8_t stub[CORE_SVC_STUB_BYTES];
                    if (core_svc_encode_stub(stub, slot, site_va,
                                             (uint64_t)(uintptr_t)&core_svc_trampoline_stub_entry)) {
                        memcpy((void *)(uintptr_t)slot, stub, CORE_SVC_STUB_BYTES);
                        sys_icache_invalidate((void *)(uintptr_t)slot, CORE_SVC_STUB_BYTES);
                        na->used = CORE_SVC_STUB_BYTES;
                        if (vm_protect(mach_task_self(), cand, CORE_NEAR_ARENA_BYTES, FALSE,
                                       VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS) {
                            return slot;
                        }
                    }
                    vm_deallocate(mach_task_self(), cand, CORE_NEAR_ARENA_BYTES);
                    g_near_arena_count--;
                } else {
                    vm_deallocate(mach_task_self(), cand, CORE_NEAR_ARENA_BYTES);
                }
            }
        }
    }
    return 0;
}

static size_t suspend_peers(thread_act_t **out_list, mach_msg_type_number_t *out_cnt) {
    thread_act_array_t list = NULL;
    mach_msg_type_number_t cnt = 0;
    if (task_threads(mach_task_self(), &list, &cnt) != KERN_SUCCESS) return 0;
    thread_act_t self_th = mach_thread_self();
    size_t suspended = 0;
    for (mach_msg_type_number_t i = 0; i < cnt; i++) {
        if (list[i] != self_th && thread_suspend(list[i]) == KERN_SUCCESS) {
            suspended++;
        }
    }
    mach_port_deallocate(mach_task_self(), self_th);
    *out_list = list;
    *out_cnt = cnt;
    return suspended;
}

static void resume_peers(thread_act_t *list, mach_msg_type_number_t cnt) {
    if (!list) return;
    thread_act_t self_th = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < cnt; i++) {
        if (list[i] != self_th) {
            thread_resume(list[i]);
        }
        mach_port_deallocate(mach_task_self(), list[i]);
    }
    mach_port_deallocate(mach_task_self(), self_th);
    vm_deallocate(mach_task_self(), (vm_address_t)list, cnt * sizeof(thread_act_t));
}

static bool find_code_section(const struct mach_header_64 *mh, intptr_t slide,
                              uint64_t *seg_va, uint64_t *seg_sz,
                              uint64_t *code_va, uint64_t *code_sz) {
    if (!mh || mh->magic != MH_MAGIC_64) return false;
    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc_ptr;
            if (strncmp(sc->segname, "__TEXT", 16) == 0) {
                *seg_va = (uint64_t)((intptr_t)sc->vmaddr + slide);
                *seg_sz = sc->vmsize;
                const struct section_64 *sec = (const struct section_64 *)(sc + 1);
                for (uint32_t j = 0; j < sc->nsects; j++) {
                    if (strncmp(sec[j].sectname, "__text", 16) == 0) {
                        *code_va = (uint64_t)((intptr_t)sec[j].addr + slide);
                        *code_sz = sec[j].size;
                        return true;
                    }
                }
                return false;
            }
        }
        lc_ptr += lc->cmdsize;
    }
    return false;
}

static bool macho_has_section(const struct mach_header_64 *mh, const char *segname, const char *sectname) {
    if (!mh || mh->magic != MH_MAGIC_64) return false;
    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc_ptr;
            if (strncmp(sc->segname, segname, 16) == 0) {
                const struct section_64 *sec = (const struct section_64 *)(sc + 1);
                for (uint32_t j = 0; j < sc->nsects; j++) {
                    if (strncmp(sec[j].sectname, sectname, 16) == 0) return true;
                }
            }
        }
        if (lc->cmdsize == 0) break;
        lc_ptr += lc->cmdsize;
    }
    return false;
}

static void arm_selfcheck_startup_hw(const void *mh);

size_t core_svc_patch_image(const void *mh, const char *path) {
    if (!mh || ((const struct mach_header *)mh)->magic != MH_MAGIC_64) return 0;
    if (core_macho_is_encrypted(mh)) {
        svc_logf("svc_patch_skip_crypt %s", path ? path : "?");
        return 0;
    }
    if (macho_has_section((const struct mach_header_64 *)mh, "__ETC", "__PII")) {
        svc_logf("svc_patch_skip_selfcheck %s", path ? path : "?");
        if (g_svc_prof.hook_hw_bp) {
            arm_selfcheck_startup_hw(mh);
        }
        return 0;
    }
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);

    uint64_t text_va = 0, text_sz = 0, code_va = 0, code_sz = 0;
    if (!find_code_section((const struct mach_header_64 *)mh, (intptr_t)img.slide,
                           &text_va, &text_sz, &code_va, &code_sz) ||
        text_sz == 0 || code_sz == 0) {
        return 0;
    }

    size_t max_hits = 1024;
    core_svc_hit_t *hits = (core_svc_hit_t *)calloc(max_hits, sizeof(core_svc_hit_t));
    if (!hits) return 0;

    size_t n = core_scan_svc_instructions((const uint8_t *)(uintptr_t)code_va,
                                          (size_t)code_sz, hits, max_hits);

    if (n == 0) {
        free(hits);
        return 0;
    }
    if (n > 128) {
        size_t total_svc = 0;
        bool has_svc0_or_cff = false;
        size_t kept = core_scan_sensitive_svc_instructions((const uint8_t *)(uintptr_t)code_va,
                                                           (size_t)code_sz, hits, 512U,
                                                           &total_svc, &has_svc0_or_cff);
        if (has_svc0_or_cff || kept == 0 || kept > 512U) {
            svc_logf("svc_patch_skip %s n=%zu kept=%zu", path ? path : "?", total_svc ? total_svc : n, kept);
            free(hits);
            return 0;
        }
        svc_logf("svc_patch_filtered %s total=%zu kept=%zu", path ? path : "?", total_svc, kept);
        n = kept;
    }
    size_t obf_off = 0;
    if (core_svc_image_is_obfuscated((const uint8_t *)(uintptr_t)code_va,
                                     (size_t)code_sz, hits, n, &obf_off)) {
        svc_logf("svc_patch_skip_obf %s n=%zu off=0x%zx", path ? path : "?", n, obf_off);
        free(hits);
        return 0;
    }

    uint64_t *slots = (uint64_t *)calloc(n, sizeof(uint64_t));
    uint32_t *insns = (uint32_t *)calloc(n, sizeof(uint32_t));
    if (!slots || !insns) {
        free(slots);
        free(insns);
        free(hits);
        return 0;
    }

    pthread_mutex_lock(&g_svc_patch_lock);
    if (g_svc_vmg) core_vm_guard_enter_internal(g_svc_vmg);

    size_t prep_ok = 0, skipped = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t site = code_va + hits[i].offset;
        uint64_t stub = alloc_near_stub(site);
        uint32_t branch_insn = 0;
        if (stub && core_svc_encode_branch(site, stub, &branch_insn)) {
            slots[i] = stub;
            insns[i] = branch_insn;
            prep_ok++;
        } else {
            skipped++;
        }
    }

    size_t placed = 0;
    if (prep_ok > 0) {
        thread_act_t *threads = NULL;
        mach_msg_type_number_t tcnt = 0;
        (void)suspend_peers(&threads, &tcnt);

        for (size_t i = 0; i < n; i++) {
            if (!slots[i]) continue;
            uint64_t site = code_va + hits[i].offset;
            vm_address_t page = (vm_address_t)(site & ~0x3fffULL);
            if (vm_protect(mach_task_self(), page, 0x4000, FALSE,
                           VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
                uint32_t orig_insn = *(volatile uint32_t *)(uintptr_t)site;
                *(volatile uint32_t *)(uintptr_t)site = insns[i];
                sys_icache_invalidate((void *)(uintptr_t)site, sizeof(uint32_t));
                vm_protect(mach_task_self(), page, 0x4000, FALSE,
                           VM_PROT_READ | VM_PROT_EXECUTE);
                if (g_patched_svc_cnt < CORE_PATCHED_SVC_MAX) {
                    g_patched_svcs[g_patched_svc_cnt].site = site;
                    g_patched_svcs[g_patched_svc_cnt].orig_insn = orig_insn;
                    g_patched_svc_cnt++;
                }
                placed++;
            } else {
                skipped++;
            }
        }

        resume_peers(threads, tcnt);
    }
    if (g_svc_vmg) core_vm_guard_leave_internal(g_svc_vmg);
    pthread_mutex_unlock(&g_svc_patch_lock);
    free(slots);
    free(insns);
    free(hits);

    svc_logf("svc_patch %s placed=%zu skipped=%zu", path ? path : "?", placed, skipped);
    return placed;
}

size_t core_svc_patch_dsc_slots(const void *mh, const char *path,
                                const uint64_t *gadget_vas, size_t num_gadgets) {
    if (!mh || !gadget_vas || num_gadgets == 0) return 0;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);

    size_t total = 0;
    uint64_t disp_addr = (uint64_t)(uintptr_t)&core_svc_trampoline_dsc;

    for (uint32_t si = 0; si < img.nseg; si++) {
        const core_segment64_t *s = img.seg[si];
        if (strncmp(s->segname, "__DATA", 6) != 0 && strncmp(s->segname, "__AUTH", 6) != 0) {
            continue;
        }
        if (s->vmsize < 8 || s->filesize < 8) continue;
        size_t scan_sz = (s->filesize < s->vmsize) ? (size_t)s->filesize : (size_t)s->vmsize;
        uint64_t seg_va = (uint64_t)((intptr_t)s->vmaddr + (intptr_t)img.slide);

        core_data_slot_hit_t hits[128];
        size_t n = core_scan_dsc_data_slots((const uint8_t *)(uintptr_t)seg_va,
                                            scan_sz, gadget_vas, num_gadgets,
                                            0x00007fffffffffffULL, hits, 128);
        if (n == 0) continue;
        if (n > 128) n = 128;

        for (size_t i = 0; i < n; i++) {
            uint64_t slot_va = seg_va + hits[i].slot_offset;
            vm_address_t page = (vm_address_t)(slot_va & ~0x3fffULL);
            if (g_svc_vmg) core_vm_guard_enter_internal(g_svc_vmg);
            if (vm_protect(mach_task_self(), page, 0x4000, FALSE,
                           VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
                core_slot_patch_record_t rec;
                if (core_apply_data_slot_redirect((uint64_t *)(uintptr_t)slot_va,
                                                  hits[i].orig_target, disp_addr, &rec)) {
                    total++;
                }
            }
            if (g_svc_vmg) core_vm_guard_leave_internal(g_svc_vmg);
        }
    }
    if (total > 0) {
        svc_logf("dsc_slot_patch %s patched=%zu", path ? path : "?", total);
    }
    return total;
}

static bool safe_cstr_nonempty(uint64_t ptr_val, const char **out_s) {
    if (ptr_val < 0x100000000ULL) return false;
    const char *s = (const char *)(uintptr_t)ptr_val;
    if (!s[0]) return false;
    *out_s = s;
    return true;
}

static long svc_readlink_noerrno(const char *path, char *buf, size_t cap, void *ctx) {
    (void)ctx;
    uint32_t carry = 0;
    long r = core_raw_syscall6((uint64_t)SYS_readlink, (uint64_t)(uintptr_t)path,
                               (uint64_t)(uintptr_t)buf, (uint64_t)cap, 0, 0, 0, &carry);
    return carry ? -1L : r;
}

__attribute__((noinline))
static int svc_handle_statfs64(core_svc_frame_t *f) {
    uint32_t carry = 0;
    const char *p = NULL;
    if (safe_cstr_nonempty(f->x[0], &p) && core_path_is_restricted_resolved(p, svc_readlink_noerrno, NULL)) {
        svc_logf("SVC345_DENY %s", p);
        f->x[0] = (uint64_t)ENOENT;
        f->out_carry = 1;
        return 1;
    }
    long r = core_raw_syscall6((uint64_t)SYS_statfs64, f->x[0], f->x[1],
                               0, 0, 0, 0, &carry);
    if (!carry && r == 0) {
        struct statfs *sb = (struct statfs *)(uintptr_t)f->x[1];
        uint32_t fl = sb->f_flags;
        if (!core_mount_record_filter(sb->f_mntonname, sb->f_mntfromname,
                                      sb->f_fstypename, &fl)) {
            /* If querying a system dir backed by bindfs (e.g. /usr/lib), report root '/' APFS */
            if (p && strcmp(p, "/usr/lib") == 0) {
                uint32_t c_root = 0;
                struct statfs root_sb;
                if (core_raw_syscall6((uint64_t)SYS_statfs64, (uint64_t)(uintptr_t)"/",
                                      (uint64_t)(uintptr_t)&root_sb, 0, 0, 0, 0, &c_root) == 0 && !c_root) {
                    *sb = root_sb;
                    sb->f_flags |= CORE_MNT_RDONLY;
                    svc_logf("SVC345_SPOOF_USRLIB");
                    f->x[0] = 0;
                    f->out_carry = 0;
                    return 1;
                }
            }
            svc_logf("SVC345_MNT_DENY %s", p ? p : "?");
            f->x[0] = (uint64_t)ENOENT;
            f->out_carry = 1;
            return 1;
        }
        sb->f_flags = fl;
    }
    f->x[0] = (uint64_t)r;
    f->out_carry = carry;
    return 1;
}

__attribute__((noinline))
static int svc_handle_getfsstat64(core_svc_frame_t *f) {
    struct statfs *tmp = (struct statfs *)calloc(32U, sizeof(struct statfs));
    if (!tmp) return 0;
    uint32_t c2 = 0;
    long r2 = core_raw_syscall6((uint64_t)SYS_getfsstat64, (uint64_t)(uintptr_t)tmp,
                                32U * sizeof(struct statfs), f->x[2], 0, 0, 0, &c2);
    if (c2 || r2 < 0) {
        free(tmp);
        f->x[0] = (uint64_t)r2;
        f->out_carry = c2;
        return 1;
    }
    long lim = r2 < 32 ? r2 : 32;
    struct statfs *dst = (struct statfs *)(uintptr_t)f->x[0];
    long cap = (dst && f->x[1] >= sizeof(struct statfs))
                   ? (long)(f->x[1] / sizeof(struct statfs))
                   : 0;
    int kept = 0;
    for (long i = 0; i < lim; i++) {
        uint32_t fl = tmp[i].f_flags;
        if (core_mount_record_filter(tmp[i].f_mntonname, tmp[i].f_mntfromname,
                                     tmp[i].f_fstypename, &fl)) {
            if (dst && kept < cap) {
                dst[kept] = tmp[i];
                dst[kept].f_flags = fl;
            }
            kept++;
        }
    }
    free(tmp);
    int out_n = (dst && kept > cap) ? (int)cap : kept;
    svc_logf("SVC347 %s raw=%ld out=%d", dst ? "fill" : "probe", r2, out_n);
    f->x[0] = (uint64_t)out_n;
    f->out_carry = 0;
    return 1;
}

static bool svc_is_bare_mach_thread(void) {
#if defined(__aarch64__)
    uintptr_t tpidr = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(tpidr));
    uintptr_t tbase = tpidr & ~(uintptr_t)7;
    if (tbase == 0) return true;

    enum { TBASE_SLOTS = 64 };
    static _Atomic uintptr_t s_tbase_keys[TBASE_SLOTS];
    static _Atomic uint8_t s_tbase_vals[TBASE_SLOTS]; /* 1 = pthread, 2 = bare */
    for (int i = 0; i < TBASE_SLOTS; i++) {
        uintptr_t k = atomic_load_explicit(&s_tbase_keys[i], memory_order_acquire);
        if (k == tbase) {
            uint8_t v = atomic_load_explicit(&s_tbase_vals[i], memory_order_acquire);
            if (v != 0) return (v == 2);
        }
        if (k == 0) break;
    }

    mach_port_t mth = mach_thread_self();
    bool is_bare = (pthread_from_mach_thread_np(mth) == NULL);
    mach_port_deallocate(mach_task_self(), mth);

    for (int i = 0; i < TBASE_SLOTS; i++) {
        uintptr_t exp = 0;
        if (atomic_compare_exchange_strong_explicit(
                &s_tbase_keys[i], &exp, tbase,
                memory_order_acq_rel, memory_order_acquire) ||
            exp == tbase) {
            atomic_store_explicit(&s_tbase_vals[i], is_bare ? 2 : 1, memory_order_release);
            break;
        }
    }
    return is_bare;
#else
    return false;
#endif
}

int core_svc_dispatch(core_svc_frame_t *f) {
    if (!f) return 0;
    if (svc_is_bare_mach_thread()) {
        return 0;
    }
    if (g_svc_self_end > g_svc_self_start &&
        f->site >= g_svc_self_start && f->site < g_svc_self_end) {
        return 0;
    }

    int sysno = (int)f->sysno;
    uint32_t carry = 0;

    if (sysno == 0 && f->x[0] > 0 && f->x[0] < 600) {
        core_svc_frame_t inner;
        memset(&inner, 0, sizeof(inner));
        inner.sysno = (uint64_t)(int64_t)(int32_t)f->x[0];
        for (int k = 0; k < 7; k++) inner.x[k] = f->x[k + 1];
        inner.x16 = inner.sysno;
        inner.lr = f->lr;
        inner.site = f->site;
        inner.pad = f->pad;
        int hr = core_svc_dispatch(&inner);
        if (hr) {
            f->x[0] = inner.x[0];
            f->out_carry = inner.out_carry;
            return 1;
        }
        return 0;
    }

    if (sysno == 1 || sysno == 37 || sysno == 328 || sysno == 520 || sysno == 521 ||
        (sysno == 0 && (f->x[0] == 1 || f->x[0] == 37 || f->x[0] == 328 || f->x[0] == 520 || f->x[0] == 521))) {
        svc_logf("SVC_TERM sysno=%d x0=%lld x1=%lld site=%#llx",
                 sysno, (long long)f->x[0], (long long)f->x[1], (unsigned long long)f->site);
        core_next_flush_diag_now();
    }

    if (g_trace_svc && sysno != SYS_exit && sysno != 153 && sysno != 199 && sysno != 197 &&
        sysno != 73 && sysno != 6 && sysno != 297 && sysno != 336 &&
        sysno != 340 && sysno != 344 && sysno != 345 && !(sysno == 92 && (int)f->x[1] == 97)) {
        if (sysno == SYS_open || sysno == SYS_access || sysno == SYS_access_extended ||
            sysno == SYS_stat64 || sysno == SYS_lstat64 || sysno == SYS_statfs64 ||
            sysno == SYS_readlink || sysno == 10 || sysno == 57) {
            const char *p = NULL, *p2 = NULL;
            if (sysno == 57 && safe_cstr_nonempty(f->x[0], &p) && safe_cstr_nonempty(f->x[1], &p2)) {
                svc_logf("SVC57_SYM %s -> %s", p, p2);
            } else if (safe_cstr_nonempty(f->x[0], &p)) {
                svc_logf("SVC_PATH no=%d site=%#llx %s", sysno, (unsigned long long)f->site, p);
            } else {
                svc_logf("SVC_PATH_NULL no=%d site=%#llx x0=%#llx", sysno, (unsigned long long)f->site, (unsigned long long)f->x[0]);
            }
        } else if (sysno != -47 && sysno != -31 && sysno != -29 && sysno != -28) {
            static _Atomic int s_svc_tr = 0;
            if (atomic_fetch_add_explicit(&s_svc_tr, 1, memory_order_relaxed) < 60) {
                svc_logf("SVC_DISPATCH no=%d site=%#llx x0=%#llx", sysno,
                         (unsigned long long)f->site, (unsigned long long)f->x[0]);
            }
        }
    }

    /* Scrub CoreNext's exception port from task_get_exception_ports (3414) replies when HW-BP is active */
    if (sysno == -47 && f->x[0] >= 0x100000000ULL && (f->x[1] & MACH_RCV_MSG) &&
        atomic_load_explicit(&g_hw_exc_port, memory_order_acquire) != MACH_PORT_NULL) {
        int32_t mid = (int32_t)(f->x[4] >> 32);
        if (mid == 3414) {
            uint32_t *mw = (uint32_t *)(uintptr_t)f->x[0];
            uint64_t a[8];
            for (int i = 0; i < 8; i++) a[i] = f->x[i];
            long mr = core_raw_syscall8((uint64_t)(int64_t)-47, a, &carry);
            mach_port_t excp = atomic_load_explicit(&g_hw_exc_port, memory_order_acquire);
            if (mr == 0 && excp != MACH_PORT_NULL && core_scrub_exc_ports_reply(mw, (uint32_t)excp)) {
                mach_port_deallocate(mach_task_self(), excp);
                svc_logf("M3414_SCRUB port=%#x masks=%u", (unsigned)excp, (unsigned)mw[105]);
            }
            f->x[0] = (uint64_t)mr;
            f->out_carry = carry;
            return 1;
        }
    }

    /* Neutralize raw Dopamine jbserver Mach probe (-47 / -31) without touching TLS
     * (bare Mach threads from thread_create_running have tpidrro_el0 == 0). */
    if ((sysno == -47 || sysno == -31) && f->x[0] >= 0x100000000ULL) {
        static _Atomic mach_port_t s_jb_pending_mth = MACH_PORT_NULL;
        uint64_t opt = f->x[1];
        uint32_t send_sz = (sysno == -47) ? (uint32_t)(f->x[2] >> 32) : (uint32_t)f->x[2];
        uint32_t rcv_lim = (sysno == -47) ? (uint32_t)f->x[5] : (uint32_t)f->x[3];
        if ((opt & MACH_SEND_MSG) && send_sz >= sizeof(mach_msg_header_t) + 16U) {
            const uint64_t *body = (const uint64_t *)(uintptr_t)(f->x[0] + sizeof(mach_msg_header_t));
            if (body[0] == CORE_JBSERVER_MAGIC) {
                mach_port_t self_mth = mach_thread_self();
                atomic_store_explicit(&s_jb_pending_mth, self_mth, memory_order_release);
                mach_port_deallocate(mach_task_self(), self_mth);
                f->x[0] = MACH_MSG_SUCCESS;
                f->out_carry = 0;
                svc_logf("SVC_JBSERVER_DROP sysno=%d", sysno);
                return 1;
            }
        }
        mach_port_t pend = atomic_load_explicit(&s_jb_pending_mth, memory_order_acquire);
        if ((opt & MACH_RCV_MSG) && pend != MACH_PORT_NULL) {
            mach_port_t self_mth = mach_thread_self();
            bool match = (pend == self_mth);
            mach_port_deallocate(mach_task_self(), self_mth);
            if (match) {
                atomic_store_explicit(&s_jb_pending_mth, MACH_PORT_NULL, memory_order_release);
                if (rcv_lim >= sizeof(mach_msg_header_t) + 24U) {
                    mach_msg_header_t *hdr = (mach_msg_header_t *)(uintptr_t)f->x[0];
                    hdr->msgh_bits = 0;
                    hdr->msgh_size = sizeof(mach_msg_header_t) + 24U;
                    hdr->msgh_remote_port = MACH_PORT_NULL;
                    hdr->msgh_local_port = MACH_PORT_NULL;
                    uint64_t *body = (uint64_t *)(uintptr_t)(f->x[0] + sizeof(mach_msg_header_t));
                    body[0] = CORE_JBSERVER_MAGIC;
                    body[1] = 0;
                    body[2] = (uint64_t)-1;
                    f->x[0] = MACH_MSG_SUCCESS;
                } else {
                    f->x[0] = MACH_RCV_TOO_LARGE;
                }
                f->out_carry = 0;
                return 1;
            }
        }
    }

    if (sysno == 92 && (int)f->x[1] == 97) {
        long r = core_raw_syscall6((uint64_t)92, f->x[0], f->x[1], f->x[2], 0, 0, 0, &carry);
        if (carry || r != 0) {
            svc_logf("FCNTL97 fd=%lld r=%ld c=%u", (long long)f->x[0], r, carry);
        }
        f->x[0] = (uint64_t)r;
        f->out_carry = carry;
        return 1;
    }

    if (sysno == SYS_ptrace && (int)f->x[0] == CORE_PT_DENY_ATTACH) {
        static _Atomic int s_pt_cnt = 0;
        int n = atomic_fetch_add(&s_pt_cnt, 1) + 1;
        if (n <= 4 || (n % 2000) == 0) {
            svc_logf("SVC_PTRACE_DENY n=%d lr=%#llx", n, (unsigned long long)core_strip_u64(f->lr));
            if (n >= 2000) core_next_flush_diag_now();
        }
        f->x[0] = 0;
        f->out_carry = 0;
        return 1;
    }

    if (sysno == SYS_getppid) {
        f->x[0] = 1;
        f->out_carry = 0;
        return 1;
    }

    if (sysno == SYS_statfs64 && f->x[0] >= 0x100000000ULL && f->x[1] >= 0x100000000ULL) {
        return svc_handle_statfs64(f);
    }

    /* Path syscalls with path in x0 */
    if (sysno == SYS_access || sysno == SYS_access_extended ||
        sysno == SYS_stat64 || sysno == SYS_lstat64 ||
        sysno == 188 || sysno == 190 ||
        sysno == SYS_open ||
        sysno == SYS_open_nocancel || sysno == SYS_open_dprotected_np ||
        sysno == SYS_readlink) {
        const char *p = NULL;
        if (safe_cstr_nonempty(f->x[0], &p)) {
            if (core_path_is_restricted_resolved(p, svc_readlink_noerrno, NULL)) {
                svc_logf("SVC%d_DENY %s", sysno, p);
                f->x[0] = (uint64_t)ENOENT;
                f->out_carry = 1;
                return 1;
            }
            uintptr_t sc_mh = atomic_load_explicit(&g_selfcheck_mh, memory_order_acquire);
            uintptr_t sc_end = atomic_load_explicit(&g_selfcheck_end, memory_order_acquire);
            if (sc_mh != 0 && f->site >= sc_mh && f->site < sc_end &&
                access("/tmp/cn_trace_api", F_OK) == 0) {
                svc_logf("SVC%d_ALLOW %s site=%#llx", sysno, p, (unsigned long long)(f->site - sc_mh));
                core_next_flush_diag_now();
            }
        }
        return 0;
    }

    /* *at syscalls with path in x1 */
    if (sysno == SYS_openat || sysno == SYS_openat_nocancel ||
        sysno == SYS_faccessat || sysno == SYS_fstatat64 ||
        sysno == SYS_readlinkat) {
        const char *p = NULL;
        int dfd = (int)f->x[0];
        if (safe_cstr_nonempty(f->x[1], &p) &&
            (p[0] == '/' || dfd == CORE_AT_FDCWD) &&
            core_path_is_restricted_resolved(p, svc_readlink_noerrno, NULL)) {
            svc_logf("SVC%d_AT_DENY %s", sysno, p);
            f->x[0] = (uint64_t)ENOENT;
            f->out_carry = 1;
            return 1;
        }
        return 0;
    }

    if (sysno == SYS_getfsstat64) {
        return svc_handle_getfsstat64(f);
    }

    if (sysno == SYS_sysctl && f->x[0] && f->x[1] > 0 && f->x[1] <= CORE_SYSCTL_MAX_DEPTH) {
        const int *mib = (const int *)(uintptr_t)f->x[0];
        size_t nlen = (size_t)f->x[1];
        void *oldp = (void *)(uintptr_t)f->x[2];
        size_t *oldlenp = (size_t *)(uintptr_t)f->x[3];
        const void *newp = (const void *)(uintptr_t)f->x[4];
        size_t newlen = (size_t)f->x[5];

        if (nlen == 2 && mib[0] == 0 && mib[1] == 3 && newp && newlen > 0 && newlen < 96) {
            long r = core_raw_syscall6((uint64_t)SYS_sysctl, f->x[0], f->x[1], f->x[2],
                                       f->x[3], f->x[4], f->x[5], &carry);
            if (!carry && r == 0 && oldp && oldlenp && *oldlenp >= sizeof(int)) {
                char nbuf[96];
                memcpy(nbuf, newp, newlen);
                nbuf[newlen] = '\0';
                pthread_mutex_lock(&g_svc_ctl_lock);
                core_sysctl_record_oid(g_svc_sct, nbuf, (const int *)oldp, *oldlenp / sizeof(int));
                pthread_mutex_unlock(&g_svc_ctl_lock);
                svc_logf("SVC202_N2O %s", nbuf);
            }
            f->x[0] = (uint64_t)r;
            f->out_carry = carry;
            return 1;
        }

        pthread_mutex_lock(&g_svc_ctl_lock);
        core_sysctl_action_t act = core_sysctl_classify(g_svc_sct, mib, nlen, getpid());
        pthread_mutex_unlock(&g_svc_ctl_lock);
        svc_logf("SVC202 mib=%d,%d len=%zu act=%d site=%#llx",
                 mib[0], nlen > 1 ? mib[1] : -1, nlen, (int)act, (unsigned long long)f->site);

        if (act == CORE_SYSCTL_DENY_ENOENT) {
            svc_logf("SVC202_ACT deny mib0=%d mib1=%d", mib[0], nlen > 1 ? mib[1] : -1);
            f->x[0] = (uint64_t)ENOENT;
            f->out_carry = 1;
            return 1;
        }
        if (act == CORE_SYSCTL_SPOOF_EMPTY_STR) {
            svc_logf("SVC202_ACT empty mib0=%d mib1=%d", mib[0], nlen > 1 ? mib[1] : -1);
            if (oldlenp) {
                if (oldp && *oldlenp > 0) ((char *)oldp)[0] = '\0';
                *oldlenp = 1;
            }
            f->x[0] = 0;
            f->out_carry = 0;
            return 1;
        }
        if (act == CORE_SYSCTL_SPOOF_ZERO_INT) {
            svc_logf("SVC202_ACT zero mib0=%d mib1=%d", mib[0], nlen > 1 ? mib[1] : -1);
            if (oldlenp) {
                if (oldp && *oldlenp >= sizeof(int32_t)) {
                    int32_t z = 0;
                    memcpy(oldp, &z, sizeof(z));
                }
                *oldlenp = sizeof(int32_t);
            }
            f->x[0] = 0;
            f->out_carry = 0;
            return 1;
        }
        if (act == CORE_SYSCTL_SCRUB_P_LTRACED) {
            long r = core_raw_syscall6((uint64_t)SYS_sysctl, f->x[0], f->x[1], f->x[2],
                                       f->x[3], f->x[4], f->x[5], &carry);
            if (!carry && r == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
                ((struct kinfo_proc *)oldp)->kp_proc.p_flag &= ~CORE_P_LTRACED;
            }
            f->x[0] = (uint64_t)r;
            f->out_carry = carry;
            return 1;
        }
        return 0;
    }

    if (sysno == SYS_sysctlbyname) {
        const char *name = NULL;
        if (safe_cstr_nonempty(f->x[0], &name)) {
            core_sysctl_action_t act = core_sysctl_classify_name(name);
            if (act == CORE_SYSCTL_DENY_ENOENT) {
                f->x[0] = (uint64_t)ENOENT;
                f->out_carry = 1;
                return 1;
            }
            if (act == CORE_SYSCTL_SPOOF_ZERO_INT || act == CORE_SYSCTL_SPOOF_EMPTY_STR) {
                void *oldp = (f->x[2] >= 0x100000000ULL) ? (void *)(uintptr_t)f->x[2] : NULL;
                size_t *oldlenp = (f->x[3] >= 0x100000000ULL) ? (size_t *)(uintptr_t)f->x[3] : NULL;
                if (oldlenp) {
                    if (act == CORE_SYSCTL_SPOOF_ZERO_INT) {
                        if (oldp && *oldlenp >= sizeof(int32_t)) {
                            int32_t z = 0;
                            memcpy(oldp, &z, sizeof(z));
                        }
                        *oldlenp = sizeof(int32_t);
                    } else {
                        if (oldp && *oldlenp > 0) ((char *)oldp)[0] = '\0';
                        *oldlenp = 1;
                    }
                }
                f->x[0] = 0;
                f->out_carry = 0;
                return 1;
            }
        }
        return 0;
    }

    if (sysno == SYS___mac_syscall && f->x[0] >= 0x100000000ULL &&
        (int)f->x[1] == 2 && f->x[2] >= 0x100000000ULL) {
        const char *policy = NULL;
        if (safe_cstr_nonempty(f->x[0], &policy) && strcmp(policy, "Sandbox") == 0) {
            const uint64_t *blk = (const uint64_t *)(uintptr_t)f->x[2];
            const char *op = NULL, *path = NULL;
            if (blk[2] >= 0x100000000ULL && blk[4] >= 0x100000000ULL &&
                safe_cstr_nonempty(blk[2], &op) && strncmp(op, "file-", 5) == 0 &&
                safe_cstr_nonempty(blk[4], &path) && core_path_is_restricted(path)) {
                if (blk[0] >= 0x100000000ULL) {
                    uint32_t *res = (uint32_t *)(uintptr_t)blk[0];
                    *res = ENOENT;
                }
                svc_logf("SVC381_DENY %s", path);
                f->x[0] = 0;
                f->out_carry = 0;
                return 1;
            }
        }
    }

    if ((sysno == SYS_csops || sysno == SYS_csops_audittoken) &&
        f->x[1] == 0 && f->x[2] && f->x[3] >= 4) {
        long r = core_raw_syscall6((uint64_t)sysno, f->x[0], f->x[1], f->x[2],
                                   f->x[3], sysno == SYS_csops_audittoken ? f->x[4] : 0, 0, &carry);
        if (!carry && r == 0) {
            uint32_t *flags = (uint32_t *)(uintptr_t)f->x[2];
            *flags = (*flags | CORE_CS_VALID) & ~CORE_CS_DEBUGGED;
        }
        f->x[0] = (uint64_t)r;
        f->out_carry = carry;
        return 1;
    }

    if (sysno == SYS_connect && f->x[1] >= 0x100000000ULL &&
        f->x[2] >= 16U && f->x[2] <= 256U) {
        const uint8_t *sb = (const uint8_t *)(uintptr_t)f->x[1];
        if (sb[1] == 2U && f->x[2] >= 8U) {
            uint16_t port = (uint16_t)(((uint16_t)sb[2] << 8) | sb[3]);
            svc_logf("SVC98_CON fam=2 ip=%u.%u.%u.%u port=%u site=%#llx",
                     (unsigned)sb[4], (unsigned)sb[5], (unsigned)sb[6], (unsigned)sb[7],
                     (unsigned)port, (unsigned long long)f->site);
        } else if (sb[1] == 30U) {
            uint16_t port = (uint16_t)(((uint16_t)sb[2] << 8) | sb[3]);
            svc_logf("SVC98_CON fam=30 port=%u site=%#llx",
                     (unsigned)port, (unsigned long long)f->site);
        }
        if (core_sockaddr_is_restricted_probe((const void *)(uintptr_t)f->x[1], (uint32_t)f->x[2])) {
            svc_logf("SVC98_DENY 27042/22");
            f->x[0] = (uint64_t)ECONNREFUSED;
            f->out_carry = 1;
            return 1;
        }
        return 0;
    }

    if (sysno == SYS_proc_info && (int)f->x[0] == 2 &&
        f->x[4] >= 0x100000000ULL && (int)f->x[5] > 0) {
        int pid = (int)f->x[1];
        int self_pid = (int)getpid();
        int flavor = (int)f->x[2];
        if ((pid == 0 || pid == self_pid) &&
            (flavor == 2 || flavor == 3 || flavor == 8 || flavor == 9 || flavor == 13)) {
            long r = core_raw_syscall6((uint64_t)SYS_proc_info, f->x[0], f->x[1],
                                       f->x[2], f->x[3], f->x[4], f->x[5], &carry);
            if (!carry && r > 0) {
                core_scrub_proc_info(pid, self_pid, flavor,
                                     (void *)(uintptr_t)f->x[4], (int)r);
            }
            f->x[0] = (uint64_t)r;
            f->out_carry = carry;
            return 1;
        }
        return 0;
    }

    return 0;
}

/* ---- Hardware-breakpoint inline-syscall forge ---- */
typedef struct {
    uint8_t uuid[16];
    uintptr_t offs[4];
    size_t count;
} core_thunk_build_desc_t;

static const core_thunk_build_desc_t kThunkKnownBuilds[] = {
    {
        .uuid = { 0x97, 0xeb, 0xc9, 0x37, 0x74, 0x2f, 0x3c, 0x77,
                  0xaa, 0x98, 0xca, 0xd1, 0xa5, 0x5e, 0x41, 0xa4 },
        .offs = { 0xec3cULL, 0, 0, 0 },
        .count = 1,
    },
    {
        .uuid = { 0x1d, 0x96, 0x36, 0x5c, 0x17, 0xce, 0x36, 0x75,
                  0xb5, 0xea, 0x53, 0x92, 0xea, 0x97, 0xe2, 0x4e },
        .offs = { 0xd7dcULL, 0xbbf8ULL, 0, 0 },
        .count = 2,
    },
};
#define CORE_HW_DBG_BCR       0x1e1ULL
#define CORE_HW_DBG_WCR       ((0xffULL << 5) | (2ULL << 3) | (2ULL << 1) | 1ULL)

#define CORE_MAX_HW_BPS 6
enum {
    CORE_HW_KIND_NONE = 0,
    CORE_HW_KIND_THUNK = 1,
    CORE_HW_KIND_SVC = 2,
    CORE_HW_KIND_LOG = 3,
    CORE_HW_KIND_EXC_GUARD = 4,
};
static _Atomic uintptr_t g_tswep_addr = 0;
typedef struct {
    uintptr_t addr;
    int kind;
} core_hw_bp_t;

static core_hw_bp_t g_hw_bps[CORE_MAX_HW_BPS];
static _Atomic size_t g_hw_bp_count = 0;
static _Atomic mach_port_t g_hw_recv_mth = MACH_PORT_NULL;
static _Atomic mach_port_t g_hw_watch_mth = MACH_PORT_NULL;
static _Atomic bool g_hw_started = false;
static mach_port_t g_hw_rearm_thread = MACH_PORT_NULL;
static size_t g_hw_rearm_slot = 0;
static uintptr_t g_hw_rearm_pc = 0;
static bool g_hw_need_rearm = false;
static _Atomic bool g_hw_stepping = false;
static _Atomic uintptr_t g_indirect_slot = 0;
static _Atomic uintptr_t g_indirect_watch_slot = 0;
static core_integ_watch_table_t g_integ_hw_table;
static core_integ_watch_window_t g_integ_windows[CORE_INTEG_MAX_WATCH_WINDOWS];
static _Atomic size_t g_integ_win_count = 0;
static atomic_flag g_integ_hw_lock = ATOMIC_FLAG_INIT;

static void hw_arm_all_threads(bool log_first);
static void hw_arm_single_thread(thread_act_t th);
static bool hw_add_site(uintptr_t addr, int kind);

static bool insn_is_svc_ret(uintptr_t addr) {
    if (addr < 0x100000000ULL || (addr & 3U) != 0) return false;
    uint32_t w[2] = {0, 0};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr,
                          sizeof(w), (vm_address_t)w, &got) != KERN_SUCCESS || got < sizeof(w)) {
        return false;
    }
    return (w[0] == CORE_ARM64_SVC_80 && w[1] == CORE_ARM64_RET);
}

static uintptr_t extract_store_val_x(const arm_thread_state64_t *st, uint32_t insn) {
    uint32_t rt = 31;
    if ((insn & 0xffc00000U) == 0xf9000000U || /* STR Xn, [Xm, #imm] */
        (insn & 0xffe00c00U) == 0xf8000000U || /* STUR Xn, [Xm, #simm] / pre/post */
        (insn & 0xffe00c00U) == 0xf8200800U || /* STR Xn, [Xm, Xo] */
        (insn & 0xfe400000U) == 0xa8000000U) { /* STP Xt, Xt2, [...] */
        rt = insn & 0x1fU;
    }
    if (rt < 29U) return (uintptr_t)core_strip_u64(st->__x[rt]);
    if (rt == 29U) return (uintptr_t)core_strip_u64((uint64_t)arm_thread_state64_get_fp(*st));
    if (rt == 30U) return (uintptr_t)core_strip_u64((uint64_t)arm_thread_state64_get_lr(*st));
    return 0;
}

static void hw_set_pc(arm_thread_state64_t *ts, uintptr_t pc) {
#if __has_feature(ptrauth_calls) && defined(__LP64__)
    if (pc && !(ts->__opaque_flags & __DARWIN_ARM_THREAD_STATE64_FLAGS_NO_PTRAUTH)) {
        ptrauth_extra_data_t disc = ptrauth_string_discriminator("pc");
        uint32_t user_bits = ts->__opaque_flags & __DARWIN_ARM_THREAD_STATE64_USER_DIVERSIFIER_MASK;
        if (user_bits) {
            disc = ptrauth_blend_discriminator((void *)(unsigned long)user_bits, disc);
        }
        ts->__opaque_pc = ptrauth_sign_unauthenticated((void *)pc, ptrauth_key_process_independent_code, disc);
    } else {
        ts->__opaque_pc = (void *)pc;
    }
    ts->__opaque_flags &= ~__DARWIN_ARM_THREAD_STATE64_FLAGS_KERNEL_SIGNED_PC;
#else
    ts->__pc = (uint64_t)pc;
#endif
}

static void hw_fill_debug_state(arm_debug_state64_t *dbg, size_t *out_cnt,
                                bool include_watchpoints) {
    memset(dbg, 0, sizeof(*dbg));
    size_t cnt = atomic_load_explicit(&g_hw_bp_count, memory_order_acquire);
    if (cnt > CORE_MAX_HW_BPS) cnt = CORE_MAX_HW_BPS;
    for (size_t k = 0; k < cnt; k++) {
        dbg->__bvr[k] = (uint64_t)g_hw_bps[k].addr;
        dbg->__bcr[k] = CORE_HW_DBG_BCR;
    }
    if (include_watchpoints) {
        size_t widx = 0;
        uintptr_t ws = atomic_load_explicit(&g_indirect_watch_slot, memory_order_acquire);
        if (ws != 0) {
            dbg->__wvr[widx] = (uint64_t)ws;
            dbg->__wcr[widx] = CORE_HW_DBG_WCR;
            widx++;
        }
        size_t wcnt = atomic_load_explicit(&g_integ_win_count, memory_order_acquire);
        if (wcnt > CORE_INTEG_MAX_WATCH_WINDOWS) wcnt = CORE_INTEG_MAX_WATCH_WINDOWS;
        for (size_t k = 0; k < wcnt && widx < CORE_INTEG_MAX_WATCH_WINDOWS; k++) {
            dbg->__wvr[widx] = (uint64_t)g_integ_windows[k].base;
            dbg->__wcr[widx] = CORE_HW_DBG_WCR | ((uint64_t)g_integ_windows[k].mask_bits << 24);
            widx++;
        }
    }
    if (out_cnt) *out_cnt = cnt;
}

static void hw_clear_self_debug_state(void) {
    arm_debug_state64_t zero;
    memset(&zero, 0, sizeof(zero));
    (void)thread_set_state(mach_thread_self(), ARM_DEBUG_STATE64,
                           (thread_state_t)&zero, ARM_DEBUG_STATE64_COUNT);
}

static void hw_arm_all_threads(bool log_first) {
    size_t cnt = atomic_load_explicit(&g_hw_bp_count, memory_order_acquire);
    uintptr_t ws = atomic_load_explicit(&g_indirect_watch_slot, memory_order_acquire);
    size_t wcnt = atomic_load_explicit(&g_integ_win_count, memory_order_acquire);
    if (cnt == 0 && ws == 0 && wcnt == 0) return;

    thread_act_array_t list = NULL;
    mach_msg_type_number_t n = 0;
    if (task_threads(mach_task_self(), &list, &n) != KERN_SUCCESS || !list) return;

    arm_debug_state64_t dbg;
    hw_fill_debug_state(&dbg, &cnt, true);

    kern_return_t tsk_kr = task_set_state(mach_task_self(), ARM_DEBUG_STATE64,
                                          (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
    if (tsk_kr != KERN_SUCCESS && cnt > 4) {
        arm_debug_state64_t dbg4 = dbg;
        for (size_t k = 4; k < cnt; k++) {
            dbg4.__bvr[k] = 0;
            dbg4.__bcr[k] = 0;
        }
        tsk_kr = task_set_state(mach_task_self(), ARM_DEBUG_STATE64,
                                (thread_state_t)&dbg4, ARM_DEBUG_STATE64_COUNT);
    }
    int ok = 0;
    uint64_t rb_bvr0 = 0, rb_bcr0 = 0;
    size_t armed_slots = cnt;
    mach_port_t rmth = atomic_load_explicit(&g_hw_recv_mth, memory_order_acquire);
    mach_port_t wmth = atomic_load_explicit(&g_hw_watch_mth, memory_order_acquire);
    for (mach_msg_type_number_t i = 0; i < n; i++) {
        if (list[i] == rmth || list[i] == wmth) {
            mach_port_deallocate(mach_task_self(), list[i]);
            continue;
        }
        kern_return_t sk = thread_set_state(list[i], ARM_DEBUG_STATE64,
                                            (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
        if (sk != KERN_SUCCESS && armed_slots > 4) {
            for (size_t k = 4; k < armed_slots; k++) {
                dbg.__bvr[k] = 0;
                dbg.__bcr[k] = 0;
            }
            armed_slots = 4;
            sk = thread_set_state(list[i], ARM_DEBUG_STATE64,
                                  (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
        }
        if (sk == KERN_SUCCESS) ok++;
        if (log_first && i == 0) {
            arm_debug_state64_t rb;
            mach_msg_type_number_t rbc = ARM_DEBUG_STATE64_COUNT;
            memset(&rb, 0, sizeof(rb));
            if (thread_get_state(list[i], ARM_DEBUG_STATE64, (thread_state_t)&rb, &rbc) == KERN_SUCCESS) {
                rb_bvr0 = rb.__bvr[0];
                rb_bcr0 = rb.__bcr[0];
            }
        }
        mach_port_deallocate(mach_task_self(), list[i]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)list, n * sizeof(thread_t));
    if (log_first) {
        svc_logf("HW_ARM ok=%d/%u slots=%zu tsk_kr=%d bvr0=%#llx bcr0=%#llx",
                 ok, (unsigned)n, armed_slots, (int)tsk_kr,
                 (unsigned long long)rb_bvr0, (unsigned long long)rb_bcr0);
        svc_logf("HW_WVR wvr0=%#llx wcr0=%#llx ws=%#llx",
                 (unsigned long long)dbg.__wvr[0], (unsigned long long)dbg.__wcr[0],
                 (unsigned long long)ws);
    }
}

static void *hw_watch_thread(void *arg) {
    (void)arg;
    atomic_store_explicit(&g_hw_watch_mth, pthread_mach_thread_np(pthread_self()), memory_order_release);
    hw_clear_self_debug_state();
    mach_port_t port = atomic_load_explicit(&g_hw_exc_port, memory_order_acquire);
    if (port == MACH_PORT_NULL) return NULL;

    for (unsigned ms = 0; ms <= 60000u; ms += 5u) {
        exception_mask_t m = 0;
        mach_port_t p = MACH_PORT_NULL;
        exception_behavior_t b = 0;
        thread_state_flavor_t f = 0;
        mach_msg_type_number_t cnt = 1;
        if (task_get_exception_ports(mach_task_self(), hw_task_exc_mask(),
                                     &m, &cnt, &p, &b, &f) == KERN_SUCCESS &&
            p != port) {
            kern_return_t rkr = task_set_exception_ports(
                mach_task_self(), hw_task_exc_mask(),
                port, EXCEPTION_STATE_IDENTITY, ARM_THREAD_STATE64);
            svc_logf("HW_EXCREARM ms=%u prev=%#x kr=%d", ms, (unsigned)p, (int)rkr);
            core_next_flush_diag_now();
        }
        if (!atomic_load_explicit(&g_hw_stepping, memory_order_acquire)) {
            uintptr_t ps = atomic_load_explicit(&g_indirect_slot, memory_order_acquire);
            if (ps != 0) {
                uint64_t cur_val = 0;
                vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), (vm_address_t)ps,
                                      sizeof(cur_val), (vm_address_t)&cur_val, &got) == KERN_SUCCESS &&
                    got == sizeof(cur_val)) {
                    uintptr_t cand = (uintptr_t)core_strip_u64(cur_val);
                    if (cand != 0 && insn_is_svc_ret(cand) && hw_add_site(cand, CORE_HW_KIND_SVC)) {
                        svc_logf("IND_SLOT_POLL ms=%u new=%#llx", ms, (unsigned long long)cand);
                        core_next_flush_diag_now();
                    }
                }
            }
            hw_arm_all_threads(false);
        }
        struct timespec iv = { 0, 5L * 1000L * 1000L };
        nanosleep(&iv, NULL);
    }
    return NULL;
}

static kern_return_t hw_handle_exc(exception_type_t type, mach_port_t thread,
                                   const integer_t *code, mach_msg_type_number_t code_cnt,
                                   int flavor, thread_state_t old_st,
                                   mach_msg_type_number_t old_cnt,
                                   thread_state_t new_st,
                                   mach_msg_type_number_t *new_cnt) {
    mach_msg_type_number_t cap = *new_cnt;
    if (old_cnt > cap) old_cnt = cap;
    memcpy(new_st, old_st, (size_t)old_cnt * sizeof(natural_t));
    *new_cnt = old_cnt;

    if (type != EXC_BREAKPOINT) {
        *new_cnt = 0;
        return KERN_FAILURE;
    }

    size_t cnt = atomic_load_explicit(&g_hw_bp_count, memory_order_acquire);
    uintptr_t ws = atomic_load_explicit(&g_indirect_watch_slot, memory_order_acquire);
    size_t wcnt = atomic_load_explicit(&g_integ_win_count, memory_order_acquire);
    if (type == EXC_BREAKPOINT && flavor == ARM_THREAD_STATE64 &&
        old_cnt >= ARM_THREAD_STATE64_COUNT && (cnt > 0 || ws != 0 || wcnt > 0)) {
        if (cnt > CORE_MAX_HW_BPS) cnt = CORE_MAX_HW_BPS;
        arm_thread_state64_t *st = (arm_thread_state64_t *)new_st;
        uintptr_t pc = (uintptr_t)core_strip_u64((uint64_t)arm_thread_state64_get_pc(*st));
        size_t hit_idx = SIZE_MAX;
        for (size_t k = 0; k < cnt; k++) {
            if (pc == g_hw_bps[k].addr) {
                hit_idx = k;
                break;
            }
        }
        bool is_da_trap = (code && code_cnt >= 1 && (uint32_t)code[0] == 0x102U);
        if (hit_idx == SIZE_MAX && !is_da_trap && hw_is_retired_site(pc)) {
            if (thread != MACH_PORT_NULL) {
                hw_arm_single_thread(thread);
            }
            return KERN_SUCCESS;
        }
        if (hit_idx != SIZE_MAX) {
            int kind = g_hw_bps[hit_idx].kind;
            if (kind == CORE_HW_KIND_THUNK) {
                static _Atomic int s_hit_log = 0;
                if (atomic_fetch_add(&s_hit_log, 1) < 8) {
                    svc_logf("THUNK_EXC pc=%#llx x3=%#llx",
                             (unsigned long long)pc, (unsigned long long)st->__x[3]);
                    core_next_flush_diag_now();
                }
                if ((uint32_t)st->__x[3] == SYS___mac_syscall &&
                    st->__x[0] >= 0x100000000ULL && (int)st->__x[1] == 2 &&
                    st->__x[2] >= 0x100000000ULL) {
                    const char *policy = NULL;
                    const uint64_t *blk = (const uint64_t *)(uintptr_t)st->__x[2];
                    const char *op = NULL, *path = NULL;
                    if (blk[2] >= 0x100000000ULL && blk[4] >= 0x100000000ULL &&
                        safe_cstr_nonempty(st->__x[0], &policy) && strcmp(policy, "Sandbox") == 0 &&
                        safe_cstr_nonempty(blk[2], &op) && strncmp(op, "file-", 5) == 0 &&
                        safe_cstr_nonempty(blk[4], &path) && core_path_is_restricted(path)) {
                        if (blk[0] >= 0x100000000ULL) {
                            *(volatile uint32_t *)(uintptr_t)blk[0] = (uint32_t)ENOENT;
                        }
                        st->__x[0] = 0;
                        st->__x[8] = 0;
                        hw_set_pc(st, (uintptr_t)arm_thread_state64_get_lr(*st));
                        svc_logf("THUNK_HWFORGE_DENY %s", path);
                        core_next_flush_diag_now();
                        return KERN_SUCCESS;
                    }
                }
            } else if (kind == CORE_HW_KIND_SVC) {
                /* Keep indirect __DATA syscall slot intact (pointing to `svc #0x80; ret`)
                 * so integrity checks over the slot's target instructions pass natively. */
                core_svc_frame_t frame;
                memset(&frame, 0, sizeof(frame));
                frame.sysno = (int64_t)(int32_t)st->__x[16];
                for (int j = 0; j < 8; j++) frame.x[j] = st->__x[j];
                frame.lr = (uint64_t)arm_thread_state64_get_lr(*st);
                frame.site = (uint64_t)pc;
                frame.pad = (uint64_t)arm_thread_state64_get_fp(*st);
                int handled = core_svc_dispatch(&frame);
                if (handled ||
                    (frame.sysno >= 0 &&
                     ((int)frame.sysno == 153 || (int)frame.sysno == 199 || (int)frame.sysno == 6 || (int)frame.sysno == 5 || (int)frame.sysno == 398 ||
                      (int)frame.sysno == 33 || (int)frame.sysno == 58 || (int)frame.sysno == 202 || (int)frame.sysno == 336 ||
                      (int)frame.sysno == 338 || (int)frame.sysno == 339 || (int)frame.sysno == 340 || (int)frame.sysno == 344 ||
                      (int)frame.sysno == 345 || (int)frame.sysno == 346 || (int)frame.sysno == 347 ||
                      (int)frame.sysno == 463 || (int)frame.sysno == 464 || (int)frame.sysno == 466 || (int)frame.sysno == 469 || (int)frame.sysno == 473 ||
                      (int)frame.sysno == 20 || (int)frame.sysno == 39 || (int)frame.sysno == 24 || (int)frame.sysno == 47 || (int)frame.sysno == 116 ||
                      (int)frame.sysno == 197 || (int)frame.sysno == 73 || (int)frame.sysno == 74 || (int)frame.sysno == 294))) {
                    if (atomic_load_explicit(&g_adv_active, memory_order_acquire) && hit_idx < CORE_MAX_HW_BPS &&
                        frame.sysno != SYS_sysctl) {
                        size_t cur = atomic_load_explicit(&g_adv_cursor, memory_order_acquire);
                        if (cur < g_adv_total) {
                            size_t next_i = atomic_fetch_add_explicit(&g_adv_cursor, 1U, memory_order_acq_rel);
                            if (next_i < g_adv_total) {
                                uintptr_t nsite = g_adv_sites[next_i];
                                hw_record_retired(pc);
                                g_hw_bps[hit_idx].addr = nsite;
                                arm_debug_state64_t adbg;
                                mach_msg_type_number_t adc = ARM_DEBUG_STATE64_COUNT;
                                memset(&adbg, 0, sizeof(adbg));
                                if (thread != MACH_PORT_NULL &&
                                    thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&adbg, &adc) == KERN_SUCCESS) {
                                    adbg.__bvr[hit_idx] = (uint64_t)nsite;
                                    adbg.__bcr[hit_idx] = CORE_HW_DBG_BCR;
                                    (void)thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&adbg, ARM_DEBUG_STATE64_COUNT);
                                }
                                hw_arm_all_threads(false);
                                svc_logf("ADV_SLOT slot=%zu sys=%d old=%#llx next=%#llx (%zu/%zu)",
                                         hit_idx, (int)frame.sysno,
                                         (unsigned long long)(g_adv_base ? pc - g_adv_base : pc),
                                         (unsigned long long)(g_adv_base ? nsite - g_adv_base : nsite),
                                         next_i + 1U, g_adv_total);
                            }
                        }
                    }
                }
                if (handled) {
                    st->__x[0] = frame.x[0];
                    if (frame.sysno >= 0) {
                        st->__cpsr = (st->__cpsr & ~(1U << 29)) | ((uint32_t)(frame.out_carry & 1U) << 29);
                    }
                    hw_set_pc(st, pc + 4);
                    return KERN_SUCCESS;
                }
                /* Fast in-handler passthrough for non-blocking `svc #0x80` / `svc #0` traps:
                 * avoids disarm/step/rearm overhead on high-volume BSD calls, VM traps, and kernel MIG RPCs. */
                {
                    int sn = (int)frame.sysno;
                    int eff_sn = (sn == 0 && frame.x[0] > 0 && frame.x[0] < 600) ? (int)frame.x[0] : sn;
                    bool fast_bsd = (eff_sn == 153 || eff_sn == 199 || eff_sn == 6 || eff_sn == 5 || eff_sn == 398 ||
                                     eff_sn == 33 || eff_sn == 58 || eff_sn == 188 || eff_sn == 190 || eff_sn == 202 || eff_sn == 336 ||
                                     eff_sn == 338 || eff_sn == 339 || eff_sn == 340 || eff_sn == 344 ||
                                     eff_sn == 345 || eff_sn == 346 || eff_sn == 347 ||
                                     eff_sn == 463 || eff_sn == 464 || eff_sn == 466 || eff_sn == 469 || eff_sn == 473 ||
                                     eff_sn == 20 || eff_sn == 39 || eff_sn == 24 || eff_sn == 47 || eff_sn == 116 ||
                                     eff_sn == 197 || eff_sn == 73 || eff_sn == 74 || eff_sn == 294 ||
                                     (sn < 0 && *(const uint32_t *)(pc + 4) == CORE_ARM64_RET &&
                                      (sn == -10 || sn == -12 || sn == -14 || sn == -15)));
                    bool fast_mig = false;
                    if (sn == -47 && st->__x[0] >= 0x100000000ULL &&
                        *(const uint32_t *)(pc + 4) == CORE_ARM64_RET) {
                        int32_t mid = (int32_t)(st->__x[4] >> 32);
                        if (mid == 4808 || mid == 4801 || mid == 4806 || mid == 3402 || mid == 3404) {
                            if (mid == 4808 && atomic_load_explicit(&g_slot_img_mh, memory_order_acquire) != 0) {
                                static _Atomic int s_ds_sync = 0;
                                if (atomic_fetch_add(&s_ds_sync, 1) < 4) {
                                    (void)core_hooks_rebind_data_stubs();
                                }
                            }
                            fast_mig = true;
                        }
                    }
                    if (fast_bsd || fast_mig) {
                        uint64_t args[8];
                        for (int j = 0; j < 8; j++) args[j] = st->__x[j];
                        uint32_t carry = 0;
                        long rv = core_raw_syscall8((uint64_t)(int64_t)sn, args, &carry);
                        st->__x[0] = (uint64_t)rv;
                        if (sn >= 0) {
                            st->__cpsr = (st->__cpsr & ~(1U << 29)) | ((carry & 1U) << 29);
                        }
                        hw_set_pc(st, pc + 4);
                        return KERN_SUCCESS;
                    }
                }
            } else if (kind == CORE_HW_KIND_EXC_GUARD) {
                mach_port_t excp = atomic_load_explicit(&g_hw_exc_port, memory_order_acquire);
                if ((mach_port_t)st->__x[0] == mach_task_self() &&
                    (st->__x[1] & (uint64_t)EXC_MASK_BREAKPOINT) != 0 &&
                    (mach_port_t)st->__x[2] != excp) {
                    uint64_t orig_mask = st->__x[1];
                    uint64_t filtered = orig_mask & ~(uint64_t)EXC_MASK_BREAKPOINT;
                    svc_logf("HW_EXCGUARD pc=%#llx lr=%#llx mask=%#llx->%#llx",
                             (unsigned long long)pc,
                             (unsigned long long)arm_thread_state64_get_lr(*st),
                             (unsigned long long)orig_mask, (unsigned long long)filtered);
                    if (filtered == 0) {
                        uintptr_t tswep_va = atomic_load_explicit(&g_tswep_addr, memory_order_acquire);
                        if (tswep_va != 0 && pc == tswep_va && st->__x[6] >= 0x100000000ULL) {
                            *(volatile uint32_t *)(uintptr_t)st->__x[6] = 0;
                        }
                        st->__x[0] = (uint64_t)KERN_SUCCESS;
                        hw_set_pc(st, (uintptr_t)arm_thread_state64_get_lr(*st));
                        return KERN_SUCCESS;
                    }
                    st->__x[1] = filtered;
                }
            } else if (kind == CORE_HW_KIND_LOG) {
                uint64_t lr = (uint64_t)arm_thread_state64_get_lr(*st);
                uintptr_t base = g_adv_base;
                uint64_t pc_r = (base && pc > base) ? (uint64_t)(pc - base) : (uint64_t)pc;
                uint64_t lr_r = (base && lr > base) ? (uint64_t)(lr - base) : lr;
                svc_logf("LOG_BP pc=%#llx lr=%#llx x0=%#llx x1=%#llx x8=%#llx",
                         (unsigned long long)pc_r, (unsigned long long)lr_r,
                         (unsigned long long)st->__x[0],
                         (unsigned long long)st->__x[1],
                         (unsigned long long)st->__x[8]);
                core_next_flush_diag_now();
            }
            /* Step past this non-forged site by disarming slot hit_idx briefly. */
            arm_debug_state64_t dbg;
            mach_msg_type_number_t dc = ARM_DEBUG_STATE64_COUNT;
            memset(&dbg, 0, sizeof(dbg));
            if (thread != MACH_PORT_NULL &&
                thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&dbg, &dc) == KERN_SUCCESS) {
                dbg.__bcr[hit_idx] = 0;
                (void)thread_set_state(thread, ARM_DEBUG_STATE64,
                                       (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
                g_hw_rearm_slot = hit_idx;
                g_hw_rearm_thread = thread;
                g_hw_need_rearm = true;
                atomic_store_explicit(&g_hw_stepping, true, memory_order_release);
            }
            return KERN_SUCCESS;
        }
        if (ws != 0 || wcnt > 0) {
            uint32_t insn = *(const uint32_t *)pc;
            bool is_brk = ((insn & 0xffe0001fU) == 0xd4200000U);
            bool da_trap = (code && code_cnt >= 1 && (uint32_t)code[0] == 0x102U);
            if (!is_brk && da_trap) {
                /* exception_raise_state_identity (2403) truncates code[1] to 32-bit integer_t. */
                uint32_t fa32 = (code_cnt >= 2) ? (uint32_t)code[1] : (uint32_t)ws;
                uint64_t fa = 0;
                bool is_ind_slot = false;
                size_t hit_widx = SIZE_MAX;
                size_t integ_base_widx = 0;

                if (ws != 0) {
                    if (code_cnt < 2 || (fa32 & ~7U) == ((uint32_t)ws & ~7U)) {
                        fa = ((uint64_t)ws & ~0xffffffffULL) | (uint64_t)fa32;
                        is_ind_slot = true;
                        hit_widx = 0;
                    }
                    integ_base_widx = 1;
                }

                if (!is_ind_slot && wcnt > 0) {
                    size_t integ_k = SIZE_MAX;
                    if (core_integrity_match_window32(g_integ_windows, wcnt, fa32, &fa, &integ_k)) {
                        size_t candidate_widx = integ_base_widx + integ_k;
                        if (candidate_widx < CORE_INTEG_MAX_WATCH_WINDOWS) {
                            hit_widx = candidate_widx;
                        }
                    }
                }

                uintptr_t cand = extract_store_val_x(st, insn);

                if (!is_ind_slot && wcnt > 0 && fa != 0) {
                    uint64_t good_val = 0;
                    bool is_integ_slot = false;
                    while (atomic_flag_test_and_set_explicit(&g_integ_hw_lock, memory_order_acquire)) {}
                    is_integ_slot = core_integrity_find_slot(&g_integ_hw_table, (uintptr_t)fa, &good_val);
                    atomic_flag_clear_explicit(&g_integ_hw_lock, memory_order_release);

                    if (is_integ_slot &&
                        cand != (uintptr_t)good_val &&
                        cand != (uintptr_t)core_strip_u64(good_val)) {
                        /* Keep anti-tamper __DATA slot untouched synchronously (skip overwrite). */
                        hw_set_pc(st, pc + 4);
                        return KERN_SUCCESS;
                    }
                }

                if (is_ind_slot) {
                    uint64_t cur = *(const uint64_t *)ws;
                    uintptr_t mh_base = atomic_load_explicit(&g_slot_img_mh, memory_order_acquire);
                    if (!mh_base) mh_base = g_adv_base;
                    uintptr_t pc_rva = (mh_base && pc > mh_base && pc < mh_base + 0x2000000ULL) ? (pc - mh_base) : pc;
                    bool added = (cand != 0 && insn_is_svc_ret(cand) && hw_add_site(cand, CORE_HW_KIND_SVC));
                    svc_logf("IND_SLOT_WR pc=%#llx lr=%#llx insn=%#x cand=%#llx cur=%#llx added=%d",
                             (unsigned long long)pc_rva,
                             (unsigned long long)(mh_base && arm_thread_state64_get_lr(*st) > mh_base ? (uintptr_t)arm_thread_state64_get_lr(*st) - mh_base : (uintptr_t)arm_thread_state64_get_lr(*st)),
                             insn,
                             (unsigned long long)cand, (unsigned long long)cur, added ? 1 : 0);
                    core_next_flush_diag_now();
                    if (added) {
                        hw_arm_all_threads(false);
                    }
                }

                /* Disarm only the matching watchpoint window momentarily to step an allowed write. */
                arm_debug_state64_t dbg;
                size_t ncnt = 0;
                if (hit_widx < CORE_INTEG_MAX_WATCH_WINDOWS) {
                    hw_fill_debug_state(&dbg, &ncnt, true);
                    dbg.__wvr[hit_widx] = 0;
                    dbg.__wcr[hit_widx] = 0;
                } else {
                    hw_fill_debug_state(&dbg, &ncnt, false);
                }
                if (thread != MACH_PORT_NULL &&
                    thread_set_state(thread, ARM_DEBUG_STATE64,
                                     (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT) == KERN_SUCCESS) {
                    g_hw_rearm_slot = SIZE_MAX;
                    g_hw_rearm_pc = pc;
                    g_hw_rearm_thread = thread;
                    g_hw_need_rearm = true;
                    atomic_store_explicit(&g_hw_stepping, true, memory_order_release);
                }
                return KERN_SUCCESS;
            }
        }
    }
    *new_cnt = 0;
    return KERN_FAILURE;
}

static void *hw_exc_recv_thread(void *arg) {
    (void)arg;
    atomic_store_explicit(&g_hw_recv_mth, pthread_mach_thread_np(pthread_self()), memory_order_release);
    hw_clear_self_debug_state();
    static __Request__exception_raise_state_identity_t req;
    static __Reply__exception_raise_state_identity_t rep;
    mach_port_t port = atomic_load_explicit(&g_hw_exc_port, memory_order_acquire);
    if (port == MACH_PORT_NULL) return NULL;
    svc_logf("HW_RECV_UP port=%#x", (unsigned)port);
    core_next_flush_diag_now();

    for (;;) {
        memset(&req, 0, sizeof(req));
        mach_msg_return_t mr = mach_msg(&req.Head, MACH_RCV_MSG, 0, sizeof(req),
                                        port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
        if (mr != MACH_MSG_SUCCESS) {
            struct timespec iv = { 0, 10L * 1000L * 1000L };
            nanosleep(&iv, NULL);
            continue;
        }
        if (req.Head.msgh_id != 2403) {
            svc_logf("HW_RECV_OTHER id=%u", (unsigned)req.Head.msgh_id);
            continue;
        }

        memset(&rep, 0, sizeof(rep));
        mach_msg_type_number_t new_cnt = sizeof(rep.new_state) / sizeof(natural_t);
        g_hw_need_rearm = false;
        g_hw_rearm_thread = MACH_PORT_NULL;
        kern_return_t kr = hw_handle_exc(req.exception, req.thread.name,
                                         req.code, req.codeCnt, req.flavor,
                                         (thread_state_t)req.old_state, req.old_stateCnt,
                                         (thread_state_t)rep.new_state, &new_cnt);

        rep.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
        rep.Head.msgh_remote_port = req.Head.msgh_remote_port;
        rep.Head.msgh_local_port = MACH_PORT_NULL;
        rep.Head.msgh_id = req.Head.msgh_id + 100;
        rep.NDR = NDR_record;
        rep.RetCode = kr;
        if (kr == KERN_SUCCESS) {
            rep.Head.msgh_size = (mach_msg_size_t)(
                offsetof(__Reply__exception_raise_state_identity_t, new_state) +
                (size_t)new_cnt * sizeof(natural_t));
            rep.flavor = req.flavor;
            rep.new_stateCnt = new_cnt;
        } else {
            rep.Head.msgh_size = (mach_msg_size_t)sizeof(mig_reply_error_t);
        }

        (void)mach_msg(&rep.Head, MACH_SEND_MSG, rep.Head.msgh_size, 0,
                       MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);

        if (g_hw_need_rearm && g_hw_rearm_thread != MACH_PORT_NULL) {
            size_t slot = g_hw_rearm_slot;
            uintptr_t site = (slot < CORE_MAX_HW_BPS) ? g_hw_bps[slot].addr : g_hw_rearm_pc;
            for (int i = 0; i < 60; i++) {
                arm_thread_state64_t ts;
                mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
                usleep(15);
                memset(&ts, 0, sizeof(ts));
                if (thread_get_state(g_hw_rearm_thread, ARM_THREAD_STATE64, (thread_state_t)&ts, &sc) != KERN_SUCCESS ||
                    (site != 0 && (uintptr_t)arm_thread_state64_get_pc(ts) != site)) {
                    break;
                }
            }
            if (slot == SIZE_MAX) {
                uintptr_t pws = atomic_load_explicit(&g_indirect_watch_slot, memory_order_acquire);
                if (pws != 0) {
                    uintptr_t post = (uintptr_t)core_strip_u64(*(volatile uint64_t *)pws);
                    if (post != 0 && insn_is_svc_ret(post) && hw_add_site(post, CORE_HW_KIND_SVC)) {
                        svc_logf("IND_SLOT_POST post=%#llx", (unsigned long long)post);
                        core_next_flush_diag_now();
                        hw_arm_all_threads(false);
                    }
                }
                if (atomic_load_explicit(&g_integ_win_count, memory_order_acquire) > 0) {
                    while (atomic_flag_test_and_set_explicit(&g_integ_hw_lock, memory_order_acquire)) {}
                    (void)core_integrity_restore_slots(&g_integ_hw_table);
                    atomic_flag_clear_explicit(&g_integ_hw_lock, memory_order_release);
                }
                hw_arm_single_thread(g_hw_rearm_thread);
            } else if (site != 0) {
                arm_debug_state64_t dbg;
                mach_msg_type_number_t dc = ARM_DEBUG_STATE64_COUNT;
                memset(&dbg, 0, sizeof(dbg));
                if (thread_get_state(g_hw_rearm_thread, ARM_DEBUG_STATE64, (thread_state_t)&dbg, &dc) == KERN_SUCCESS) {
                    dbg.__bvr[slot] = (uint64_t)site;
                    dbg.__bcr[slot] = CORE_HW_DBG_BCR;
                    (void)thread_set_state(g_hw_rearm_thread, ARM_DEBUG_STATE64,
                                           (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
                }
            }
            g_hw_rearm_pc = 0;
            atomic_store_explicit(&g_hw_stepping, false, memory_order_release);
        }
        if (req.msgh_body.msgh_descriptor_count > 0) {
            mach_port_deallocate(mach_task_self(), req.thread.name);
        }
        if (req.msgh_body.msgh_descriptor_count > 1) {
            mach_port_deallocate(mach_task_self(), req.task.name);
        }
    }
    return NULL;
}

static pthread_introspection_hook_t g_prev_introspection_hook = NULL;

static void hw_arm_single_thread(thread_act_t th) {
    size_t cnt = atomic_load_explicit(&g_hw_bp_count, memory_order_acquire);
    uintptr_t ws = atomic_load_explicit(&g_indirect_watch_slot, memory_order_acquire);
    size_t wcnt = atomic_load_explicit(&g_integ_win_count, memory_order_acquire);
    if ((cnt == 0 && ws == 0 && wcnt == 0) || th == MACH_PORT_NULL) return;
    mach_port_t rmth = atomic_load_explicit(&g_hw_recv_mth, memory_order_acquire);
    mach_port_t wmth = atomic_load_explicit(&g_hw_watch_mth, memory_order_acquire);
    if (th == rmth || th == wmth) return;

    arm_debug_state64_t dbg;
    hw_fill_debug_state(&dbg, &cnt, true);
    if (thread_set_state(th, ARM_DEBUG_STATE64, (thread_state_t)&dbg,
                         ARM_DEBUG_STATE64_COUNT) != KERN_SUCCESS && cnt > 4) {
        for (size_t k = 4; k < cnt; k++) {
            dbg.__bvr[k] = 0;
            dbg.__bcr[k] = 0;
        }
        (void)thread_set_state(th, ARM_DEBUG_STATE64, (thread_state_t)&dbg,
                               ARM_DEBUG_STATE64_COUNT);
    }
}

static void hw_pthread_introspection_cb(unsigned int event, pthread_t thread,
                                        void *addr, size_t size) {
    if (g_prev_introspection_hook) {
        g_prev_introspection_hook(event, thread, addr, size);
    }
    if (event == PTHREAD_INTROSPECTION_THREAD_START && thread) {
        mach_port_t mth = pthread_mach_thread_np(thread);
        mach_port_t rmth = atomic_load_explicit(&g_hw_recv_mth, memory_order_acquire);
        mach_port_t wmth = atomic_load_explicit(&g_hw_watch_mth, memory_order_acquire);
        if (mth != MACH_PORT_NULL && mth != rmth && mth != wmth) {
            hw_arm_single_thread(mth);
        }
    }
}

static kern_return_t hw_ensure_started(void) {
    bool exp = false;
    if (!atomic_compare_exchange_strong(&g_hw_started, &exp, true)) return KERN_SUCCESS;

    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) return kr;
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        return kr;
    }
    atomic_store_explicit(&g_hw_exc_port, port, memory_order_release);
    g_prev_introspection_hook = pthread_introspection_hook_install(hw_pthread_introspection_cb);
    kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BREAKPOINT,
                                  port, EXCEPTION_STATE_IDENTITY, ARM_THREAD_STATE64);

    dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    if (q) {
        dispatch_async(q, ^{
            (void)hw_exc_recv_thread(NULL);
        });
        dispatch_async(q, ^{
            (void)hw_watch_thread(NULL);
        });
    } else {
        pthread_attr_t attr;
        if (pthread_attr_init(&attr) == 0) {
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_t th1 = NULL, th2 = NULL;
            if (pthread_create(&th1, &attr, hw_exc_recv_thread, NULL) == 0) {
                atomic_store_explicit(&g_hw_recv_mth, pthread_mach_thread_np(th1), memory_order_release);
            }
            if (pthread_create(&th2, &attr, hw_watch_thread, NULL) == 0) {
                atomic_store_explicit(&g_hw_watch_mth, pthread_mach_thread_np(th2), memory_order_release);
            }
            pthread_attr_destroy(&attr);
        }
    }
    return kr;
}

static atomic_flag s_bp_lock = ATOMIC_FLAG_INIT;

static bool hw_add_site(uintptr_t addr, int kind) {
    while (atomic_flag_test_and_set_explicit(&s_bp_lock, memory_order_acquire)) {}
    size_t cnt = atomic_load_explicit(&g_hw_bp_count, memory_order_relaxed);
    if (cnt > CORE_MAX_HW_BPS) cnt = CORE_MAX_HW_BPS;
    for (size_t i = 0; i < cnt; i++) {
        if (g_hw_bps[i].addr == addr) {
            atomic_flag_clear_explicit(&s_bp_lock, memory_order_release);
            return false;
        }
    }
    if (cnt >= CORE_MAX_HW_BPS) {
        if (kind == CORE_HW_KIND_SVC &&
            (g_hw_bps[cnt - 1].kind == CORE_HW_KIND_LOG ||
             g_hw_bps[cnt - 1].kind == CORE_HW_KIND_EXC_GUARD)) {
            cnt--;
        } else {
            atomic_flag_clear_explicit(&s_bp_lock, memory_order_release);
            return false;
        }
    }
    size_t pos = cnt;
    if (kind == CORE_HW_KIND_SVC) {
        for (size_t i = 0; i < cnt; i++) {
            if (g_hw_bps[i].kind != CORE_HW_KIND_SVC) {
                pos = i;
                break;
            }
        }
        for (size_t i = cnt; i > pos; i--) {
            g_hw_bps[i] = g_hw_bps[i - 1];
        }
    }
    g_hw_bps[pos].addr = addr;
    g_hw_bps[pos].kind = kind;
    atomic_store_explicit(&g_hw_bp_count, cnt + 1, memory_order_release);
    atomic_flag_clear_explicit(&s_bp_lock, memory_order_release);
    return true;
}

void core_svc_arm_integ_watch(const core_integ_watch_slot_t *slots, size_t count) {
    if (!slots || count == 0) return;

    core_integ_watch_window_t wins[CORE_INTEG_MAX_WATCH_WINDOWS];
    while (atomic_flag_test_and_set_explicit(&g_integ_hw_lock, memory_order_acquire)) {}
    size_t n = count < CORE_INTEG_MAX_WATCH_SLOTS ? count : CORE_INTEG_MAX_WATCH_SLOTS;
    memcpy(g_integ_hw_table.slots, slots, n * sizeof(slots[0]));
    g_integ_hw_table.count = n;
    size_t max_win = atomic_load_explicit(&g_indirect_watch_slot, memory_order_acquire) != 0
                         ? (CORE_INTEG_MAX_WATCH_WINDOWS - 1U)
                         : CORE_INTEG_MAX_WATCH_WINDOWS;
    size_t wcnt = core_integrity_compute_watch_windows(&g_integ_hw_table, wins, max_win);
    if (wcnt > 0) {
        memcpy(g_integ_windows, wins, wcnt * sizeof(wins[0]));
    }
    atomic_store_explicit(&g_integ_win_count, wcnt, memory_order_release);
    atomic_flag_clear_explicit(&g_integ_hw_lock, memory_order_release);

    if (wcnt > 0) {
        kern_return_t kr = hw_ensure_started();
        hw_arm_all_threads(true);
        svc_logf("INTEG_HW_WATCH slots=%zu windows=%zu kr=%d", n, wcnt, (int)kr);
    }
}

void core_svc_arm_trap_hw(const void *mh, const char *path) {
    if (!mh || ((const struct mach_header *)mh)->magic != MH_MAGIC_64) return;
    if (core_macho_is_encrypted(mh) ||
        macho_has_section((const struct mach_header_64 *)mh, "__ETC", "__PII")) {
        return;
    }
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    uint64_t text_va = 0, text_sz = 0, code_va = 0, code_sz = 0;
    if (!find_code_section((const struct mach_header_64 *)mh, (intptr_t)img.slide,
                           &text_va, &text_sz, &code_va, &code_sz) ||
        code_sz < 8U) {
        return;
    }
    size_t offs[4] = {0};
    size_t cnt = core_svc_find_trap_svc_sites((const uint8_t *)(uintptr_t)code_va,
                                              (size_t)code_sz, offs, 4U);
    if (cnt == 0) return;

    size_t added = 0;
    for (size_t i = 0; i < cnt; i++) {
        uintptr_t site = (uintptr_t)code_va + offs[i];
        if (hw_add_site(site, CORE_HW_KIND_SVC)) {
            added++;
        }
    }
    if (added > 0) {
        kern_return_t kr = hw_ensure_started();
        hw_arm_all_threads(true);
        svc_logf("TRAP_HW_ARMED count=%zu kr=%d %s", added, (int)kr, path ? path : "?");
        core_next_flush_diag_now();
    }
}

void core_svc_arm_thunk_hwforge(const void *mh, const char *path) {
    if (!mh || !path || !core_path_has_prefix_hash(path, 0x86c8801346472b73ULL, 13)) return;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);

    uintptr_t sites[4] = {0};
    size_t site_count = 0;

    if (img.has_uuid) {
        for (size_t b = 0; b < sizeof(kThunkKnownBuilds) / sizeof(kThunkKnownBuilds[0]); b++) {
            if (memcmp(img.uuid, kThunkKnownBuilds[b].uuid, 16) == 0) {
                for (size_t k = 0; k < kThunkKnownBuilds[b].count && site_count < 4; k++) {
                    uintptr_t cand = (uintptr_t)mh + kThunkKnownBuilds[b].offs[k];
                    uint32_t insn0 = 0, insn1 = 0;
                    memcpy(&insn0, (const void *)cand, 4);
                    memcpy(&insn1, (const void *)(cand + 4), 4);
                    if (insn0 == 0xaa0303f0u && insn1 == CORE_ARM64_SVC_80) {
                        sites[site_count++] = cand;
                    }
                }
                break;
            }
        }
    }
    if (site_count == 0) {
        uint64_t text_va = 0, text_sz = 0, code_va = 0, code_sz = 0;
        if (find_code_section((const struct mach_header_64 *)mh, (intptr_t)img.slide,
                              &text_va, &text_sz, &code_va, &code_sz)) {
            size_t pos = 0;
            while (site_count < 4 && pos + 8 <= (size_t)code_sz) {
                size_t found_off = 0;
                if (!core_svc_find_mov_x16_x3_svc80((const uint8_t *)(uintptr_t)(code_va + pos),
                                                    (size_t)code_sz - pos, &found_off)) {
                    break;
                }
                sites[site_count++] = (uintptr_t)(code_va + pos + found_off);
                pos += found_off + 8;
            }
        }
    }
    if (site_count == 0) {
        svc_logf("THUNK_HWFORGE_NOTFOUND %s", path);
        return;
    }

    for (size_t i = 0; i < site_count; i++) {
        hw_add_site(sites[i], CORE_HW_KIND_THUNK);
    }
    kern_return_t kr = hw_ensure_started();
    hw_arm_all_threads(true);
    svc_logf("THUNK_HWFORGE_ARMED count=%zu first=%p kr=%d", site_count, (const void *)sites[0], (int)kr);
}

static void arm_selfcheck_startup_hw(const void *mh) {
    if (!mh) return;
    core_rebind_image_t simg;
    core_rebind_parse_image(&simg, mh);
    uint64_t tva = 0, tsz = 0, cva = 0, csz = 0;
    if (find_code_section((const struct mach_header_64 *)mh, (intptr_t)simg.slide, &tva, &tsz, &cva, &csz) && tsz > 0) {
        atomic_store_explicit(&g_selfcheck_mh, (uintptr_t)mh, memory_order_release);
        atomic_store_explicit(&g_selfcheck_end, (uintptr_t)(tva + tsz), memory_order_release);
    }
    static const uintptr_t kSelfcheckStartupOffs[] = {
        0x3275f4u, 0x32c7c8u, 0x331600u, 0x336c90u, 0x33bbfcu, 0x761e88u
    };
    const uintptr_t *offs = kSelfcheckStartupOffs;
    size_t n_offs = sizeof(kSelfcheckStartupOffs) / sizeof(kSelfcheckStartupOffs[0]);
    size_t added = 0;
    for (size_t i = 0; i < n_offs; i++) {
        uintptr_t site = (uintptr_t)mh + offs[i];
        uint32_t insn = 0;
        memcpy(&insn, (const void *)site, 4);
        if (insn == CORE_ARM64_SVC_80 || insn == CORE_ARM64_SVC_0) {
            if (hw_add_site(site, CORE_HW_KIND_SVC)) added++;
        }
    }
    if (added > 0) {
        kern_return_t kr = hw_ensure_started();
        hw_arm_all_threads(true);
        svc_logf("PII_HW_ARMED count=%zu kr=%d", added, (int)kr);
    }
}

static void selfcheck_arm_table(uintptr_t mh, const uintptr_t *svc_offs, size_t svc_cnt,
                                const uintptr_t *log_offs, size_t log_cnt,
                                const char *tag, uintptr_t caller_off) {
    while (atomic_flag_test_and_set_explicit(&s_bp_lock, memory_order_acquire)) {}
    size_t n = 0;
    for (size_t i = 0; i < svc_cnt && n < CORE_MAX_HW_BPS; i++) {
        uintptr_t site = mh + svc_offs[i];
        uint32_t insn = 0;
        memcpy(&insn, (const void *)site, 4);
        if (insn == CORE_ARM64_SVC_80 || insn == CORE_ARM64_SVC_0) {
            g_hw_bps[n].addr = site;
            g_hw_bps[n].kind = CORE_HW_KIND_SVC;
            n++;
        }
    }
    for (size_t i = 0; i < log_cnt && n < CORE_MAX_HW_BPS; i++) {
        g_hw_bps[n].addr = mh + log_offs[i];
        g_hw_bps[n].kind = CORE_HW_KIND_LOG;
        n++;
    }
    atomic_store_explicit(&g_hw_bp_count, n, memory_order_release);
    atomic_flag_clear_explicit(&s_bp_lock, memory_order_release);
    if (n > 0) {
        g_adv_base = mh;
        (void)hw_ensure_started();
        hw_arm_all_threads(true);
        svc_logf("%s count=%zu caller_off=%#llx", tag, n, (unsigned long long)caller_off);
        core_next_flush_diag_now();
    }
}

static size_t selfcheck_scan_sysno(uintptr_t mh, uintptr_t start, uintptr_t end,
                                   size_t max_span, int target_sysno,
                                   uintptr_t *out_offs, size_t max_out) {
    if (mh == 0 || end <= start || !out_offs || max_out == 0) return 0;
    size_t span = (size_t)((end - start < max_span) ? (end - start) : max_span);
    const uint8_t *buf = (const uint8_t *)start;
    size_t cnt = 0;
    for (size_t off = 0; off + 4U <= span && cnt < max_out; off += 4U) {
        uint32_t insn = 0;
        memcpy(&insn, buf + off, 4U);
        if (insn == CORE_ARM64_SVC_80) {
            int sn = -1;
            if (core_svc_extract_static_sysno(buf, span, off, &sn) && sn == target_sysno) {
                out_offs[cnt++] = (start + off) - mh;
            }
        }
    }
    return cnt;
}

void core_svc_on_ifaddrs_probe(uintptr_t caller) {
    uintptr_t mh = atomic_load_explicit(&g_selfcheck_mh, memory_order_acquire);
    uintptr_t end = atomic_load_explicit(&g_selfcheck_end, memory_order_acquire);
    uintptr_t c = (uintptr_t)core_strip_u64((uint64_t)caller);
    if (mh == 0 || end <= mh || c < mh || c >= end) return;

    uintptr_t con_offs[16];
    size_t ccnt = selfcheck_scan_sysno(mh, c, end, 0x45000U, SYS_connect, con_offs, 16U);
    if (ccnt == 0) return;
    size_t start_i = (ccnt > CORE_MAX_HW_BPS) ? (ccnt - CORE_MAX_HW_BPS) : 0U;
    selfcheck_arm_table(mh, con_offs + start_i, ccnt - start_i,
                        NULL, 0, "PII_IFCON_ARMED", c - mh);
}

void core_svc_on_freeifaddrs_probe(uintptr_t caller) {
    uintptr_t mh = atomic_load_explicit(&g_selfcheck_mh, memory_order_acquire);
    uintptr_t end = atomic_load_explicit(&g_selfcheck_end, memory_order_acquire);
    uintptr_t c = (uintptr_t)core_strip_u64((uint64_t)caller);
    if (mh == 0 || end <= mh || c < mh || c >= end) return;

    uintptr_t post_offs[CORE_MAX_HW_BPS];
    size_t pcnt = selfcheck_scan_sysno(mh, c, end, 0x48000U, SYS_access, post_offs, 3U);
    if (pcnt < CORE_MAX_HW_BPS) {
        pcnt += selfcheck_scan_sysno(mh, c, end, 0x70000U, SYS_sysctl,
                                     post_offs + pcnt, CORE_MAX_HW_BPS - pcnt);
    }
    static const uintptr_t kSysctlOffs[] = { 0x761e88u, 0x762088u, 0x7621f0u };
    for (size_t i = 0; i < sizeof(kSysctlOffs) / sizeof(kSysctlOffs[0]) && pcnt < CORE_MAX_HW_BPS; i++) {
        bool dup = false;
        for (size_t j = 0; j < pcnt; j++) {
            if (post_offs[j] == kSysctlOffs[i]) { dup = true; break; }
        }
        if (!dup) post_offs[pcnt++] = kSysctlOffs[i];
    }

    selfcheck_arm_table(mh, post_offs, pcnt,
                        NULL, 0U, "PII_FREEIF_ARMED", c - mh);
}

void core_svc_arm_cluster_hw(const void *mh, const char *path) {
    if (!mh || !path || !core_path_has_prefix_hash(path, 0x77ffc2dd27ca5f3dULL, 11)) return;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    uint64_t text_va = 0, text_sz = 0, code_va = 0, code_sz = 0;
    if (!find_code_section((const struct mach_header_64 *)mh, (intptr_t)img.slide,
                           &text_va, &text_sz, &code_va, &code_sz) || code_sz < 8) {
        return;
    }

    g_adv_base = (uintptr_t)mh;
    core_svc_hit_t hits[256];
    size_t n = core_scan_svc_instructions((const uint8_t *)(uintptr_t)code_va,
                                          (size_t)code_sz, hits, 256);

    static const uintptr_t kWaveOffs[] = {
        0x106f68u, 0x9c930u, 0x10216cu, 0x13e0fcu, 0x107584u, 0x1067ecu,
        0x107790u, 0x1086f4u, 0x10173cu, 0xff1ecu,
        0x88778u, 0x8df1cu, 0x8e724u, 0xff3e0u, 0xff600u, 0xffd94u,
        0x9e5d4u, 0x9fa8cu, 0x9ec00u, 0x9fb48u, 0x9f228u, 0x9f0acu, 0x9fd94u, 0x9fe10u,
        0xa1590u, 0xa26c0u, 0xa2544u, 0xa2a30u, 0xa308cu, 0xa2258u, 0xa24ccu, 0xa2f9cu,
        0x9e110u, 0x1012a0u,
        0x9fc64u, 0xa0424u, 0xa0ff0u, 0xa10a4u, 0xa13f4u, 0xa31d0u
    };
    static const uint8_t kClusterUuidAlt[16] = {
        0x4du, 0x44u, 0x3fu, 0xa6u, 0x85u, 0x21u, 0x38u, 0xfau,
        0xa5u, 0xd6u, 0x9bu, 0x6au, 0x10u, 0x63u, 0x57u, 0xabu
    };
    static const uintptr_t kWaveOffsAlt[] = {
        0x1073b4u, 0x9c9bcu, 0x101bdcu, 0x13e770u, 0x107d6cu, 0x1069bcu,
        0x108540u, 0x1087e0u, 0x1018b8u, 0x10136cu,
        0xff448u, 0xff4a0u, 0xff680u, 0xffdb8u
    };

    const uintptr_t *wave_tbl = kWaveOffs;
    size_t wave_cnt = sizeof(kWaveOffs) / sizeof(kWaveOffs[0]);
    if (img.has_uuid && memcmp(img.uuid, kClusterUuidAlt, 16) == 0) {
        wave_tbl = kWaveOffsAlt;
        wave_cnt = sizeof(kWaveOffsAlt) / sizeof(kWaveOffsAlt[0]);
    }

    size_t qcnt = 0;
    for (size_t k = 0; k < wave_cnt && qcnt < 64U; k++) {
        uintptr_t site_va = (uintptr_t)mh + wave_tbl[k];
        if (site_va >= (uintptr_t)code_va && site_va + 4U <= (uintptr_t)(code_va + code_sz)) {
            uint32_t insn = 0;
            memcpy(&insn, (const void *)site_va, sizeof(insn));
            if (insn == CORE_ARM64_SVC_0 || insn == CORE_ARM64_SVC_80) {
                g_adv_sites[qcnt++] = site_va;
            }
        }
    }
    for (size_t idx = n; idx > 0 && qcnt < 64U; idx--) {
        size_t i = idx - 1U;
        uintptr_t site_va = (uintptr_t)(code_va + hits[i].offset);
        bool dup = false;
        for (size_t j = 0; j < qcnt; j++) {
            if (g_adv_sites[j] == site_va) { dup = true; break; }
        }
        if (!dup) g_adv_sites[qcnt++] = site_va;
    }
    g_adv_total = qcnt;
    size_t init_cnt = (qcnt < CORE_MAX_HW_BPS) ? qcnt : CORE_MAX_HW_BPS;
    size_t added = 0;
    for (size_t i = 0; i < init_cnt; i++) {
        if (hw_add_site(g_adv_sites[i], CORE_HW_KIND_SVC)) {
            added++;
        }
    }
    atomic_store_explicit(&g_adv_cursor, init_cnt, memory_order_release);
    atomic_store_explicit(&g_adv_active, (access("/tmp/cn_adv_svc", F_OK) == 0), memory_order_release);

    if (added > 0) {
        svc_logf("CLUSTER_HW_ARMING count=%zu total=%zu", added, qcnt);
        core_next_flush_diag_now();
        kern_return_t kr = hw_ensure_started();
        if (added > 0) hw_arm_all_threads(true);
        svc_logf("CLUSTER_HW_ARMED count=%zu total=%zu kr=%d", added, qcnt, (int)kr);
        core_next_flush_diag_now();
    }
}

void core_svc_arm_indirect_slot_hw(const void *mh, const char *path) {
    if (!mh) return;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    if (mh64->magic != MH_MAGIC_64) return;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);

    uintptr_t found_site = 0;
    uintptr_t fallback_site = 0;
    uintptr_t found_slot = 0;
    uint64_t text_va = 0, text_sz = 0;
    uint64_t data_start = UINT64_MAX, data_end = 0;
    uintptr_t img_end = (uintptr_t)mh;

    const uint8_t *lc = (const uint8_t *)(mh64 + 1);
    for (uint32_t ci = 0; ci < mh64->ncmds; ci++) {
        const struct load_command *cmd = (const struct load_command *)lc;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            uintptr_t seg_start = (uintptr_t)((intptr_t)seg->vmaddr + (intptr_t)img.slide);
            uintptr_t seg_end = seg_start + (uintptr_t)seg->vmsize;
            if (seg->vmsize > 0 && strncmp(seg->segname, "__PAGEZERO", 10) != 0 && seg_end > img_end) {
                img_end = seg_end;
            }
            if (strncmp(seg->segname, "__DATA", 6) == 0 && seg->vmsize >= 8) {
                if ((uint64_t)seg_start < data_start) data_start = (uint64_t)seg_start;
                if ((uint64_t)seg_end > data_end) data_end = (uint64_t)seg_end;
            } else if (strncmp(seg->segname, "__TEXT", 6) == 0) {
                const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                for (uint32_t si = 0; si < seg->nsects; si++) {
                    if (strncmp(sec[si].sectname, "__text", 6) == 0 && sec[si].size >= 12) {
                        text_va = (uint64_t)((intptr_t)sec[si].addr + (intptr_t)img.slide);
                        text_sz = sec[si].size;
                    } else if (sec[si].size >= 8 &&
                               strncmp(sec[si].sectname, "__stubs", 7) != 0 &&
                               strncmp(sec[si].sectname, "__stub_helper", 13) != 0) {
                        bool is_const = (strncmp(sec[si].sectname, "__const", 7) == 0);
                        if ((is_const && found_site == 0) || (!is_const && fallback_site == 0)) {
                            const uint8_t *p = (const uint8_t *)(uintptr_t)((intptr_t)sec[si].addr + (intptr_t)img.slide);
                            size_t sz = (size_t)sec[si].size;
                            for (size_t off = 0; off + 8 <= sz; off += 4) {
                                uint32_t w0 = 0, w1 = 0;
                                memcpy(&w0, p + off, 4);
                                memcpy(&w1, p + off + 4, 4);
                                if (w0 == CORE_ARM64_SVC_80 && w1 == CORE_ARM64_RET) {
                                    if (is_const) {
                                        found_site = (uintptr_t)(p + off);
                                    } else {
                                        fallback_site = (uintptr_t)(p + off);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        if (cmd->cmdsize == 0) break;
        lc += cmd->cmdsize;
    }
    if (found_site == 0) found_site = fallback_site;
    if (found_site != 0 && text_va != 0 && text_sz >= 12) {
        if (data_start == UINT64_MAX) data_start = 0;
        found_slot = core_svc_find_indirect_slot_va((const uint8_t *)(uintptr_t)text_va,
                                                      (size_t)text_sz, text_va,
                                                      data_start, data_end);
    }
    if (found_site != 0 && found_slot != 0) {
        atomic_store_explicit(&g_indirect_slot, found_slot, memory_order_release);
        atomic_store_explicit(&g_indirect_watch_slot, found_slot, memory_order_release);
        atomic_store_explicit(&g_slot_img_end, img_end, memory_order_release);
        atomic_store_explicit(&g_slot_img_mh, (uintptr_t)mh, memory_order_release);
        size_t unpatched = core_svc_unpatch_all();
        if (unpatched > 0) {
            svc_logf("IND_SLOT_UNPATCH count=%zu", unpatched);
        }
        hw_add_site(found_site, CORE_HW_KIND_SVC);
        uintptr_t cur = (uintptr_t)core_strip_u64(*(const uint64_t *)found_slot);
        if (cur != 0 && insn_is_svc_ret(cur)) {
            hw_add_site(cur, CORE_HW_KIND_SVC);
        }
        uintptr_t tsep = (uintptr_t)core_strip_ptr((const void *)task_set_exception_ports);
        uintptr_t tswep = (uintptr_t)core_strip_ptr((const void *)task_swap_exception_ports);
        if (tsep != 0) hw_add_site(tsep, CORE_HW_KIND_EXC_GUARD);
        if (tswep != 0) {
            atomic_store_explicit(&g_tswep_addr, tswep, memory_order_release);
            hw_add_site(tswep, CORE_HW_KIND_EXC_GUARD);
        }
        kern_return_t kr = hw_ensure_started();
        hw_arm_all_threads(true);
        svc_logf("IND_SLOT_HW_ARMED site=%p slot=%p kr=%d path=%s",
                 (const void *)found_site, (const void *)found_slot, (int)kr, path ? path : "?");
    }
}

void core_svc_arm_obf_sandbox_hw(const void *mh, const char *path) {
    if (!mh || core_svc_hw_active() || core_svc_has_indirect_slot_target()) return;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    if (mh64->magic != MH_MAGIC_64) return;

    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    uint64_t text_va = 0, text_sz = 0, code_va = 0, code_sz = 0;
    if (!find_code_section(mh64, (intptr_t)img.slide, &text_va, &text_sz, &code_va, &code_sz) ||
        code_va == 0 || code_sz < 32ULL || code_sz > 0x10000000ULL) {
        return;
    }

    size_t sb_offs[4] = {0};
    size_t rl_offs[2] = {0};
    size_t sb_cnt = 0, rl_cnt = 0;
    core_svc_find_obf_probe_sites((const uint8_t *)(uintptr_t)code_va, (size_t)code_sz,
                                  sb_offs, 4U, &sb_cnt, rl_offs, 2U, &rl_cnt);
    if (sb_cnt == 0 && rl_cnt == 0) return;

    size_t added = 0;
    for (size_t i = 0; i < sb_cnt && i < 2U && added < CORE_MAX_HW_BPS; i++) {
        if (hw_add_site((uintptr_t)(code_va + sb_offs[i]), CORE_HW_KIND_SVC)) {
            added++;
        }
    }
    for (size_t i = 0; i < rl_cnt && added < CORE_MAX_HW_BPS; i++) {
        if (hw_add_site((uintptr_t)(code_va + rl_offs[i]), CORE_HW_KIND_SVC)) {
            added++;
        }
    }
    for (size_t i = 2U; i < sb_cnt && added < CORE_MAX_HW_BPS; i++) {
        if (hw_add_site((uintptr_t)(code_va + sb_offs[i]), CORE_HW_KIND_SVC)) {
            added++;
        }
    }
    if (added > 0) {
        kern_return_t kr = hw_ensure_started();
        hw_arm_all_threads(true);
        svc_logf("OBF_HW_ARMED count=%zu sb=%zu rl=%zu kr=%d path=%s",
                 added, sb_cnt, rl_cnt, (int)kr, path ? path : "?");
    }
}

size_t core_svc_unpatch_all(void) {
    pthread_mutex_lock(&g_svc_patch_lock);
    size_t cnt = g_patched_svc_cnt;
    if (cnt == 0) {
        pthread_mutex_unlock(&g_svc_patch_lock);
        return 0;
    }
    if (g_svc_vmg) core_vm_guard_enter_internal(g_svc_vmg);
    thread_act_t *threads = NULL;
    mach_msg_type_number_t tcnt = 0;
    (void)suspend_peers(&threads, &tcnt);

    size_t restored = 0;
    for (size_t i = 0; i < cnt; i++) {
        uint64_t site = g_patched_svcs[i].site;
        uint32_t orig_insn = g_patched_svcs[i].orig_insn;
        vm_address_t page = (vm_address_t)(site & ~0x3fffULL);
        if (vm_protect(mach_task_self(), page, 0x4000, FALSE,
                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
            *(volatile uint32_t *)(uintptr_t)site = orig_insn;
            sys_icache_invalidate((void *)(uintptr_t)site, sizeof(uint32_t));
            vm_protect(mach_task_self(), page, 0x4000, FALSE,
                       VM_PROT_READ | VM_PROT_EXECUTE);
            restored++;
        }
    }
    g_patched_svc_cnt = 0;

    resume_peers(threads, tcnt);
    if (g_svc_vmg) core_vm_guard_leave_internal(g_svc_vmg);
    pthread_mutex_unlock(&g_svc_patch_lock);
    return restored;
}

bool core_svc_is_indirect_slot_image(const void *mh) {
    if (!mh) return false;
    return (uintptr_t)mh == atomic_load_explicit(&g_slot_img_mh, memory_order_acquire);
}

bool core_svc_has_indirect_slot_target(void) {
    return atomic_load_explicit(&g_slot_img_mh, memory_order_acquire) != 0;
}

bool core_svc_is_indirect_slot_caller(uintptr_t caller) {
    uintptr_t start = atomic_load_explicit(&g_slot_img_mh, memory_order_acquire);
    uintptr_t end = atomic_load_explicit(&g_slot_img_end, memory_order_acquire);
    if (start == 0 || end <= start) return false;
    uintptr_t pc = (uintptr_t)core_strip_u64((uint64_t)caller);
    return pc >= start && pc < end;
}

const void *core_svc_indirect_slot_mh(void) {
    return (const void *)atomic_load_explicit(&g_slot_img_mh, memory_order_acquire);
}

bool core_svc_hw_active(void) {
    return atomic_load_explicit(&g_hw_exc_port, memory_order_acquire) != MACH_PORT_NULL;
}

typedef struct {
    uintptr_t mh;
    uint64_t text_va;
    uint64_t text_end_va;
    uintptr_t noop_ptr;
    core_guard_sink_plan_t plan;
} core_gs_state_t;

static core_gs_state_t g_gs_state;
static atomic_bool g_gs_active = false;
static atomic_uint g_gs_ticks = 0;
static atomic_bool g_gs_logged_hit = false;

static void guard_sink_noop_stub(void) {
}

static uintptr_t gs_noop_ptr(uint32_t target_cpusubtype) {
#if __has_feature(ptrauth_calls)
    void *fn = (void *)&guard_sink_noop_stub;
    if ((target_cpusubtype & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E) {
        return (uintptr_t)ptrauth_strip(fn, ptrauth_key_function_pointer);
    }
    return (uintptr_t)fn;
#else
    (void)target_cpusubtype;
    return (uintptr_t)&guard_sink_noop_stub;
#endif
}

static bool gs_read_safe(uintptr_t addr, void *dst, size_t len) {
    if (addr == 0 || !dst || len == 0) return false;
    vm_size_t out_sz = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)len,
                          (vm_address_t)dst, &out_sz) == KERN_SUCCESS &&
        out_sz == (vm_size_t)len) {
        return true;
    }
    memset(dst, 0, len);
    bool any_ok = false;
    size_t off = 0;
    while (off < len) {
        uintptr_t cur = addr + off;
        size_t page_rem = 0x1000U - (size_t)(cur & 0xfffU);
        size_t chunk = (len - off < page_rem) ? (len - off) : page_rem;
        out_sz = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)cur, (vm_size_t)chunk,
                              (vm_address_t)((uint8_t *)dst + off), &out_sz) == KERN_SUCCESS &&
            out_sz == (vm_size_t)chunk) {
            any_ok = true;
        }
        off += chunk;
    }
    return any_ok;
}

static bool gs_is_writable(uintptr_t addr, size_t sz) {
    if (addr == 0 || sz == 0) return false;
    vm_address_t reg_addr = (vm_address_t)addr;
    vm_size_t reg_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj_name = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &reg_addr, &reg_size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &count, &obj_name);
    if (obj_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), obj_name);
    }
    if (kr != KERN_SUCCESS) return false;
    if (reg_addr > (vm_address_t)addr) return false;
    if ((uint64_t)addr + (uint64_t)sz > (uint64_t)reg_addr + (uint64_t)reg_size) return false;
    return (info.protection & VM_PROT_WRITE) != 0;
}

static bool gs_clamp_u32(uintptr_t addr) {
    uint32_t cur = 0;
    vm_size_t out_sz = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, sizeof(cur),
                          (vm_address_t)&cur, &out_sz) != KERN_SUCCESS ||
        out_sz != sizeof(cur)) {
        return false;
    }
    if (cur == 0x7fffffffU) return false;
    if (!gs_is_writable(addr, sizeof(uint32_t))) return false;
    *(volatile uint32_t *)addr = 0x7fffffffU;
    return true;
}

static void gs_apply_pass(void) {
    if (!atomic_load_explicit(&g_gs_active, memory_order_acquire)) return;
    const core_gs_state_t *st = &g_gs_state;
    size_t clamped = 0;
    bool wrapped = false;

    for (size_t i = 0; i < st->plan.inline_thresh_count; i++) {
        uintptr_t tva = (uintptr_t)(st->text_va + st->plan.inline_thresh_rvas[i]);
        if (gs_clamp_u32(tva)) clamped++;
    }

    for (size_t i = 0; i < st->plan.ptr_slot_count; i++) {
        uintptr_t slot_va = (uintptr_t)(st->text_va + st->plan.ptr_slots[i].slot_rva);
        uint64_t ptr = 0;
        vm_size_t out_sz = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)slot_va, sizeof(ptr),
                              (vm_address_t)&ptr, &out_sz) != KERN_SUCCESS ||
            out_sz != sizeof(ptr)) {
            continue;
        }
        if (ptr < 0x100000000ULL || (ptr & 0x3ULL) != 0) continue;
        if (gs_clamp_u32((uintptr_t)(ptr + (uint64_t)st->plan.ptr_slots[i].thresh_off))) {
            clamped++;
        }
    }

    if (st->plan.c80_slot_rva != 0) {
        uintptr_t slot_va = (uintptr_t)(st->text_va + st->plan.c80_slot_rva);
        uint64_t cur_fn = 0;
        vm_size_t out_sz = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)slot_va, sizeof(cur_fn),
                              (vm_address_t)&cur_fn, &out_sz) == KERN_SUCCESS &&
            out_sz == sizeof(cur_fn)) {
            uint64_t stripped = core_strip_u64(cur_fn);
            if (stripped >= st->text_va && stripped < st->text_end_va &&
                gs_is_writable(slot_va, sizeof(uintptr_t))) {
                *(volatile uintptr_t *)slot_va = st->noop_ptr;
                wrapped = true;
            }
        }
    }

    if ((wrapped || clamped > 0) &&
        !atomic_exchange_explicit(&g_gs_logged_hit, true, memory_order_acq_rel)) {
        svc_logf("GUARD_SINK_HIT wrapped=%d clamped=%zu", wrapped ? 1 : 0, clamped);
    }
}

bool core_svc_arm_guard_sink(const void *mh, const char *path) {
    (void)path;
    if (!mh) return false;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    if (mh64->magic != MH_MAGIC_64) return false;
    if (atomic_load_explicit(&g_gs_active, memory_order_acquire) &&
        g_gs_state.mh == (uintptr_t)mh) {
        return true;
    }

    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);

    uint64_t text_vmaddr = 0, text_va = 0, text_vmsize = 0;
    uint64_t data_lo_rva = UINT64_MAX, data_hi_rva = 0;
    struct {
        uint64_t rva;
        uint64_t size;
    } text_secs[16];
    size_t n_text_secs = 0;

    const uint8_t *lc = (const uint8_t *)(mh64 + 1);
    for (uint32_t ci = 0; ci < mh64->ncmds; ci++) {
        const struct load_command *cmd = (const struct load_command *)lc;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 6) == 0 && seg->vmsize > 0) {
                text_vmaddr = seg->vmaddr;
                text_vmsize = seg->vmsize;
                text_va = (uint64_t)((intptr_t)seg->vmaddr + (intptr_t)img.slide);
                const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                for (uint32_t si = 0; si < seg->nsects && n_text_secs < 16; si++) {
                    if (strncmp(sec[si].sectname, "__text", 6) == 0 &&
                        sec[si].size >= 16 && sec[si].addr >= seg->vmaddr) {
                        text_secs[n_text_secs].rva = sec[si].addr - seg->vmaddr;
                        text_secs[n_text_secs].size = sec[si].size;
                        n_text_secs++;
                    }
                }
            }
        }
        if (cmd->cmdsize == 0) break;
        lc += cmd->cmdsize;
    }
    if (text_va == 0 || text_vmsize == 0 || n_text_secs == 0) return false;

    lc = (const uint8_t *)(mh64 + 1);
    for (uint32_t ci = 0; ci < mh64->ncmds; ci++) {
        const struct load_command *cmd = (const struct load_command *)lc;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if ((strncmp(seg->segname, "__DATA", 6) == 0 ||
                 strncmp(seg->segname, "__AUTH", 6) == 0) &&
                seg->vmsize >= 8 && seg->vmaddr >= text_vmaddr) {
                uint64_t lo = seg->vmaddr - text_vmaddr;
                uint64_t hi = lo + seg->vmsize;
                if (lo < data_lo_rva) data_lo_rva = lo;
                if (hi > data_hi_rva) data_hi_rva = hi;
            }
        }
        if (cmd->cmdsize == 0) break;
        lc += cmd->cmdsize;
    }
    if (data_lo_rva == UINT64_MAX || data_hi_rva <= data_lo_rva) return false;

    enum { GS_STRIDE = 65536U, GS_OVERLAP = 0x400U, GS_BUF_CAP = GS_STRIDE + GS_OVERLAP };
    uint8_t *buf = (uint8_t *)malloc(GS_BUF_CAP);
    if (!buf) return false;

    uint64_t anchor_rva = 0;
    for (size_t s = 0; s < n_text_secs && anchor_rva == 0; s++) {
        uint64_t sec_rva = text_secs[s].rva;
        uint64_t sec_sz = text_secs[s].size;
        for (uint64_t off = 0; off < sec_sz; off += GS_STRIDE) {
            size_t n = (size_t)((sec_sz - off < GS_BUF_CAP) ? (sec_sz - off) : GS_BUF_CAP);
            n &= ~(size_t)3U;
            if (n >= 8 && gs_read_safe((uintptr_t)(text_va + sec_rva + off), buf, n)) {
                if (core_guard_sink_find_anchor((const uint32_t *)buf, n / 4U,
                                                sec_rva + off, &anchor_rva)) {
                    break;
                }
            }
            if (off + n >= sec_sz) break;
        }
    }

    if (anchor_rva < 0x400ULL) {
        free(buf);
        return false;
    }

    core_guard_sink_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    plan.anchor_movk_rva = anchor_rva;
    for (size_t s = 0; s < n_text_secs; s++) {
        uint64_t sec_rva = text_secs[s].rva;
        uint64_t sec_sz = text_secs[s].size;
        for (uint64_t off = 0; off < sec_sz; off += GS_STRIDE) {
            size_t n = (size_t)((sec_sz - off < GS_BUF_CAP) ? (sec_sz - off) : GS_BUF_CAP);
            n &= ~(size_t)3U;
            if (n >= 16 && gs_read_safe((uintptr_t)(text_va + sec_rva + off), buf, n)) {
                core_guard_sink_scan_chunk((const uint32_t *)buf, n / 4U,
                                           sec_rva + off, anchor_rva,
                                           data_lo_rva, data_hi_rva, &plan);
            }
            if (off + n >= sec_sz) break;
        }
    }
    free(buf);

    plan.found = (plan.c80_slot_rva != 0 &&
                  (plan.ptr_slot_count > 0 || plan.inline_thresh_count > 0));
    if (!plan.found) return false;

    if (atomic_exchange_explicit(&g_gs_active, false, memory_order_acq_rel)) {
        /* Re-arming cleanly if ever called on a second image. */
    }
    g_gs_state.mh = (uintptr_t)mh;
    g_gs_state.text_va = text_va;
    g_gs_state.text_end_va = text_va + text_vmsize;
    g_gs_state.noop_ptr = gs_noop_ptr((uint32_t)mh64->cpusubtype);
    g_gs_state.plan = plan;
    atomic_store_explicit(&g_gs_ticks, 0U, memory_order_release);
    atomic_store_explicit(&g_gs_logged_hit, false, memory_order_release);
    atomic_store_explicit(&g_gs_active, true, memory_order_release);

    svc_logf("GUARD_SINK_ARMED anchor=0x%llx sink=0x%llx slot=0x%llx ptrs=%zu inlines=%zu",
             (unsigned long long)plan.anchor_movk_rva,
             (unsigned long long)plan.sink_fn_rva,
             (unsigned long long)plan.c80_slot_rva,
             plan.ptr_slot_count,
             plan.inline_thresh_count);

    gs_apply_pass();

    static dispatch_once_t once_tok;
    static dispatch_source_t gs_timer;
    dispatch_once(&once_tok, ^{
        dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0);
        gs_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
        if (gs_timer) {
            dispatch_source_set_timer(gs_timer, DISPATCH_TIME_NOW,
                                      2ULL * NSEC_PER_MSEC, 0ULL);
            dispatch_source_set_event_handler(gs_timer, ^{
                gs_apply_pass();
                uint32_t t = atomic_fetch_add_explicit(&g_gs_ticks, 1U, memory_order_relaxed) + 1U;
                if (t == 1500U) {
                    dispatch_source_set_timer(gs_timer,
                                              dispatch_time(DISPATCH_TIME_NOW, 50LL * NSEC_PER_MSEC),
                                              50ULL * NSEC_PER_MSEC,
                                              10ULL * NSEC_PER_MSEC);
                }
            });
            dispatch_resume(gs_timer);
        }
    });
    return true;
}
