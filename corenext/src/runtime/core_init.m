#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../../include/core_config.h"
#include "../adapters/integrity_adapter.h"
#include "../hook/pointer_stealth.h"
#include "../hook/slot_redirector.h"
#include "../policy/crash_guard.h"
#include "../policy/path_norm.h"
#include "../policy/sysctl_tracker.h"
#include "../policy/vm_guard.h"
#include "../svc/svc_engine.h"
#include "core_hooks.h"
#include "core_objc.h"

static core_profile_t g_profile;
static core_vm_guard_t g_vm_guard;
static core_sysctl_tracker_t g_sysctl_tracker;
static core_pointer_stealth_t g_ptr_stealth;
static core_diag_ring_t g_diag_ring;
static pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;
static core_integ_watch_table_t g_integ_watch;
static pthread_mutex_t g_integ_watch_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_dsc_svc_gadgets[64];
static size_t g_dsc_svc_gadget_count = 0;
static _Atomic bool g_ctor_enumerating = false;
static const void *g_self_mh = NULL;
static bool g_process_svc_guard = false;

void core_next_flush_diag_now(void);

static void log_ringf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void log_ringf(const char *fmt, ...) {
    char buf[CORE_DIAG_LINE_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    core_diag_ring_push(&g_diag_ring, buf);
}

static bool is_app_or_main_image(const char *path, const struct mach_header *mh) {
    if (!mh || mh == g_self_mh) return false;
    if (mh->filetype == MH_EXECUTE) return true;
    if (!path) return false;
    return (strstr(path, ".app/") != NULL || strstr(path, ".framework/") != NULL) &&
           strncmp(path, "/System/", 8) != 0;
}

static bool find_segment(const struct mach_header_64 *mh, intptr_t slide,
                         const char *segname, uint64_t *out_addr, uint64_t *out_size) {
    if (!mh || mh->magic != MH_MAGIC_64) return false;
    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc_ptr;
            if (strncmp(sc->segname, segname, 16) == 0) {
                if (out_addr) *out_addr = (uint64_t)((intptr_t)sc->vmaddr + slide);
                if (out_size) *out_size = sc->vmsize;
                return true;
            }
        }
        lc_ptr += lc->cmdsize;
    }
    return false;
}

static void resolve_dsc_svc_gadget(void) {
    void *h = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_NOLOAD);
    if (!h) return;
    void *fn = dlsym(h, "__getpid");
    if (!fn) return;
    Dl_info di;
    const uint8_t *p = (dladdr(fn, &di) && di.dli_fbase)
                           ? (const uint8_t *)di.dli_fbase
                           : (const uint8_t *)((uintptr_t)fn & ~0xfffULL);
    for (size_t off = 0; off + 8 <= 0x4000 && g_dsc_svc_gadget_count < 64; off += 4) {
        uint32_t i0 = 0, i1 = 0;
        memcpy(&i0, p + off, 4);
        memcpy(&i1, p + off + 4, 4);
        if (i0 == CORE_ARM64_SVC_80 && i1 == CORE_ARM64_RET) {
            g_dsc_svc_gadgets[g_dsc_svc_gadget_count++] = (uint64_t)(uintptr_t)(p + off);
        }
    }
    log_ringf("dsc_svc_gadgets=%zu base=%p", g_dsc_svc_gadget_count, (const void *)p);
}

static void ensure_integrity_data_guard_timer(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                     dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0));
        if (!t) return;
        dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC),
                                  40 * NSEC_PER_MSEC, 10 * NSEC_PER_MSEC);
        static size_t s_total_restored = 0;
        dispatch_source_set_event_handler(t, ^{
            pthread_mutex_lock(&g_integ_watch_lock);
            size_t r = core_integrity_restore_slots(&g_integ_watch);
            pthread_mutex_unlock(&g_integ_watch_lock);
            if (r > 0) {
                size_t prev = __atomic_fetch_add(&s_total_restored, r, __ATOMIC_RELAXED);
                if (prev == 0) {
                    log_ringf("integ_data_restored=%zu total_prev=%zu", r, prev);
                }
            }
        });
        dispatch_resume(t);
        /* Keep source alive intentionally for process lifetime (singleton guard). */
        CFRetain((__bridge CFTypeRef)t);
    });
}

static size_t register_integrity_watch_slots(const struct mach_header *mh,
                                             const core_integ_image_desc_t *integ_desc,
                                             bool arm_hw_watch) {
    core_integ_watch_table_t discovered;
    memset(&discovered, 0, sizeof(discovered));
    size_t n = core_integrity_discover_slots(mh, &discovered);

    if (integ_desc && integ_desc->data_patches && integ_desc->data_patch_count > 0 &&
        discovered.count < CORE_INTEG_MAX_WATCH_SLOTS) {
        uintptr_t base = (uintptr_t)mh;
        for (size_t i = 0; i < integ_desc->data_patch_count; i++) {
            uintptr_t slot_va = base + (uintptr_t)integ_desc->data_patches[i].slot_offset;
            uint64_t good = (uint64_t)base + (uint64_t)integ_desc->data_patches[i].good_target_offset;
            bool exists = false;
            for (size_t j = 0; j < discovered.count; j++) {
                if (discovered.slots[j].slot_va == slot_va) {
                    exists = true;
                    break;
                }
            }
            if (!exists && discovered.count < CORE_INTEG_MAX_WATCH_SLOTS) {
                discovered.slots[discovered.count].slot_va = slot_va;
                discovered.slots[discovered.count].init_val = good;
                discovered.count++;
                n++;
            }
        }
    }
    if (discovered.count == 0) return 0;

    size_t added = 0;
    pthread_mutex_lock(&g_integ_watch_lock);
    for (size_t i = 0; i < discovered.count; i++) {
        uintptr_t slot_va = discovered.slots[i].slot_va;
        bool exists = false;
        for (size_t j = 0; j < g_integ_watch.count; j++) {
            if (g_integ_watch.slots[j].slot_va == slot_va) {
                exists = true;
                break;
            }
        }
        if (!exists && g_integ_watch.count < CORE_INTEG_MAX_WATCH_SLOTS) {
            g_integ_watch.slots[g_integ_watch.count++] = discovered.slots[i];
            added++;
        }
    }
    size_t total_integ_slots = g_integ_watch.count;
    core_integ_watch_slot_t watch_snap[CORE_INTEG_MAX_WATCH_SLOTS];
    if (total_integ_slots > 0) {
        memcpy(watch_snap, g_integ_watch.slots, total_integ_slots * sizeof(watch_snap[0]));
    }
    pthread_mutex_unlock(&g_integ_watch_lock);

    if (added > 0 || n > 0) {
        ensure_integrity_data_guard_timer();
    }
    if (arm_hw_watch && total_integ_slots > 0) {
        core_svc_arm_integ_watch(watch_snap, total_integ_slots);
    }
    return added;
}

static void inspect_loaded_image(const struct mach_header *mh, intptr_t slide) {
    if (!mh || mh->magic != MH_MAGIC_64 || mh == g_self_mh) return;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;

    Dl_info info;
    const char *path = (dladdr(mh, &info) && info.dli_fname) ? info.dli_fname : NULL;
    if (core_next_is_tweak_loading() || (path && core_path_is_hidden_image(path))) {
        return;
    }
    bool enumerating = atomic_load_explicit(&g_ctor_enumerating, memory_order_relaxed);
    if (!enumerating) {
        core_dyld_sync_all_image_infos();
        core_objc_try_late_hooks(path);
    }
    if (!is_app_or_main_image(path, mh)) {
        return;
    }
    if (enumerating) {
        core_objc_try_late_hooks(path);
    }

    uint64_t text_addr = 0, text_size = 0;
    if (find_segment(mh64, slide, "__TEXT", &text_addr, &text_size)) {
        pthread_mutex_lock(&g_state_lock);
        core_vm_guard_add_code_range(&g_vm_guard, text_addr, text_size);
        pthread_mutex_unlock(&g_state_lock);
    }

    bool is_thunk_img = (path && core_path_has_prefix_hash(path, 0x86c8801346472b73ULL, 13));
    const core_integ_image_desc_t *integ_desc = core_integrity_match(mh, path);
    size_t dyn_slots = 0;
    if (g_profile.mode >= CORE_MODE_STANDARD) {
        dyn_slots = register_integrity_watch_slots(mh, integ_desc, is_thunk_img && g_profile.hook_hw_bp);
        if (dyn_slots > 0) {
            log_ringf("integ_dynamic_slots=%zu base=%p path=%s", dyn_slots, (const void *)mh, path ? path : "?");
        }
    }
    if (g_profile.adapter_integrity && integ_desc != NULL) {
        size_t n = (integ_desc->patch_count > 0) ? core_integrity_apply((void *)mh, path, &g_vm_guard) : 0;
        g_process_svc_guard = true;
        size_t unpatched = core_svc_unpatch_all();
        log_ringf("integ_applied=%zu unpatched=%zu path=%s", n, unpatched, path ? path : "?");
    }

    bool uncatalogued_integ = (dyn_slots > 0 && !(integ_desc && integ_desc->patch_count > 0));
    if (g_profile.hook_hw_bp) {
        core_svc_arm_thunk_hwforge(mh, path);
        core_svc_arm_cluster_hw(mh, path);
        core_svc_arm_indirect_slot_hw(mh, path);
        if (!is_thunk_img && mh64->filetype == MH_EXECUTE &&
            (uncatalogued_integ || core_macho_is_encrypted(mh))) {
            core_svc_arm_obf_sandbox_hw(mh, path);
        }
    }

    if (!is_thunk_img && g_profile.mode >= CORE_MODE_HARDENED &&
        mh64->filetype == MH_EXECUTE) {
        (void)core_svc_arm_guard_sink(mh, path);
    }

    if (!is_thunk_img && access("/tmp/cn_skip_rebind", F_OK) != 0 &&
        !(path && (core_path_matches_suffix2_hash(path, 0xe72ac26be4ed5200ULL) ||
                   core_path_matches_suffix2_hash(path, 0x06cb891fdf0cdc36ULL)))) {
        core_hooks_bind_image_ex(mh, path, !uncatalogued_integ);
    }

    static const struct { uint64_t hash; size_t len; } kSkipSvcPrefixes[] = {
        { 0xb7eed5ab3ed25514ULL, 6 },
        { 0x190b8ca20ccacde0ULL, 10 },
        { 0xf7ab460fe8e22d0dULL, 6 },
        { 0x5cbcf1041c113821ULL, 11 },
        { 0x357394014eecfd26ULL, 13 },
        { 0x7bbd99d2140029d9ULL, 12 },
        { 0xad0fadcc87de27deULL, 9 },
        { 0x77ffc2dd27ca5f3dULL, 11 },
        { 0x6c9cc019e1c7d1d6ULL, 3 },
    };
    bool path_skip_svc = false;
    if (path) {
        if (core_path_has_component_hash(path, 0xd3b42907c54acf5cULL) ||
            core_path_has_component_hash(path, 0xcdc40c5811c60120ULL) ||
            core_path_has_component_hash(path, 0x24248577a5e80db4ULL) ||
            core_path_has_substr_hash(path, 0x0eb83095cb86986dULL, 6)) {
            path_skip_svc = true;
        } else {
            for (size_t i = 0; i < sizeof(kSkipSvcPrefixes) / sizeof(kSkipSvcPrefixes[0]); i++) {
                if (core_path_has_prefix_hash(path, kSkipSvcPrefixes[i].hash, kSkipSvcPrefixes[i].len)) {
                    path_skip_svc = true;
                    break;
                }
            }
        }
    }

    bool skip_svc = g_process_svc_guard || core_integrity_should_skip_svc(mh, path) ||
                    uncatalogued_integ ||
                    core_svc_has_indirect_slot_target() ||
                    is_thunk_img ||
                    (access("/tmp/cn_skip_svc_patch", F_OK) == 0) ||
                    path_skip_svc;
    if (!skip_svc &&
        (mh->filetype == MH_EXECUTE ? g_profile.hook_mainexe_svc : g_profile.hook_framework_svc)) {
        bool has_trap = false;
        const uint8_t *lc = (const uint8_t *)(mh64 + 1);
        for (uint32_t ci = 0; ci < mh64->ncmds; ci++) {
            const struct load_command *cmd = (const struct load_command *)lc;
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                if (strncmp(seg->segname, "__TEXT", 6) == 0) {
                    const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                    for (uint32_t si = 0; si < seg->nsects; si++) {
                        if (strncmp(sec[si].sectname, "__text", 6) == 0 && sec[si].size >= 8) {
                            const uint8_t *tptr = (const uint8_t *)(uintptr_t)((intptr_t)sec[si].addr + slide);
                            has_trap = core_svc_has_antitamper_trap(tptr, (size_t)sec[si].size);
                            break;
                        }
                    }
                    break;
                }
            }
            if (cmd->cmdsize == 0) break;
            lc += cmd->cmdsize;
        }
        if (has_trap) {
            log_ringf("svc_patch_skip_trap %s", path ? path : "?");
            if (g_profile.hook_hw_bp) {
                core_svc_arm_trap_hw(mh, path);
            }
        } else {
            (void)core_svc_patch_image(mh, path);
        }
    }

    if (!is_thunk_img && g_profile.hook_dsc_slots && g_dsc_svc_gadget_count > 0 &&
        access("/tmp/cn_skip_dsc", F_OK) != 0) {
        (void)core_svc_patch_dsc_slots(mh, path, g_dsc_svc_gadgets, g_dsc_svc_gadget_count);
    }
    if (core_svc_has_indirect_slot_target()) {
        (void)core_hooks_rebind_data_stubs();
    }
    if (!atomic_load_explicit(&g_ctor_enumerating, memory_order_relaxed)) {
        core_next_flush_diag_now();
    }
}

size_t core_next_copy_diag(char out_lines[][CORE_DIAG_LINE_MAX], size_t max_out) {
    return core_diag_ring_snapshot(&g_diag_ring, out_lines, max_out);
}

void core_next_flush_diag_now(void) {
    if (access("/tmp/corenext_diag.enable", F_OK) != 0) return;
    static pthread_mutex_t s_flush_lock = PTHREAD_MUTEX_INITIALIZER;
    const char *home = getenv("HOME");
    if (!home) return;
    pthread_mutex_lock(&s_flush_lock);
    char out_path[512];
    char tmp_path[528];
    const char *sub = (access("/tmp/cn_diag_docs", F_OK) == 0)
                          ? "Documents/corenext_diag.log"
                          : "Library/Caches/corenext_diag.log";
    snprintf(out_path, sizeof(out_path), "%s/%s", home, sub);
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", out_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        pthread_mutex_unlock(&s_flush_lock);
        return;
    }

    char (*lines)[CORE_DIAG_LINE_MAX] = (char (*)[CORE_DIAG_LINE_MAX])calloc(CORE_DIAG_RING_CAP, CORE_DIAG_LINE_MAX);
    if (!lines) {
        close(fd);
        unlink(tmp_path);
        pthread_mutex_unlock(&s_flush_lock);
        return;
    }
    size_t n = core_diag_ring_snapshot(&g_diag_ring, lines, CORE_DIAG_RING_CAP);
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen(lines[i]);
        if (len > 0) (void)write(fd, lines[i], len);
        (void)write(fd, "\n", 1);
    }
    free(lines);
    close(fd);
    (void)rename(tmp_path, out_path);
    pthread_mutex_unlock(&s_flush_lock);
}

static core_guard_tier_t select_initial_tier(int64_t *out_guard_start) {
    core_guard_tier_t tier = CORE_GUARD_TIER_HARDENED;
    int64_t guard_start = 0;

    const char *env_tier = getenv("__CN_TIER");
    if (env_tier) {
        if (strcmp(env_tier, "standard") == 0 || strcmp(env_tier, "1") == 0) {
            tier = CORE_GUARD_TIER_STANDARD;
        } else if (strcmp(env_tier, "hardened") == 0 || strcmp(env_tier, "2") == 0) {
            tier = CORE_GUARD_TIER_HARDENED;
        }
        unsetenv("__CN_TIER");
    }

    const char *env_start = getenv("__CN_GUARD_START");
    if (env_start) {
        guard_start = (int64_t)strtoll(env_start, NULL, 10);
        unsetenv("__CN_GUARD_START");
    }

    const char *env_jb_root = getenv("__CN_JB_ROOT");
    if (env_jb_root && env_jb_root[0] == '/') {
        core_path_set_jb_root(env_jb_root);
        unsetenv("__CN_JB_ROOT");
    }

    if (guard_start <= 0) {
        const char *home = getenv("HOME");
        char guard_path[1024];
        core_guard_state_t st;
        if (home && core_guard_build_path(home, guard_path, sizeof(guard_path)) &&
            core_guard_load_file(guard_path, &st) &&
            st.tier != CORE_GUARD_TIER_OFF && st.start_sec > 0 && st.last_pid == (int32_t)getpid()) {
            guard_start = st.start_sec;
            if (!env_tier) {
                tier = st.tier;
            }
        }
    }

    if (access("/tmp/cn_force_standard", F_OK) == 0) {
        tier = CORE_GUARD_TIER_STANDARD;
    }
    if (out_guard_start) *out_guard_start = guard_start;
    return tier;
}

__attribute__((constructor))
static void core_next_ctor(void) {
    struct timespec ts_start = {0, 0}, ts_end = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts_start);

    if (access("/tmp/cn_noop", F_OK) == 0) return;

    const char *dyld_mode = getenv("__CN_DYLD_MODE");
    char dyld_mode_copy[16] = "unknown";
    if (dyld_mode && dyld_mode[0]) {
        strlcpy(dyld_mode_copy, dyld_mode, sizeof(dyld_mode_copy));
        unsetenv("__CN_DYLD_MODE");
    }

    int64_t guard_start = 0;
    core_guard_tier_t tier = select_initial_tier(&guard_start);
    g_profile = (tier == CORE_GUARD_TIER_STANDARD)
                    ? core_profile_default_standard()
                    : core_profile_default_stealth();

    core_vm_guard_init(&g_vm_guard);
    core_sysctl_tracker_init(&g_sysctl_tracker);
    core_pointer_stealth_init(&g_ptr_stealth);
    core_diag_ring_init(&g_diag_ring);

    Dl_info self_info;
    g_self_mh = dladdr((const void *)core_next_ctor, &self_info) ? self_info.dli_fbase : NULL;
    core_hooks_init(&g_profile, &g_vm_guard, &g_sysctl_tracker, &g_ptr_stealth, &g_diag_ring, g_self_mh);
    core_svc_init(&g_profile, &g_vm_guard, &g_sysctl_tracker, &g_diag_ring, g_self_mh);
    if (access("/tmp/cn_skip_objc", F_OK) != 0) {
        core_objc_install(&g_diag_ring);
    }

    if (g_profile.hook_dsc_slots) {
        resolve_dsc_svc_gadget();
    }
    atomic_store_explicit(&g_ctor_enumerating, true, memory_order_relaxed);
    _dyld_register_func_for_add_image(inspect_loaded_image);
    atomic_store_explicit(&g_ctor_enumerating, false, memory_order_relaxed);
    dispatch_async(dispatch_get_main_queue(), ^{
        core_objc_try_late_hooks(NULL);
        if (core_svc_has_indirect_slot_target()) {
            (void)core_hooks_rebind_data_stubs();
        }
        core_next_flush_diag_now();
    });

    if (guard_start > 0) {
        const char *home_env = getenv("HOME");
        NSString *homeCopy = home_env ? [NSString stringWithUTF8String:home_env] : nil;
        int32_t self_pid = (int32_t)getpid();
        if (homeCopy) {
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW,
                              (int64_t)(CORE_GUARD_ALIVE_SECONDS + 1) * NSEC_PER_SEC),
                dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                    (void)core_guard_mark_alive_file(homeCopy.UTF8String,
                                                     guard_start,
                                                     self_pid,
                                                     (int64_t)time(NULL));
                });
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &ts_end);
    long ctor_ms = (ts_end.tv_sec - ts_start.tv_sec) * 1000L +
                   (ts_end.tv_nsec - ts_start.tv_nsec) / 1000000L;
    log_ringf("CoreNext init tier=%s dyld=%s mode=%d mainexe_svc=%d dsc_slots=%d hw_bp=%d guard_start=%lld ctor_ms=%ld",
              core_guard_tier_name(tier), dyld_mode_copy,
              (int)g_profile.mode, (int)g_profile.hook_mainexe_svc,
              (int)g_profile.hook_dsc_slots, (int)g_profile.hook_hw_bp,
              (long long)guard_start, ctor_ms);

    if (access("/tmp/corenext_diag.enable", F_OK) == 0) {
        core_next_flush_diag_now();
        static const int delays[] = {0, 1, 2, 3, 4};
        dispatch_queue_t dq = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
        if (dq) {
            int64_t cum_ns = 150000000LL;
            for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
                cum_ns += (int64_t)delays[i] * NSEC_PER_SEC;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, cum_ns), dq, ^{
                    core_objc_try_late_hooks(NULL);
                    core_next_flush_diag_now();
                });
            }
        }
    }
}
