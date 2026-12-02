#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../../include/core_config.h"
#include "../adapters/purelive_adapter.h"
#include "../hook/pointer_stealth.h"
#include "../hook/slot_redirector.h"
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
static uint64_t g_dsc_svc_gadgets[64];
static size_t g_dsc_svc_gadget_count = 0;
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

static void inspect_loaded_image(const struct mach_header *mh, intptr_t slide) {
    if (!mh || mh->magic != MH_MAGIC_64 || mh == g_self_mh) return;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;

    Dl_info info;
    const char *path = (dladdr(mh, &info) && info.dli_fname) ? info.dli_fname : NULL;
    core_dyld_sync_all_image_infos();
    core_objc_try_late_hooks(path);
    if (!is_app_or_main_image(path, mh)) {
        return;
    }

    uint64_t text_addr = 0, text_size = 0;
    if (find_segment(mh64, slide, "__TEXT", &text_addr, &text_size)) {
        pthread_mutex_lock(&g_state_lock);
        core_vm_guard_add_code_range(&g_vm_guard, text_addr, text_size);
        pthread_mutex_unlock(&g_state_lock);
    }

    if (g_profile.adapter_purelive && core_purelive_match(mh, path) != NULL) {
        size_t n = core_purelive_apply((void *)mh, path, &g_vm_guard);
        g_process_svc_guard = true;
        log_ringf("purelive_applied=%zu path=%s", n, path ? path : "?");
    }

    bool is_oz_sdk = (path && strstr(path, "OZLivenessSDK") != NULL);

    if (!is_oz_sdk && access("/tmp/cn_skip_rebind", F_OK) != 0 &&
        !(path && (strstr(path, "/HceSdk.framework/HceSdk") != NULL ||
                   strstr(path, "/Dynatrace.framework/Dynatrace") != NULL))) {
        core_hooks_bind_image(mh, path);
    }

    core_svc_arm_oz_hwforge(mh, path);
    core_svc_arm_licel_hw(mh, path);

    bool skip_svc = g_process_svc_guard || core_purelive_should_skip_svc(mh, path) ||
                    is_oz_sdk ||
                    (access("/tmp/cn_skip_svc_patch", F_OK) == 0) ||
                    (path && (strstr(path, "EFRSDK") != NULL ||
                              strstr(path, "Prism.framework") != NULL ||
                              strstr(path, "FaceTecSDK") != NULL ||
                              strstr(path, "HceSdk") != NULL ||
                              strstr(path, "TransaktSDK") != NULL ||
                              strstr(path, "MobileProtect") != NULL ||
                              strstr(path, "AdjustSigSdk") != NULL ||
                              strstr(path, "TSHPaySDK") != NULL ||
                              strstr(path, "Akamai") != NULL ||
                              strstr(path, "/Fool.app/") != NULL ||
                              strstr(path, "/ios_runtime") != NULL ||
                              strstr(path, "/TMX") != NULL));
    if (!skip_svc && (g_profile.hook_mainexe_svc || mh->filetype != MH_EXECUTE)) {
        (void)core_svc_patch_image(mh, path);
    }

    if (!is_oz_sdk && g_profile.hook_dsc_slots && g_dsc_svc_gadget_count > 0 &&
        access("/tmp/cn_skip_dsc", F_OK) != 0) {
        (void)core_svc_patch_dsc_slots(mh, path, g_dsc_svc_gadgets, g_dsc_svc_gadget_count);
    }
    core_next_flush_diag_now();
}

size_t core_next_copy_diag(char out_lines[][CORE_DIAG_LINE_MAX], size_t max_out) {
    return core_diag_ring_snapshot(&g_diag_ring, out_lines, max_out);
}

void core_next_flush_diag_now(void) {
    if (access("/tmp/corenext_diag.enable", F_OK) != 0) return;
    const char *home = getenv("HOME");
    if (!home) return;
    char out_path[512];
    snprintf(out_path, sizeof(out_path), "%s/Library/Caches/corenext_diag.log", home);
    FILE *f = fopen(out_path, "w");
    if (!f) return;

    char lines[CORE_DIAG_RING_CAP][CORE_DIAG_LINE_MAX];
    size_t n = core_diag_ring_snapshot(&g_diag_ring, lines, CORE_DIAG_RING_CAP);
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "%s\n", lines[i]);
    }
    fclose(f);
}

static void *diag_flush_thread(void *arg) {
    (void)arg;
    struct timespec ts0 = { .tv_sec = 0, .tv_nsec = 150000000L };
    nanosleep(&ts0, NULL);
    core_objc_try_late_hooks(NULL);
    core_next_flush_diag_now();
    const int delays[] = {1, 2, 3, 4};
    for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        struct timespec ts = { .tv_sec = delays[i], .tv_nsec = 0 };
        nanosleep(&ts, NULL);
        core_objc_try_late_hooks(NULL);
        core_next_flush_diag_now();
    }
    return NULL;
}

__attribute__((constructor))
static void core_next_ctor(void) {
    if (access("/tmp/cn_noop", F_OK) == 0) return;
    g_profile = core_profile_default_stealth();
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

    resolve_dsc_svc_gadget();
    _dyld_register_func_for_add_image(inspect_loaded_image);
    dispatch_async(dispatch_get_main_queue(), ^{
        core_objc_try_late_hooks(NULL);
        core_next_flush_diag_now();
    });
    log_ringf("CoreNext init mode=%d mainexe_svc=%d dsc_slots=%d",
              (int)g_profile.mode, (int)g_profile.hook_mainexe_svc,
              (int)g_profile.hook_dsc_slots);

    if (access("/tmp/corenext_diag.enable", F_OK) == 0) {
        core_next_flush_diag_now();
        pthread_t th;
        if (pthread_create(&th, NULL, diag_flush_thread, NULL) == 0) {
            pthread_detach(th);
        }
    }
}
