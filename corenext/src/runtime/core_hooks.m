#import "core_hooks.h"
#import <Foundation/Foundation.h>

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <mach/vm_region.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

#include "../../include/core_pac.h"
#include "../hook/macho_rebind.h"
#include "../policy/path_norm.h"
#include "../svc/svc_engine.h"
#include "core_objc.h"

#define CORE_P_LTRACED 0x00000800
#define CORE_CS_OPS_STATUS 0
#define CORE_CS_VALID 0x00000001U
#define CORE_CS_DEBUGGED 0x10000000U
#define CORE_PT_DENY_ATTACH 31
#define CORE_JBSERVER_MAGIC 0x444F50414D494E45ULL
#define CORE_BOOTSTRAP_NOT_PRIVILEGED 1100
#define CORE_PROC_PIDTASKALLINFO 2
#define CORE_PROC_PIDTBSDINFO 3
#ifndef HOST_PRIV_PORT
#define HOST_PRIV_PORT 4
#endif
#ifndef TASK_BOOTSTRAP_PORT
#define TASK_BOOTSTRAP_PORT 4
#endif
#ifndef TASK_ACCESS_PORT
#define TASK_ACCESS_PORT 9
#endif
#define CORE_XPC_STOCK_JB_ERR 1
#define CORE_XPC_DEPLATFORM_ERR 154

static core_profile_t g_prof;
static core_vm_guard_t *g_vmg = NULL;
static core_sysctl_tracker_t *g_sct = NULL;
static core_pointer_stealth_t *g_ps = NULL;
static core_diag_ring_t *g_diag = NULL;
static uintptr_t g_self_start = 0;
static uintptr_t g_self_end = 0;
static uintptr_t g_shim_start = 0;
static uintptr_t g_shim_end = 0;
static _Atomic uintptr_t g_tweak_loading_key = 0;
#define CORE_MAX_TWEAK_RANGES 96U
typedef struct {
    uintptr_t start;
    uintptr_t end;
} core_addr_range_t;
static core_addr_range_t g_tweak_ranges[CORE_MAX_TWEAK_RANGES];
static _Atomic size_t g_tweak_range_cnt = 0;
static pthread_mutex_t g_ctl_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uintptr_t g_in_hook_keys[32];

static uintptr_t hook_thread_key(void) {
#if defined(__aarch64__)
    uintptr_t t = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(t));
    t &= ~(uintptr_t)7;
    if (t != 0) return t;
#endif
    return (uintptr_t)__builtin_frame_address(0) & ~(uintptr_t)0x3fffU;
}

static bool hook_is_active(void) {
    uintptr_t key = hook_thread_key();
    for (size_t i = 0; i < 32; i++) {
        if (atomic_load_explicit(&g_in_hook_keys[i], memory_order_relaxed) == key) {
            return true;
        }
    }
    return false;
}

static int hook_enter(void) {
    uintptr_t key = hook_thread_key();
    for (size_t i = 0; i < 32; i++) {
        uintptr_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_in_hook_keys[i], &expected, key,
                memory_order_acquire, memory_order_relaxed)) {
            return (int)i;
        }
    }
    return -1;
}

static void hook_leave(int slot) {
    if (slot >= 0 && slot < 32) {
        atomic_store_explicit(&g_in_hook_keys[slot], 0, memory_order_release);
    }
}

static void raw_errno_set(int err) {
#if defined(__aarch64__)
    uintptr_t t = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(t));
    if ((t & ~(uintptr_t)7) == 0) return;
#endif
    errno = err;
}

extern long core_raw_syscall6(uint64_t sysno, uint64_t a0, uint64_t a1,
                              uint64_t a2, uint64_t a3, uint64_t a4,
                              uint64_t a5, uint32_t *out_carry);

#define CORE_SYS_access    33ULL
#define CORE_SYS_readlink  58ULL
#define CORE_SYS_stat64    338ULL
#define CORE_SYS_lstat64   340ULL

static int raw_access(const char *path, int mode) {
    uint32_t carry = 0;
    long r = core_raw_syscall6(CORE_SYS_access, (uint64_t)(uintptr_t)path, (uint64_t)mode, 0, 0, 0, 0, &carry);
    if (carry) { raw_errno_set((int)r); return -1; }
    return (int)r;
}

static int raw_stat(const char *path, struct stat *st) {
    uint32_t carry = 0;
    long r = core_raw_syscall6(CORE_SYS_stat64, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)st, 0, 0, 0, 0, &carry);
    if (carry) { raw_errno_set((int)r); return -1; }
    return (int)r;
}

static int raw_lstat(const char *path, struct stat *st) {
    uint32_t carry = 0;
    long r = core_raw_syscall6(CORE_SYS_lstat64, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)st, 0, 0, 0, 0, &carry);
    if (carry) { raw_errno_set((int)r); return -1; }
    return (int)r;
}

static ssize_t raw_readlink(const char *path, char *buf, size_t bufsiz) {
    uint32_t carry = 0;
    long r = core_raw_syscall6(CORE_SYS_readlink, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)buf, (uint64_t)bufsiz, 0, 0, 0, &carry);
    if (carry) { raw_errno_set((int)r); return -1; }
    return (ssize_t)r;
}

static long raw_readlink_noerrno(const char *path, char *buf, size_t cap, void *ctx) {
    (void)ctx;
    uint32_t carry = 0;
    long r = core_raw_syscall6(CORE_SYS_readlink, (uint64_t)(uintptr_t)path,
                               (uint64_t)(uintptr_t)buf, (uint64_t)cap, 0, 0, 0, &carry);
    return carry ? -1L : r;
}

/* Original pointers */
static int (*orig_access)(const char *, int);
static int (*orig_stat)(const char *, struct stat *);
static int (*orig_lstat)(const char *, struct stat *);
static int (*orig_open)(const char *, int, ...);
static int (*orig_openat)(int, const char *, int, ...);
static char *(*orig_realpath)(const char *, char *);
static int (*orig_getfsstat)(struct statfs *, int, int);
static int (*orig_getfsstat64)(void *, int, int);
static int (*orig_getmntinfo)(struct statfs **, int);
static int (*orig_getmntinfo64)(struct statfs **, int);
static int (*orig_statfs)(const char *, struct statfs *);
static int (*orig_statfs64)(const char *, void *);
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static kern_return_t (*orig_vm_protect)(vm_map_t, vm_address_t, vm_size_t, boolean_t, vm_prot_t);
extern kern_return_t mach_vm_region(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *,
                                    vm_region_flavor_t, vm_region_info_t,
                                    mach_msg_type_number_t *, mach_port_t *);
extern kern_return_t mach_vm_region_recurse(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *,
                                            natural_t *, vm_region_recurse_info_t,
                                            mach_msg_type_number_t *);
static kern_return_t (*orig_vm_region_64)(vm_map_read_t, vm_address_t *, vm_size_t *,
                                          vm_region_flavor_t, vm_region_info_t,
                                          mach_msg_type_number_t *, mach_port_t *);
static kern_return_t (*orig_vm_region_recurse_64)(vm_map_read_t, vm_address_t *, vm_size_t *,
                                                  natural_t *, vm_region_recurse_info_t,
                                                  mach_msg_type_number_t *);
static kern_return_t (*orig_mach_vm_region)(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *,
                                            vm_region_flavor_t, vm_region_info_t,
                                            mach_msg_type_number_t *, mach_port_t *);
static kern_return_t (*orig_mach_vm_region_recurse)(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *,
                                                    natural_t *, vm_region_recurse_info_t,
                                                    mach_msg_type_number_t *);
static int (*orig_mprotect)(void *, size_t, int);
static void *(*orig_dlsym)(void *, const char *);
static int (*orig_dladdr)(const void *, Dl_info *);
static int (*orig_xpc_pipe_routine)(void *, void *, void **);
static int (*orig_xpc_pipe_routine_with_flags)(void *, void *, void **, uint32_t);
static uint32_t (*orig_dyld_image_count)(void);
static const char *(*orig_dyld_get_image_name)(uint32_t);
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t);
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t);
static void (*orig_dyld_register_func_for_add_image)(void (*)(const struct mach_header *, intptr_t));
static bool (*orig_dyld_has_inserted_or_interposing_libraries)(void);
static void *(*orig_dlopen)(const char *, int);
static char *(*orig_getenv)(const char *);
static pid_t (*orig_fork)(void);
static FILE *(*orig_fopen)(const char *, const char *);
static void *(*orig_opendir)(const char *);
static void *(*orig___opendir2)(const char *, int);
static struct dirent *(*orig_readdir)(DIR *);
static int (*orig_readdir_r)(DIR *, struct dirent *, struct dirent **);
static int (*orig_closedir)(DIR *);
static ssize_t (*orig_readlink)(const char *, char *, size_t);
static int (*orig_UIApplicationMain)(int, char **, void *, void *);
static void (*orig_exit)(int);
static void (*orig__exit)(int);
static void (*orig_abort)(void);
static void (*orig_abort_with_payload)(uint32_t, uint64_t, void *, uint32_t, const char *, uint64_t);
static int (*orig_kill)(pid_t, int);
static int (*orig_pthread_kill)(pthread_t, int);
static int (*orig_ptrace)(int, pid_t, char *, int);
static pid_t (*orig_getppid)(void);
static int (*orig_csops)(pid_t, unsigned int, void *, size_t);
static int (*orig_csops_audittoken)(pid_t, unsigned int, void *, size_t, void *);
static int (*orig_sandbox_check)(pid_t, const char *, int, ...);
static int (*orig_sandbox_check_by_audit_token)(audit_token_t, const char *, int, ...);
static int (*orig_bootstrap_look_up)(mach_port_t, const char *, mach_port_t *);
static int (*orig_bootstrap_look_up2)(mach_port_t, const char *, mach_port_t *, pid_t, uint64_t);
static int (*orig_bootstrap_look_up3)(mach_port_t, const char *, mach_port_t *, pid_t, const void *, uint64_t);
static int (*orig_bootstrap_check_in)(mach_port_t, const char *, mach_port_t *);
static int (*orig_bootstrap_check_in2)(mach_port_t, const char *, mach_port_t *, uint64_t);
static mach_msg_return_t (*orig_mach_msg)(mach_msg_header_t *, mach_msg_option_t, mach_msg_size_t, mach_msg_size_t, mach_port_name_t, mach_msg_timeout_t, mach_port_name_t);
static void *(*orig_xpc_connection_create_mach_service)(const char *, void *, uint64_t);
static void (*orig_xpc_connection_activate)(void *);
static void (*orig_xpc_connection_resume)(void *);
static void (*orig_xpc_connection_cancel)(void *);
static kern_return_t (*orig_task_for_pid)(mach_port_name_t, int, mach_port_name_t *);
static kern_return_t (*orig_host_get_special_port)(host_priv_t, int, int, mach_port_t *);
static kern_return_t (*orig_task_get_special_port)(task_inspect_t, int, mach_port_t *);
static int (*orig_proc_pidinfo)(int, int, uint64_t, void *, int);
static int (*orig_proc_pidpath)(int, void *, uint32_t);
static int (*orig_proc_regionfilename)(int, uint64_t, void *, uint32_t);
static int (*orig_sigaction)(int, const struct sigaction *, struct sigaction *);
static void (*(*orig_signal)(int, void (*)(int)))(int);
static int32_t (*orig_SecCodeCheckValidity)(const void *, uint32_t, const void *);
static int32_t (*orig_SecStaticCodeCheckValidity)(const void *, uint32_t, const void *);
static int32_t (*orig_SecStaticCodeCheckValidityWithErrors)(const void *, uint32_t, const void *, CFErrorRef *);
static int32_t (*orig_SecCodeCopyPath)(const void *, uint32_t, CFURLRef *);
static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *);
static kern_return_t (*orig_task_set_exception_ports)(task_t, exception_mask_t, mach_port_t, exception_behavior_t, thread_state_flavor_t);
static kern_return_t (*orig_task_swap_exception_ports)(task_t, exception_mask_t, mach_port_t, exception_behavior_t, thread_state_flavor_t, exception_mask_array_t, mach_msg_type_number_t *, exception_handler_array_t, exception_behavior_array_t, exception_flavor_array_t);
static int (*orig___mac_syscall)(const char *, int, void *);
static int (*orig_faccessat)(int, const char *, int, int);
static int (*orig_unmount)(const char *, int);
static long (*orig_pathconf)(const char *, int);
static int (*orig_utimes)(const char *, const struct timeval *);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static int (*orig_getifaddrs)(struct ifaddrs **);
static void (*orig_freeifaddrs)(struct ifaddrs *);
static Class (*orig_objc_getClass)(const char *);
static Class (*orig_objc_lookUpClass)(const char *);
static Class (*orig_objc_getMetaClass)(const char *);
static Class (*orig_NSClassFromString)(NSString *);
static IMP (*orig_class_getMethodImplementation)(Class, SEL);
static IMP (*orig_method_getImplementation)(Method);
static void (*orig_os_log_impl)(void *, void *, uint8_t, const char *, uint8_t *, uint32_t);
static bool (*orig_os_log_type_enabled)(void *, uint8_t);
static char g_own_exec_path[1024];
static char g_own_bundle_path[1024];
extern void core_next_flush_diag_now(void);

/* Dynamic XPC dictionary helpers resolved via orig_dlsym to keep link footprint minimal */
static uint64_t (*xpc_dict_get_u64)(void *, const char *);
static void *(*xpc_dict_create)(const char *const *, const void *const *, size_t);
static void (*xpc_dict_set_i64)(void *, const char *, int64_t);
static void (*orig_diag_xpc_set_str)(void *, const char *, const char *);
static char *(*diag_xpc_copy_desc)(void *);
static _Atomic int g_xpc_desc_cnt = 0;

typedef struct {
    void *box;
    void *val;
} core_swift_err_pair_t;

typedef struct {
    const char *data;
    uintptr_t length;
} core_swift_type_name_t;

static core_swift_err_pair_t (*orig_swift_allocError)(void *type, void *wt, void *value, bool isTake);
static core_swift_type_name_t (*diag_swift_getTypeName)(void *type, bool qualified);
static void log_event(const char *tag, const char *detail);

typedef struct {
    void *box;
    void *val;
    char desc[160];
} core_tracked_swift_err_t;
static core_tracked_swift_err_t g_tracked_errs[4];
static _Atomic uint32_t g_tracked_err_idx = 0;

void core_diag_dump_swift_errs(void) {
    if (raw_access("/tmp/cn_trace_api", F_OK) != 0) return;
    for (int i = 0; i < 4; i++) {
        if (!g_tracked_errs[i].box || !g_tracked_errs[i].val) continue;
        uint64_t q0 = 0, q1 = 0;
        memcpy(&q0, g_tracked_errs[i].val, sizeof(q0));
        memcpy(&q1, (const char *)g_tracked_errs[i].val + 8, sizeof(q1));
        char buf[320];
        snprintf(buf, sizeof(buf), "slot=%d %s q0=%#llx q1=%#llx",
                 i, g_tracked_errs[i].desc,
                 (unsigned long long)q0, (unsigned long long)q1);
        log_event("TR_SWIFT_DUMP", buf);
    }
    core_next_flush_diag_now();
}

static core_swift_err_pair_t hook_swift_allocError(void *type, void *wt, void *value, bool isTake) {
    core_swift_err_pair_t res = orig_swift_allocError
        ? orig_swift_allocError(type, wt, value, isTake)
        : (core_swift_err_pair_t){ NULL, NULL };
    if (raw_access("/tmp/cn_trace_api", F_OK) == 0 && orig_dladdr) {
        uintptr_t caller = (uintptr_t)__builtin_return_address(0);
        Dl_info di;
        memset(&di, 0, sizeof(di));
        if (orig_dladdr((const void *)core_strip_u64((uint64_t)caller), &di) &&
            di.dli_fname && di.dli_fbase &&
            (strstr(di.dli_fname, ".app/") != NULL || strstr(di.dli_fname, ".framework/") != NULL)) {
            if (!diag_swift_getTypeName && orig_dlsym) {
                diag_swift_getTypeName = (core_swift_type_name_t (*)(void *, bool))
                    orig_dlsym(RTLD_DEFAULT, "swift_getTypeName");
            }
            core_swift_type_name_t tn = diag_swift_getTypeName
                ? diag_swift_getTypeName(type, true)
                : (core_swift_type_name_t){ "?", 1 };
            const char *bn = strrchr(di.dli_fname, '/');
            bn = bn ? bn + 1 : di.dli_fname;
            uint32_t slot = atomic_fetch_add(&g_tracked_err_idx, 1) & 3U;
            g_tracked_errs[slot].box = res.box;
            g_tracked_errs[slot].val = res.val;
            snprintf(g_tracked_errs[slot].desc, sizeof(g_tracked_errs[slot].desc),
                     "%s +%#lx type=%.*s",
                     bn, (unsigned long)(core_strip_u64((uint64_t)caller) - (uintptr_t)di.dli_fbase),
                     (int)(tn.length < 80 ? tn.length : 80), tn.data ? tn.data : "?");
            log_event("TR_SWIFT_ERR", g_tracked_errs[slot].desc);
            core_next_flush_diag_now();
        }
    }
    return res;
}

static bool is_tweak_loading_thread(void) {
    uintptr_t loading_key = atomic_load_explicit(&g_tweak_loading_key, memory_order_acquire);
    return loading_key != 0 && hook_thread_key() == loading_key;
}

static bool is_caller_external(uintptr_t ra) {
    if (is_tweak_loading_thread()) {
        return false;
    }
    uintptr_t p = core_strip_u64((uint64_t)ra);
    if (g_self_end > g_self_start && p >= g_self_start && p < g_self_end) {
        return false;
    }
    if (g_shim_end > g_shim_start && p >= g_shim_start && p < g_shim_end) {
        return false;
    }
    size_t tcnt = atomic_load_explicit(&g_tweak_range_cnt, memory_order_acquire);
    if (tcnt > CORE_MAX_TWEAK_RANGES) tcnt = CORE_MAX_TWEAK_RANGES;
    for (size_t i = 0; i < tcnt; i++) {
        if (g_tweak_ranges[i].end > g_tweak_ranges[i].start &&
            p >= g_tweak_ranges[i].start && p < g_tweak_ranges[i].end) {
            return false;
        }
    }
    return true;
}

static void log_event(const char *tag, const char *detail) {
    if (!g_diag) return;
    char line[CORE_DIAG_LINE_MAX];
    snprintf(line, sizeof(line), "%s %s", tag, detail ? detail : "");
    core_diag_ring_push(g_diag, line);
}

static uint64_t hk_fnv1a64(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    while (s && *s) {
        h ^= (uint8_t)*s++;
        h *= 0x100000001b3ULL;
    }
    return h;
}

static bool is_restricted_xpc_service(const char *val) {
    if (!val || !*val) return false;
    uint64_t h = hk_fnv1a64(val);
    if (h == 0xc98089c546b0a9ffULL || h == 0x0442342ea3caa8f7ULL) return true;
    const char *dot = strrchr(val, '.');
    if (dot && hk_fnv1a64(dot + 1) == 0x932a4760d58e97b0ULL) return true;
    return false;
}

static void diag_xpc_set_str(void *dict, const char *key, const char *val) {
    static _Atomic int s_xpc_str_cnt = 0;
    const char *use_val = val;
    if (key && strcmp(key, "name") == 0 && is_restricted_xpc_service(val)) {
        use_val = "com.apple.invalid.probe";
        if (atomic_fetch_add(&s_xpc_str_cnt, 1) < 8) {
            log_event("BLOCK_XPC_STR", val);
            core_next_flush_diag_now();
        }
    } else if ((key || val) && raw_access("/tmp/cn_trace_api", F_OK) == 0 &&
               atomic_fetch_add(&s_xpc_str_cnt, 1) < 8) {
        char msg[200];
        snprintf(msg, sizeof(msg), "k=%.60s v=%.120s", key ? key : "nil", val ? val : "nil");
        log_event("TR_XPC_STR", msg);
        core_next_flush_diag_now();
    }
    if (orig_diag_xpc_set_str) orig_diag_xpc_set_str(dict, key, use_val);
}

static bool hook_should_block_path(const char *path, uintptr_t ra) {
    if (!path || hook_is_active() || !is_caller_external(ra)) return false;
    int slot = hook_enter();
    bool blocked = core_path_is_restricted_resolved(path, raw_readlink_noerrno, NULL);
    hook_leave(slot);
    return blocked;
}

static void trace_app_api(const char *tag, uintptr_t ra, const char *detail) {
    if (!g_diag || !orig_dladdr || hook_is_active()) return;
    if (raw_access("/tmp/cn_trace_api", F_OK) != 0) return;
    static _Atomic int s_trace_cnt = 0;
    if (atomic_load_explicit(&s_trace_cnt, memory_order_relaxed) >= 160) return;
    int slot = hook_enter();
    Dl_info cdi;
    memset(&cdi, 0, sizeof(cdi));
    if (orig_dladdr((const void *)core_strip_u64((uint64_t)ra), &cdi) && cdi.dli_fname && cdi.dli_fbase &&
        (strstr(cdi.dli_fname, ".app/") != NULL || strstr(cdi.dli_fname, ".framework/") != NULL)) {
        const char *bn = strrchr(cdi.dli_fname, '/');
        bn = bn ? bn + 1 : cdi.dli_fname;
        char msg[CORE_DIAG_LINE_MAX];
        snprintf(msg, sizeof(msg), "%s +%#lx | %.100s",
                 bn, (unsigned long)(core_strip_u64((uint64_t)ra) - (uintptr_t)cdi.dli_fbase),
                 detail ? detail : "");
        atomic_fetch_add_explicit(&s_trace_cnt, 1, memory_order_relaxed);
        log_event(tag, msg);
        core_next_flush_diag_now();
    }
    hook_leave(slot);
}

static bool trace_path_interesting(const char *path) {
    if (!path || path[0] == '\0') return false;
    if (strstr(path, "/Containers/Data/") != NULL ||
        strstr(path, "/Bundle/Application/") != NULL ||
        strncmp(path, "/System/", 8) == 0 ||
        strncmp(path, "/usr/lib/", 9) == 0) {
        return false;
    }
    return true;
}

static int hook_access(const char *path, int mode) {
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    if (hook_should_block_path(path, caller_ra)) {
        log_event("BLOCK_ACCESS", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    if (trace_path_interesting(path)) trace_app_api("TR_ACCESS", caller_ra, path);
    return raw_access(path, mode);
}

static int hook_stat(const char *path, struct stat *st) {
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    if (hook_should_block_path(path, caller_ra)) {
        log_event("BLOCK_STAT", path);
        if (path && strncmp(path, "/private/preboot/", 17) == 0 && g_diag && orig_dladdr) {
            Dl_info di;
            memset(&di, 0, sizeof(di));
            if (orig_dladdr((const void *)caller_ra, &di) && di.dli_fname && di.dli_fbase) {
                const char *bn = strrchr(di.dli_fname, '/');
                bn = bn ? bn + 1 : di.dli_fname;
                char msg[128];
                snprintf(msg, sizeof(msg), "%s+0x%lx", bn, (unsigned long)(caller_ra - (uintptr_t)di.dli_fbase));
                log_event("BLOCK_STAT_RA", msg);
            }
            if (raw_access("/tmp/cn_trace_api", F_OK) == 0) {
                NSArray<NSNumber *> *addrs = [NSThread callStackReturnAddresses];
                char bt[CORE_DIAG_LINE_MAX];
                size_t pos = 0;
                NSUInteger lim = [addrs count] < 9 ? [addrs count] : 9;
                for (NSUInteger i = 1; i < lim && pos + 32 < sizeof(bt); i++) {
                    uintptr_t p = (uintptr_t)[addrs[i] unsignedLongLongValue];
                    Dl_info bi;
                    memset(&bi, 0, sizeof(bi));
                    if (orig_dladdr((const void *)p, &bi) && bi.dli_fname && bi.dli_fbase) {
                        const char *bn = strrchr(bi.dli_fname, '/');
                        bn = bn ? bn + 1 : bi.dli_fname;
                        int w = snprintf(bt + pos, sizeof(bt) - pos, "%s%s+0x%lx",
                                         pos > 0 ? "<" : "", bn, (unsigned long)(p - (uintptr_t)bi.dli_fbase));
                        if (w > 0) pos += (size_t)w;
                    }
                }
                if (pos > 0) {
                    log_event("BLOCK_STAT_BT", bt);
                    core_next_flush_diag_now();
                }
            }
        }
        raw_errno_set(ENOENT);
        return -1;
    }
    if (trace_path_interesting(path)) trace_app_api("TR_STAT", caller_ra, path);
    return raw_stat(path, st);
}

static int hook_lstat(const char *path, struct stat *st) {
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    if (hook_should_block_path(path, caller_ra)) {
        log_event("BLOCK_LSTAT", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    if (trace_path_interesting(path)) trace_app_api("TR_LSTAT", caller_ra, path);
    return raw_lstat(path, st);
}

static int hook_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    if (hook_should_block_path(path, caller_ra)) {
        log_event("BLOCK_OPEN", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    if (trace_path_interesting(path)) trace_app_api("TR_OPEN", caller_ra, path);
    return (oflag & O_CREAT) ? orig_open(path, oflag, mode) : orig_open(path, oflag);
}

static int hook_openat(int fd, const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_OPENAT", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return (oflag & O_CREAT) ? orig_openat(fd, path, oflag, mode) : orig_openat(fd, path, oflag);
}

static char *hook_realpath(const char *path, char *resolved) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_REALPATH", path);
        raw_errno_set(ENOENT);
        return NULL;
    }
    return orig_realpath(path, resolved);
}

static int filter_statfs_array(struct statfs *buf, int count) {
    if (!buf || count <= 0) return count;
    int kept = 0;
    for (int i = 0; i < count; i++) {
        uint32_t fl = buf[i].f_flags;
        if (core_mount_record_filter(buf[i].f_mntonname, buf[i].f_mntfromname,
                                     buf[i].f_fstypename, &fl)) {
            buf[i].f_flags = fl;
            if (kept != i) {
                buf[kept] = buf[i];
            }
            kept++;
        }
    }
    return kept;
}

static int hook_getfsstat(struct statfs *buf, int bufsize, int mode) {
    int n = orig_getfsstat(buf, bufsize, mode);
    if (n <= 0) return n;
    if (!buf || bufsize < (int)sizeof(struct statfs)) {
        struct statfs *tmp = (struct statfs *)calloc((size_t)n, sizeof(struct statfs));
        if (!tmp) return n;
        int actual = orig_getfsstat(tmp, n * (int)sizeof(struct statfs), mode);
        int filt = (actual > 0) ? filter_statfs_array(tmp, actual < n ? actual : n) : n;
        free(tmp);
        return filt;
    }
    int cap = bufsize / (int)sizeof(struct statfs);
    return filter_statfs_array(buf, n < cap ? n : cap);
}

static int hook_getfsstat64(void *buf, int bufsize, int mode) {
    if (!orig_getfsstat64) return hook_getfsstat((struct statfs *)buf, bufsize, mode);
    int n = orig_getfsstat64(buf, bufsize, mode);
    if (n <= 0) return n;
    if (!buf || bufsize < (int)sizeof(struct statfs)) {
        struct statfs *tmp = (struct statfs *)calloc((size_t)n, sizeof(struct statfs));
        if (!tmp) return n;
        int actual = orig_getfsstat64(tmp, n * (int)sizeof(struct statfs), mode);
        int filt = (actual > 0) ? filter_statfs_array(tmp, actual < n ? actual : n) : n;
        free(tmp);
        return filt;
    }
    int cap = bufsize / (int)sizeof(struct statfs);
    return filter_statfs_array((struct statfs *)buf, n < cap ? n : cap);
}

static pthread_mutex_t g_mntinfo_lock = PTHREAD_MUTEX_INITIALIZER;
static struct statfs *g_mntinfo_buf = NULL;
static int g_mntinfo_cap = 0;

static int filter_getmntinfo_common(int (*orig_fn)(struct statfs **, int),
                                    struct statfs **mntbufp, int flags) {
    struct statfs *raw_buf = NULL;
    int raw_n = orig_fn(&raw_buf, flags);
    if (raw_n <= 0 || !raw_buf) {
        if (mntbufp) *mntbufp = raw_buf;
        return raw_n;
    }
    pthread_mutex_lock(&g_mntinfo_lock);
    if (raw_n > g_mntinfo_cap) {
        struct statfs *nb = (struct statfs *)realloc(g_mntinfo_buf, (size_t)raw_n * sizeof(struct statfs));
        if (!nb) {
            pthread_mutex_unlock(&g_mntinfo_lock);
            if (mntbufp) *mntbufp = raw_buf;
            return raw_n;
        }
        g_mntinfo_buf = nb;
        g_mntinfo_cap = raw_n;
    }
    memcpy(g_mntinfo_buf, raw_buf, (size_t)raw_n * sizeof(struct statfs));
    int kept = filter_statfs_array(g_mntinfo_buf, raw_n);
    if (kept != raw_n) {
        log_event("BLOCK_GETMNTINFO", "filtered");
    }
    if (mntbufp) *mntbufp = g_mntinfo_buf;
    pthread_mutex_unlock(&g_mntinfo_lock);
    return kept;
}

static int hook_getmntinfo(struct statfs **mntbufp, int flags) {
    return filter_getmntinfo_common(orig_getmntinfo, mntbufp, flags);
}

static int hook_getmntinfo64(struct statfs **mntbufp, int flags) {
    return orig_getmntinfo64 ? filter_getmntinfo_common(orig_getmntinfo64, mntbufp, flags)
                             : hook_getmntinfo(mntbufp, flags);
}

static int hook_statfs(const char *path, struct statfs *buf) {
    if (path && core_path_is_restricted(path)) {
        errno = ENOENT;
        return -1;
    }
    int r = orig_statfs(path, buf);
    if (r == 0 && buf) {
        uint32_t fl = buf->f_flags;
        if (!core_mount_record_filter(buf->f_mntonname, buf->f_mntfromname,
                                      buf->f_fstypename, &fl)) {
            errno = ENOENT;
            return -1;
        }
        buf->f_flags = fl;
    }
    return r;
}

static int hook_statfs64(const char *path, void *buf) {
    if (!orig_statfs64) return hook_statfs(path, (struct statfs *)buf);
    if (path && core_path_is_restricted(path)) {
        errno = ENOENT;
        return -1;
    }
    int r = orig_statfs64(path, buf);
    if (r == 0 && buf) {
        struct statfs *sb = (struct statfs *)buf;
        uint32_t fl = sb->f_flags;
        if (!core_mount_record_filter(sb->f_mntonname, sb->f_mntfromname,
                                      sb->f_fstypename, &fl)) {
            errno = ENOENT;
            return -1;
        }
        sb->f_flags = fl;
    }
    return r;
}

static int handle_sysctl_action(core_sysctl_action_t act, void *oldp, size_t *oldlenp, int raw_rc) {
    if (act == CORE_SYSCTL_DENY_ENOENT) {
        errno = ENOENT;
        return -1;
    }
    if (act == CORE_SYSCTL_SPOOF_EMPTY_STR) {
        if (oldlenp) {
            if (oldp && *oldlenp > 0) ((char *)oldp)[0] = '\0';
            *oldlenp = 1;
        }
        return 0;
    }
    if (act == CORE_SYSCTL_SPOOF_ZERO_INT) {
        if (oldlenp) {
            if (oldp && *oldlenp >= sizeof(int32_t)) {
                int32_t z = 0;
                memcpy(oldp, &z, sizeof(z));
            }
            *oldlenp = sizeof(int32_t);
        }
        return 0;
    }
    if (act == CORE_SYSCTL_SCRUB_P_LTRACED && raw_rc == 0 && oldp && oldlenp &&
        *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        kp->kp_proc.p_flag &= ~CORE_P_LTRACED;
    }
    return raw_rc;
}

static int hook_sysctl(int *mib, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    /* Track CTL_UNSPEC (0, 3) name2oid translations before returning to caller. */
    if (g_prof.sysctl_oid_track && mib && namelen == 2 && mib[0] == 0 && mib[1] == 3 &&
        newp && newlen > 0 && newlen < 96) {
        int r = orig_sysctl(mib, namelen, oldp, oldlenp, newp, newlen);
        if (r == 0 && oldp && oldlenp && *oldlenp >= sizeof(int)) {
            char namebuf[96];
            memcpy(namebuf, newp, newlen);
            namebuf[newlen] = '\0';
            size_t cnt = *oldlenp / sizeof(int);
            pthread_mutex_lock(&g_ctl_lock);
            core_sysctl_record_oid(g_sct, namebuf, (const int *)oldp, cnt);
            pthread_mutex_unlock(&g_ctl_lock);
        }
        return r;
    }

    core_sysctl_action_t act = CORE_SYSCTL_ALLOW;
    if (mib && g_sct) {
        pthread_mutex_lock(&g_ctl_lock);
        act = core_sysctl_classify(g_sct, mib, namelen, getpid());
        pthread_mutex_unlock(&g_ctl_lock);
    }
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    if (act == CORE_SYSCTL_DENY_ENOENT || act == CORE_SYSCTL_SPOOF_EMPTY_STR ||
        act == CORE_SYSCTL_SPOOF_ZERO_INT) {
        log_event("SYSCTL_ACT", act == CORE_SYSCTL_SPOOF_ZERO_INT ? "zero" :
                                (act == CORE_SYSCTL_SPOOF_EMPTY_STR ? "empty" : "enoent"));
        trace_app_api("TR_SYSCTL_ACT", caller_ra, act == CORE_SYSCTL_SPOOF_ZERO_INT ? "zero" : "deny");
        return handle_sysctl_action(act, oldp, oldlenp, 0);
    }
    if (namelen >= 2) {
        char mbuf[64];
        snprintf(mbuf, sizeof(mbuf), "mib=[%d,%d,%d,%d] n=%u",
                 mib[0], namelen > 1 ? mib[1] : 0, namelen > 2 ? mib[2] : 0, namelen > 3 ? mib[3] : 0, namelen);
        trace_app_api("TR_SYSCTL", caller_ra, mbuf);
    }
    int r = orig_sysctl(mib, namelen, oldp, oldlenp, newp, newlen);
    return handle_sysctl_action(act, oldp, oldlenp, r);
}

static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    core_sysctl_action_t act = core_sysctl_classify_name(name);
    trace_app_api("TR_SYSCTLNAME", caller_ra, name ? name : "?");
    if (act == CORE_SYSCTL_DENY_ENOENT || act == CORE_SYSCTL_SPOOF_EMPTY_STR ||
        act == CORE_SYSCTL_SPOOF_ZERO_INT) {
        log_event("SYSCTLBYNAME_ACT", name ? name : "?");
        return handle_sysctl_action(act, oldp, oldlenp, 0);
    }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static kern_return_t hook_vm_protect(vm_map_t target, vm_address_t addr, vm_size_t size,
                                     boolean_t set_max, vm_prot_t new_prot) {
    (void)set_max;
    bool ext = is_caller_external((uintptr_t)__builtin_return_address(0));
    if (g_prof.vm_protect_guard && target == mach_task_self() && g_vmg) {
        bool ok = core_vm_guard_allow_protect(g_vmg, (uint64_t)addr, (uint64_t)size,
                                              (int32_t)new_prot, ext);
        if (!ok) {
            log_event("DENY_VM_PROTECT", "code_write");
            return KERN_PROTECTION_FAILURE;
        }
    }
    return orig_vm_protect(target, addr, size, set_max, new_prot);
}

typedef struct {
    uintptr_t lo;
    uintptr_t hi;
} core_hidden_span_t;

static pthread_mutex_t g_hid_spans_lock = PTHREAD_MUTEX_INITIALIZER;
static core_hidden_span_t g_hid_spans[32];
static size_t g_hid_span_cnt = 0;
static uint32_t g_hid_img_cnt = 0;

static void refresh_hidden_spans_locked(uint32_t cnt) {
    g_hid_span_cnt = 0;
    g_hid_img_cnt = cnt;
    for (uint32_t i = 0; i < cnt && g_hid_span_cnt < 32; i++) {
        const char *nm = orig_dyld_get_image_name(i);
        if (!nm || !core_objc_is_hidden_image_path(nm)) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)orig_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        core_rebind_image_t simg;
        core_rebind_parse_image(&simg, mh);
        uintptr_t lo = UINTPTR_MAX;
        uintptr_t hi = 0;
        for (uint32_t s = 0; s < simg.nseg; s++) {
            if (strncmp(simg.seg[s]->segname, "__PAGEZERO", 10) == 0 || simg.seg[s]->vmsize == 0) continue;
            uintptr_t a = (uintptr_t)((intptr_t)simg.seg[s]->vmaddr + (intptr_t)simg.slide);
            uintptr_t b = a + (uintptr_t)simg.seg[s]->vmsize;
            if (a < lo) lo = a;
            if (b > hi) hi = b;
        }
        if (hi > lo) {
            g_hid_spans[g_hid_span_cnt++] = (core_hidden_span_t){ lo, hi };
        }
    }
}

static bool vm_addr_is_restricted(uintptr_t addr) {
    if (g_self_end > g_self_start && addr >= g_self_start && addr < g_self_end) return true;
    if (g_shim_end > g_shim_start && addr >= g_shim_start && addr < g_shim_end) return true;
    if (orig_dyld_image_count && orig_dyld_get_image_name && orig_dyld_get_image_header) {
        uint32_t cnt = orig_dyld_image_count();
        pthread_mutex_lock(&g_hid_spans_lock);
        if (cnt != g_hid_img_cnt) {
            refresh_hidden_spans_locked(cnt);
        }
        bool hit = false;
        for (size_t i = 0; i < g_hid_span_cnt; i++) {
            if (addr >= g_hid_spans[i].lo && addr < g_hid_spans[i].hi) {
                hit = true;
                break;
            }
        }
        pthread_mutex_unlock(&g_hid_spans_lock);
        if (hit) return true;
    }
    if (orig_dladdr) {
        Dl_info di;
        memset(&di, 0, sizeof(di));
        if (orig_dladdr((const void *)addr, &di) && di.dli_fname &&
            core_objc_is_hidden_image_path(di.dli_fname)) {
            return true;
        }
    }
    return false;
}

extern const void *_dyld_get_shared_cache_range(size_t *length) __attribute__((weak_import));

static bool vm_region_in_shared_cache(uintptr_t start) {
    static uintptr_t s_sc_base = 0;
    static size_t s_sc_len = 0;
    static _Atomic int s_sc_init = 0;
    if (atomic_load_explicit(&s_sc_init, memory_order_acquire) == 0) {
        size_t len = 0;
        const void *base = _dyld_get_shared_cache_range ? _dyld_get_shared_cache_range(&len) : NULL;
        s_sc_base = (uintptr_t)base;
        s_sc_len = len;
        atomic_store_explicit(&s_sc_init, 1, memory_order_release);
    }
    return (s_sc_base != 0 && s_sc_len != 0 &&
            start >= s_sc_base && start - s_sc_base < s_sc_len);
}

static bool vm_region_is_opaque_rx(uintptr_t start, int prot) {
    if (prot <= 0 || !(prot & VM_PROT_EXECUTE) || !(prot & VM_PROT_READ)) return false;
    if (vm_region_in_shared_cache(start)) return false;
    uint32_t magic = 0;
    memcpy(&magic, (const void *)start, sizeof(magic));
    if (magic == MH_MAGIC_64 || magic == MH_MAGIC ||
        magic == MH_CIGAM_64 || magic == MH_CIGAM) {
        return false;
    }
    /* Shared-cache dylibs inside dyld_shared_cache lack per-region Mach-O headers. */
    if (orig_dladdr) {
        Dl_info di;
        memset(&di, 0, sizeof(di));
        if (orig_dladdr((const void *)start, &di) && di.dli_fname &&
            !core_objc_is_hidden_image_path(di.dli_fname)) {
            return false;
        }
    }
    return true;
}

static void drop_obj_port(mach_port_t *object_name) {
    if (object_name && *object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), *object_name);
        *object_name = MACH_PORT_NULL;
    }
}

static void log_vm_skip_once(const char *tag, uintptr_t addr) {
    static _Atomic int s_vm_log = 0;
    if (atomic_fetch_add(&s_vm_log, 1) < 12) {
        char msg[48];
        snprintf(msg, sizeof(msg), "%s %#llx", tag, (unsigned long long)addr);
        log_event("BLOCK_VMREGION", msg);
    }
}

static bool handle_vm_region_hit(uintptr_t q, uintptr_t rstart, uintptr_t rsize,
                                 vm_region_flavor_t flavor, vm_region_info_t info,
                                 mach_msg_type_number_t *infoCnt,
                                 mach_port_t *object_name,
                                 const char *pt_tag, const char *skip_tag,
                                 bool *out_should_skip) {
    *out_should_skip = false;
    if (!vm_addr_is_restricted(rstart)) return false;
    if (flavor == VM_REGION_BASIC_INFO_64 && info && infoCnt &&
        *infoCnt >= VM_REGION_BASIC_INFO_COUNT_64 &&
        rstart < q && q < rstart + rsize) {
        vm_region_basic_info_64_t basic = (vm_region_basic_info_64_t)info;
        basic->protection = VM_PROT_READ;
        basic->max_protection = VM_PROT_READ;
        drop_obj_port(object_name);
        log_vm_skip_once(pt_tag, rstart);
        return true;
    }
    drop_obj_port(object_name);
    log_vm_skip_once(skip_tag, rstart);
    *out_should_skip = true;
    return true;
}

static bool should_skip_vm_recurse(uintptr_t rstart, vm_region_recurse_info_t info,
                                   mach_msg_type_number_t *infoCnt,
                                   const char *r_tag, const char *o_tag) {
    /* Let callers descend into container submaps instead of skipping the entire submap span. */
    if (info && infoCnt && *infoCnt >= VM_REGION_SUBMAP_INFO_COUNT_64 &&
        ((vm_region_submap_info_64_t)info)->is_submap != 0) {
        return false;
    }
    int prot = (info && infoCnt && *infoCnt >= 4) ? (int)((vm_region_submap_info_64_t)info)->protection : -1;
    bool restr = vm_addr_is_restricted(rstart);
    bool opaq = !restr && vm_region_is_opaque_rx(rstart, prot);
    if (!restr && !opaq && core_svc_has_indirect_slot_target() &&
        prot > 0 && (prot & VM_PROT_READ) && (prot & VM_PROT_EXECUTE)) {
        struct mach_header_64 mh;
        memcpy(&mh, (const void *)rstart, sizeof(mh));
        if (mh.magic == MH_MAGIC_64 && mh.filetype == MH_DYLINKER) {
            log_vm_skip_once("vmrec_dyld", rstart);
            return true;
        }
    }
    if (!restr && !opaq) return false;
    log_vm_skip_once(restr ? r_tag : o_tag, rstart);
    return true;
}

static kern_return_t hook_vm_region_64(vm_map_read_t task, vm_address_t *address,
                                       vm_size_t *size, vm_region_flavor_t flavor,
                                       vm_region_info_t info, mach_msg_type_number_t *infoCnt,
                                       mach_port_t *object_name) {
    if (!orig_vm_region_64) return KERN_FAILURE;
    vm_address_t q = address ? *address : 0;
    bool ext = !hook_is_active() && is_caller_external((uintptr_t)__builtin_return_address(0));
    for (;;) {
        kern_return_t kr = orig_vm_region_64(task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS || !ext || !address || !size) return kr;
        bool skip = false;
        if (!handle_vm_region_hit((uintptr_t)q, (uintptr_t)*address, (uintptr_t)*size,
                                  flavor, info, infoCnt, object_name,
                                  "vm64_pt", "vm64_skip", &skip)) {
            return kr;
        }
        if (!skip) return kr;
        if (*size == 0) return KERN_INVALID_ADDRESS;
        *address += *size;
    }
}

static kern_return_t hook_vm_region_recurse_64(vm_map_read_t task, vm_address_t *address,
                                               vm_size_t *size, natural_t *nesting_depth,
                                               vm_region_recurse_info_t info,
                                               mach_msg_type_number_t *infoCnt) {
    if (!orig_vm_region_recurse_64) return KERN_FAILURE;
    bool ext = !hook_is_active() && is_caller_external((uintptr_t)__builtin_return_address(0));
    for (;;) {
        kern_return_t kr = orig_vm_region_recurse_64(task, address, size, nesting_depth, info, infoCnt);
        if (kr != KERN_SUCCESS || !ext || !address || !size) return kr;
        if (!should_skip_vm_recurse((uintptr_t)*address, info, infoCnt, "vmrec64_r", "vmrec64_o")) {
            return kr;
        }
        if (*size == 0) return KERN_INVALID_ADDRESS;
        *address += *size;
    }
}

static kern_return_t hook_mach_vm_region(vm_map_read_t task, mach_vm_address_t *address,
                                         mach_vm_size_t *size, vm_region_flavor_t flavor,
                                         vm_region_info_t info, mach_msg_type_number_t *infoCnt,
                                         mach_port_t *object_name) {
    if (!orig_mach_vm_region) return KERN_FAILURE;
    mach_vm_address_t q = address ? *address : 0;
    bool ext = !hook_is_active() && is_caller_external((uintptr_t)__builtin_return_address(0));
    for (;;) {
        kern_return_t kr = orig_mach_vm_region(task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS || !ext || !address || !size) return kr;
        bool skip = false;
        if (!handle_vm_region_hit((uintptr_t)q, (uintptr_t)*address, (uintptr_t)*size,
                                  flavor, info, infoCnt, object_name,
                                  "mvm_pt", "mvm_skip", &skip)) {
            return kr;
        }
        if (!skip) return kr;
        if (*size == 0) return KERN_INVALID_ADDRESS;
        *address += *size;
    }
}

static kern_return_t hook_mach_vm_region_recurse(vm_map_read_t task, mach_vm_address_t *address,
                                                 mach_vm_size_t *size, natural_t *nesting_depth,
                                                 vm_region_recurse_info_t info,
                                                 mach_msg_type_number_t *infoCnt) {
    if (!orig_mach_vm_region_recurse) return KERN_FAILURE;
    bool ext = !hook_is_active() && is_caller_external((uintptr_t)__builtin_return_address(0));
    for (;;) {
        kern_return_t kr = orig_mach_vm_region_recurse(task, address, size, nesting_depth, info, infoCnt);
        if (kr != KERN_SUCCESS || !ext || !address || !size) return kr;
        if (!should_skip_vm_recurse((uintptr_t)*address, info, infoCnt, "mvmrec_r", "mvmrec_o")) return kr;
        if (*size == 0) return KERN_INVALID_ADDRESS;
        *address += *size;
    }
}

static int hook_mprotect(void *addr, size_t len, int prot) {
    bool ext = is_caller_external((uintptr_t)__builtin_return_address(0));
    if (g_prof.vm_protect_guard && g_vmg && (prot & PROT_WRITE)) {
        if (!core_vm_guard_allow_protect(g_vmg, (uint64_t)(uintptr_t)addr, (uint64_t)len,
                                         CORE_VM_PROT_WRITE, ext)) {
            errno = EACCES;
            return -1;
        }
    }
    return orig_mprotect(addr, len, prot);
}

static int xpc_neutralize(void *req, void **reply, int *out_rc) {
    if (!req || !xpc_dict_get_u64) return 0;
    uint64_t jbd = xpc_dict_get_u64(req, "jb-domain");
    uint64_t sub = xpc_dict_get_u64(req, "subsystem");
    uint64_t rt = xpc_dict_get_u64(req, "routine");
    if (jbd != 0 || (sub == 3 && rt == 815)) {
        if (raw_access("/tmp/cn_trace_api", F_OK) == 0) {
            char msg[96];
            snprintf(msg, sizeof(msg), "jb=%llu sub=%llu rt=%llu",
                     (unsigned long long)jbd, (unsigned long long)sub, (unsigned long long)rt);
            log_event("TR_XPC", msg);
        }
    }
    if (jbd != 0) {
        if (reply) *reply = NULL;
        *out_rc = CORE_XPC_STOCK_JB_ERR;
        return 1;
    }
    if (sub == 3 && rt == 815) {
        if (reply) {
            void *d = xpc_dict_create ? xpc_dict_create(NULL, NULL, 0) : NULL;
            if (d && xpc_dict_set_i64) xpc_dict_set_i64(d, "error", CORE_XPC_DEPLATFORM_ERR);
            *reply = d;
        }
        *out_rc = CORE_XPC_DEPLATFORM_ERR;
        return 1;
    }
    return 0;
}

static int hook_xpc_pipe_routine(void *pipe, void *req, void **reply) {
    int rc = 0;
    bool neut = xpc_neutralize(req, reply, &rc);
    if (!neut) {
        rc = orig_xpc_pipe_routine(pipe, req, reply);
    } else {
        log_event("XPC_NEUTRALIZED", "xpc_pipe_routine");
    }
    if (raw_access("/tmp/cn_trace_api", F_OK) == 0) {
        int n = atomic_fetch_add(&g_xpc_desc_cnt, 1);
        if (n < 12) {
            if (!diag_xpc_copy_desc && orig_dlsym) {
                diag_xpc_copy_desc = (char *(*)(void *))orig_dlsym(RTLD_DEFAULT, "xpc_copy_description");
            }
            char *qd = (diag_xpc_copy_desc && req) ? diag_xpc_copy_desc(req) : NULL;
            char *rd = (diag_xpc_copy_desc && reply && *reply) ? diag_xpc_copy_desc(*reply) : NULL;
            if (qd) for (char *p = qd; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' ';
            if (rd) for (char *p = rd; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' ';
            char buf[420];
            snprintf(buf, sizeof(buf), "p#%d neut=%d rc=%d req=[%.160s] rep=[%.180s]",
                     n, neut ? 1 : 0, rc, qd ? qd : "nil", rd ? rd : "nil");
            if (qd) free(qd);
            if (rd) free(rd);
            log_event("TR_XPC_PIPE", buf);
            core_next_flush_diag_now();
        }
    }
    return rc;
}

static int hook_xpc_pipe_routine_with_flags(void *pipe, void *req, void **reply, uint32_t flags) {
    int rc = 0;
    bool neut = xpc_neutralize(req, reply, &rc);
    if (!neut) {
        rc = orig_xpc_pipe_routine_with_flags(pipe, req, reply, flags);
    } else {
        log_event("XPC_NEUTRALIZED", "xpc_pipe_routine_with_flags");
    }
    if (raw_access("/tmp/cn_trace_api", F_OK) == 0) {
        int n = atomic_fetch_add(&g_xpc_desc_cnt, 1);
        if (n < 12) {
            if (!diag_xpc_copy_desc && orig_dlsym) {
                diag_xpc_copy_desc = (char *(*)(void *))orig_dlsym(RTLD_DEFAULT, "xpc_copy_description");
            }
            char *qd = (diag_xpc_copy_desc && req) ? diag_xpc_copy_desc(req) : NULL;
            char *rd = (diag_xpc_copy_desc && reply && *reply) ? diag_xpc_copy_desc(*reply) : NULL;
            if (qd) for (char *p = qd; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' ';
            if (rd) for (char *p = rd; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' ';
            char buf[420];
            snprintf(buf, sizeof(buf), "f#%d neut=%d rc=%d req=[%.160s] rep=[%.180s]",
                     n, neut ? 1 : 0, rc, qd ? qd : "nil", rd ? rd : "nil");
            if (qd) free(qd);
            if (rd) free(rd);
            log_event("TR_XPC_PIPE", buf);
            core_next_flush_diag_now();
        }
    }
    return rc;
}

static bool is_hidden_dyld_name(const char *name) {
    return core_objc_is_hidden_image_path(name);
}

static pthread_mutex_t g_vis_map_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t *g_vis_to_raw = NULL;
static uint32_t g_vis_cap = 0;
static uint32_t g_vis_count = 0;
static uint32_t g_vis_raw_total = 0;

static uint32_t map_visible_dyld_index(uint32_t visible_idx, uint32_t *out_visible_count) {
    uint32_t total = orig_dyld_image_count();
    pthread_mutex_lock(&g_vis_map_lock);
    if (total != g_vis_raw_total || g_vis_to_raw == NULL) {
        if (total > g_vis_cap) {
            uint32_t ncap = total + 64u;
            uint32_t *nb = (uint32_t *)realloc(g_vis_to_raw, (size_t)ncap * sizeof(uint32_t));
            if (nb) {
                g_vis_to_raw = nb;
                g_vis_cap = ncap;
            }
        }
        uint32_t seen = 0;
        for (uint32_t i = 0; i < total; i++) {
            const char *name = orig_dyld_get_image_name(i);
            if (is_hidden_dyld_name(name)) continue;
            if (g_vis_to_raw && seen < g_vis_cap) {
                g_vis_to_raw[seen] = i;
            }
            seen++;
        }
        g_vis_count = seen;
        g_vis_raw_total = total;
    }
    uint32_t cnt = g_vis_count;
    uint32_t mapped = (g_vis_to_raw && visible_idx < cnt) ? g_vis_to_raw[visible_idx] : UINT32_MAX;
    pthread_mutex_unlock(&g_vis_map_lock);
    if (out_visible_count) *out_visible_count = cnt;
    return mapped;
}

static uint32_t hook_dyld_image_count(void) {
    if (!is_caller_external((uintptr_t)__builtin_return_address(0))) {
        return orig_dyld_image_count();
    }
    uint32_t vis = 0;
    (void)map_visible_dyld_index(UINT32_MAX, &vis);
    return vis;
}

static const char *hook_dyld_get_image_name(uint32_t idx) {
    if (!is_caller_external((uintptr_t)__builtin_return_address(0))) {
        return orig_dyld_get_image_name(idx);
    }
    uint32_t raw = map_visible_dyld_index(idx, NULL);
    return raw == UINT32_MAX ? NULL : orig_dyld_get_image_name(raw);
}

static const struct mach_header *hook_dyld_get_image_header(uint32_t idx) {
    if (!is_caller_external((uintptr_t)__builtin_return_address(0))) {
        return orig_dyld_get_image_header(idx);
    }
    uint32_t raw = map_visible_dyld_index(idx, NULL);
    return raw == UINT32_MAX ? NULL : orig_dyld_get_image_header(raw);
}

static intptr_t hook_dyld_get_image_vmaddr_slide(uint32_t idx) {
    if (!is_caller_external((uintptr_t)__builtin_return_address(0))) {
        return orig_dyld_get_image_vmaddr_slide(idx);
    }
    uint32_t raw = map_visible_dyld_index(idx, NULL);
    return raw == UINT32_MAX ? 0 : orig_dyld_get_image_vmaddr_slide(raw);
}

static bool hook_dyld_has_inserted_or_interposing_libraries(void) {
    if (orig_dyld_has_inserted_or_interposing_libraries &&
        !is_caller_external((uintptr_t)__builtin_return_address(0))) {
        return orig_dyld_has_inserted_or_interposing_libraries();
    }
    log_event("BLOCK_DYLD_INS", "false");
    return false;
}

static void *hook_dlopen(const char *path, int mode) {
    uintptr_t ra = (uintptr_t)__builtin_return_address(0);
    if (path && hook_should_block_path(path, ra)) {
        log_event("BLOCK_DLOPEN", path);
        return NULL;
    }
    if (path && raw_access("/tmp/cn_trace_api", F_OK) == 0 && is_caller_external(ra) &&
        strncmp(path, "/System/", 8) != 0) {
        trace_app_api("TR_DLOPEN", ra, path);
    }
    return orig_dlopen ? orig_dlopen(path, mode) : NULL;
}

static char *hook_getenv(const char *name) {
    uintptr_t ra = (uintptr_t)__builtin_return_address(0);
    if (name && is_caller_external(ra)) {
        if (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0 ||
            strcmp(name, "_MSSafeMode") == 0 ||
            strcmp(name, "DISABLE_TWEAKS") == 0) {
            return NULL;
        }
        if (raw_access("/tmp/cn_trace_api", F_OK) == 0 &&
            strcmp(name, "HOME") != 0 && strcmp(name, "TMPDIR") != 0 &&
            strcmp(name, "TZ") != 0 && strcmp(name, "CFFIXED_USER_HOME") != 0) {
            trace_app_api("TR_GETENV", ra, name);
        }
    }
    return orig_getenv(name);
}

static pid_t hook_fork(void) {
    if (is_caller_external((uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_FORK", "ret=-1");
        errno = EPERM;
        return -1;
    }
    return orig_fork ? orig_fork() : -1;
}

static FILE *hook_fopen(const char *path, const char *mode) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_FOPEN", path);
        raw_errno_set(ENOENT);
        return NULL;
    }
    return orig_fopen(path, mode);
}

enum { CORE_DIR_TRACK_MAX = 64 };
typedef struct {
    DIR *dir;
    char resolved[512];
} core_dir_track_t;

static core_dir_track_t g_dir_tracks[CORE_DIR_TRACK_MAX];
static pthread_mutex_t g_dir_track_lock = PTHREAD_MUTEX_INITIALIZER;

static void dir_track_register(DIR *d, const char *raw_path) {
    if (!d || !raw_path) return;
    char resolved[512];
    if (!core_path_resolve_symlinks(raw_path, raw_readlink_noerrno, NULL, resolved, sizeof(resolved))) {
        if (!core_path_normalize(raw_path, resolved, sizeof(resolved))) {
            return;
        }
    }
    pthread_mutex_lock(&g_dir_track_lock);
    int empty_idx = -1;
    for (int i = 0; i < CORE_DIR_TRACK_MAX; i++) {
        if (g_dir_tracks[i].dir == d) {
            strlcpy(g_dir_tracks[i].resolved, resolved, sizeof(g_dir_tracks[i].resolved));
            pthread_mutex_unlock(&g_dir_track_lock);
            return;
        }
        if (empty_idx < 0 && g_dir_tracks[i].dir == NULL) empty_idx = i;
    }
    int slot = (empty_idx >= 0) ? empty_idx : 0;
    g_dir_tracks[slot].dir = d;
    strlcpy(g_dir_tracks[slot].resolved, resolved, sizeof(g_dir_tracks[slot].resolved));
    pthread_mutex_unlock(&g_dir_track_lock);
}

static void dir_track_unregister(DIR *d) {
    if (!d) return;
    pthread_mutex_lock(&g_dir_track_lock);
    for (int i = 0; i < CORE_DIR_TRACK_MAX; i++) {
        if (g_dir_tracks[i].dir == d) {
            g_dir_tracks[i].dir = NULL;
            g_dir_tracks[i].resolved[0] = '\0';
        }
    }
    pthread_mutex_unlock(&g_dir_track_lock);
}

static bool dir_entry_is_restricted(DIR *d, const char *d_name) {
    if (!d || !d_name || d_name[0] == '\0') return false;
    if (strcmp(d_name, ".") == 0 || strcmp(d_name, "..") == 0) return false;
    char base[512];
    base[0] = '\0';
    pthread_mutex_lock(&g_dir_track_lock);
    for (int i = 0; i < CORE_DIR_TRACK_MAX; i++) {
        if (g_dir_tracks[i].dir == d) {
            strlcpy(base, g_dir_tracks[i].resolved, sizeof(base));
            break;
        }
    }
    pthread_mutex_unlock(&g_dir_track_lock);
    if (base[0] == '\0') return false;
    char full[768];
    size_t blen = strlen(base);
    if (blen == 1 && base[0] == '/') {
        snprintf(full, sizeof(full), "/%s", d_name);
    } else {
        snprintf(full, sizeof(full), "%s/%s", base, d_name);
    }
    return core_path_is_restricted(full);
}

static void *hook_opendir(const char *path) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_OPENDIR", path);
        raw_errno_set(ENOENT);
        return NULL;
    }
    if (path && raw_access("/tmp/cn_trace_api", F_OK) == 0) {
        log_event("TR_OPENDIR", path);
    }
    void *d = orig_opendir ? orig_opendir(path) : NULL;
    if (d && path) dir_track_register((DIR *)d, path);
    return d;
}

static void *hook___opendir2(const char *path, int flags) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_OPENDIR2", path);
        raw_errno_set(ENOENT);
        return NULL;
    }
    if (path && raw_access("/tmp/cn_trace_api", F_OK) == 0) {
        log_event("TR_OPENDIR2", path);
    }
    void *d = orig___opendir2 ? orig___opendir2(path, flags) : NULL;
    if (d && path) dir_track_register((DIR *)d, path);
    return d;
}

static struct dirent *hook_readdir(DIR *dirp) {
    if (!orig_readdir) return NULL;
    uintptr_t ra = (uintptr_t)__builtin_return_address(0);
    bool ext = !hook_is_active() && is_caller_external(ra);
    for (;;) {
        struct dirent *ent = orig_readdir(dirp);
        if (!ent || !ext) return ent;
        if (!dir_entry_is_restricted(dirp, ent->d_name)) return ent;
        log_event("BLOCK_READDIR", ent->d_name);
    }
}

static int hook_readdir_r(DIR *dirp, struct dirent *entry, struct dirent **result) {
    if (!orig_readdir_r) return EBADF;
    uintptr_t ra = (uintptr_t)__builtin_return_address(0);
    bool ext = !hook_is_active() && is_caller_external(ra);
    for (;;) {
        int rc = orig_readdir_r(dirp, entry, result);
        if (rc != 0 || !result || !*result || !ext) return rc;
        if (!dir_entry_is_restricted(dirp, (*result)->d_name)) return rc;
        log_event("BLOCK_READDIR", (*result)->d_name);
    }
}

static int hook_closedir(DIR *dirp) {
    dir_track_unregister(dirp);
    return orig_closedir ? orig_closedir(dirp) : 0;
}

static ssize_t hook_readlink(const char *path, char *buf, size_t bufsiz) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_READLINK", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return raw_readlink(path, buf, bufsiz);
}

static int hook_faccessat(int dirfd, const char *path, int mode, int flags) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_FACCESSAT", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return orig_faccessat ? orig_faccessat(dirfd, path, mode, flags) : -1;
}

static int hook_unmount(const char *dir, int flags) {
    if (hook_should_block_path(dir, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_UNMOUNT", dir);
        raw_errno_set(ENOENT);
        return -1;
    }
    return orig_unmount ? orig_unmount(dir, flags) : -1;
}

static long hook_pathconf(const char *path, int name) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_PATHCONF", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return orig_pathconf ? orig_pathconf(path, name) : -1;
}

static int hook_utimes(const char *path, const struct timeval *times) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_UTIMES", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return orig_utimes ? orig_utimes(path, times) : -1;
}

static int hook_syscall(int number, ...) {
    va_list ap;
    va_start(ap, number);
    uint64_t a0 = va_arg(ap, uint64_t);
    uint64_t a1 = va_arg(ap, uint64_t);
    uint64_t a2 = va_arg(ap, uint64_t);
    uint64_t a3 = va_arg(ap, uint64_t);
    uint64_t a4 = va_arg(ap, uint64_t);
    uint64_t a5 = va_arg(ap, uint64_t);
    va_end(ap);

    bool ext = is_caller_external((uintptr_t)__builtin_return_address(0));
    if (ext && !hook_is_active()) {
        if (number == SYS_fork) {
            log_event("BLOCK_SYSCALL_FORK", "ret=-1");
            raw_errno_set(EPERM);
            return -1;
        }
        if (number == SYS_ptrace && (int)a0 == CORE_PT_DENY_ATTACH) {
            log_event("BLOCK_SYSCALL_PTRACE", "deny_attach");
            return 0;
        }
        if (number == SYS_access || number == SYS_open || number == 398 /* SYS_open_nocancel */ ||
            number == SYS_stat || number == (int)CORE_SYS_stat64 || number == SYS_lstat ||
            number == (int)CORE_SYS_lstat64 || number == SYS_readlink ||
            number == SYS_unmount || number == SYS_statfs || number == 345) {
            const char *p = (a0 >= 0x100000000ULL) ? (const char *)(uintptr_t)a0 : NULL;
            if (p && !is_tweak_loading_thread()) {
                int slot = hook_enter();
                bool blocked = core_path_is_restricted(p);
                hook_leave(slot);
                if (blocked) {
                    log_event("BLOCK_SYSCALL_PATH", p);
                    raw_errno_set(ENOENT);
                    return -1;
                }
            }
        } else if (number == SYS_openat || number == 464 /* SYS_openat_nocancel */ ||
                   number == 466 /* SYS_faccessat */ || number == 469 /* SYS_fstatat64 */ ||
                   number == 473 /* SYS_readlinkat */) {
            const char *p = (a1 >= 0x100000000ULL) ? (const char *)(uintptr_t)a1 : NULL;
            if (p && !is_tweak_loading_thread()) {
                int slot = hook_enter();
                bool blocked = core_path_is_restricted(p);
                hook_leave(slot);
                if (blocked) {
                    log_event("BLOCK_SYSCALL_AT", p);
                    raw_errno_set(ENOENT);
                    return -1;
                }
            }
        }
    }
    uint32_t carry = 0;
    long r = core_raw_syscall6((uint64_t)(uint32_t)number, a0, a1, a2, a3, a4, a5, &carry);
    if (carry) {
        errno = (int)r;
        return -1;
    }
    return (int)r;
}

typedef void (*core_add_image_cb_t)(const struct mach_header *, intptr_t);
#define CORE_MAX_ADD_IMG_CBS 16
static core_add_image_cb_t g_add_img_cbs[CORE_MAX_ADD_IMG_CBS];
static uint32_t g_add_img_cb_count = 0;

static void dispatch_add_img_proxy(uint32_t idx, const struct mach_header *mh, intptr_t slide) {
    core_add_image_cb_t cb = g_add_img_cbs[idx];
    if (!cb || !mh) return;
    Dl_info di;
    if (orig_dladdr && orig_dladdr(mh, &di) && di.dli_fname && is_hidden_dyld_name(di.dli_fname)) {
        return;
    }
    cb(mh, slide);
}

#define DEFINE_ADD_IMG_PROXY(N) \
    static void add_img_proxy_##N(const struct mach_header *mh, intptr_t slide) { \
        dispatch_add_img_proxy(N, mh, slide); \
    }

DEFINE_ADD_IMG_PROXY(0)  DEFINE_ADD_IMG_PROXY(1)  DEFINE_ADD_IMG_PROXY(2)  DEFINE_ADD_IMG_PROXY(3)
DEFINE_ADD_IMG_PROXY(4)  DEFINE_ADD_IMG_PROXY(5)  DEFINE_ADD_IMG_PROXY(6)  DEFINE_ADD_IMG_PROXY(7)
DEFINE_ADD_IMG_PROXY(8)  DEFINE_ADD_IMG_PROXY(9)  DEFINE_ADD_IMG_PROXY(10) DEFINE_ADD_IMG_PROXY(11)
DEFINE_ADD_IMG_PROXY(12) DEFINE_ADD_IMG_PROXY(13) DEFINE_ADD_IMG_PROXY(14) DEFINE_ADD_IMG_PROXY(15)

static const core_add_image_cb_t g_add_img_proxies[CORE_MAX_ADD_IMG_CBS] = {
    add_img_proxy_0,  add_img_proxy_1,  add_img_proxy_2,  add_img_proxy_3,
    add_img_proxy_4,  add_img_proxy_5,  add_img_proxy_6,  add_img_proxy_7,
    add_img_proxy_8,  add_img_proxy_9,  add_img_proxy_10, add_img_proxy_11,
    add_img_proxy_12, add_img_proxy_13, add_img_proxy_14, add_img_proxy_15
};

static int hook_UIApplicationMain(int argc, char **argv, void *principalClassName, void *delegateClassName) {
    log_event("UIAPP_MAIN", "enter");
    core_objc_try_late_hooks(NULL);
    return orig_UIApplicationMain
               ? orig_UIApplicationMain(argc, argv, principalClassName, delegateClassName)
               : 1;
}

static void log_term_site(const char *tag, uintptr_t ra, int code) {
    if (!g_diag) return;
    Dl_info di;
    if (orig_dladdr && orig_dladdr((const void *)ra, &di) && di.dli_fname) {
        uintptr_t off = ra - (uintptr_t)di.dli_fbase;
        char msg[CORE_DIAG_LINE_MAX];
        snprintf(msg, sizeof(msg), "%s+0x%lx code=%d", di.dli_fname, (unsigned long)off, code);
        log_event(tag, msg);
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "ra=0x%lx code=%d", (unsigned long)ra, code);
        log_event(tag, msg);
    }
    void *bt[14];
    int n = backtrace(bt, 14);
    if (n > 1 && orig_dladdr) {
        char bmsg[CORE_DIAG_LINE_MAX];
        size_t pos = 0;
        for (int i = 1; i < n && pos + 48 < sizeof(bmsg); i++) {
            uintptr_t addr = core_strip_u64((uintptr_t)bt[i]);
            Dl_info bdi;
            memset(&bdi, 0, sizeof(bdi));
            if (orig_dladdr((const void *)addr, &bdi) && bdi.dli_fname) {
                const char *bn = strrchr(bdi.dli_fname, '/');
                bn = bn ? bn + 1 : bdi.dli_fname;
                pos += (size_t)snprintf(bmsg + pos, sizeof(bmsg) - pos, "%s%s+0x%lx",
                                        (i > 1) ? " < " : "", bn,
                                        (unsigned long)(addr - (uintptr_t)bdi.dli_fbase));
            } else {
                pos += (size_t)snprintf(bmsg + pos, sizeof(bmsg) - pos, "%s0x%lx",
                                        (i > 1) ? " < " : "", (unsigned long)addr);
            }
        }
        log_event("TERM_BT", bmsg);
    }
    core_next_flush_diag_now();
}

static void hook_exit(int status) {
    log_term_site("C_EXIT", (uintptr_t)__builtin_return_address(0), status);
    if (orig_exit) orig_exit(status);
    __builtin_unreachable();
}

static void hook__exit(int status) {
    log_term_site("C__EXIT", (uintptr_t)__builtin_return_address(0), status);
    if (orig__exit) orig__exit(status);
    __builtin_unreachable();
}

static void hook_abort(void) {
    log_term_site("C_ABORT", (uintptr_t)__builtin_return_address(0), -1);
    if (orig_abort) orig_abort();
    __builtin_unreachable();
}

static void hook_abort_with_payload(uint32_t ns, uint64_t code, void *p, uint32_t psize,
                                    const char *reason, uint64_t flags) {
    log_term_site("C_ABORT_PL", (uintptr_t)__builtin_return_address(0), (int)code);
    if (orig_abort_with_payload) orig_abort_with_payload(ns, code, p, psize, reason, flags);
}

static int hook_kill(pid_t pid, int sig) {
    if (sig != 0 && (pid == getpid() || pid <= 0)) {
        log_term_site("C_KILL", (uintptr_t)__builtin_return_address(0), sig);
    }
    return orig_kill ? orig_kill(pid, sig) : -1;
}

static int hook_pthread_kill(pthread_t thread, int sig) {
    if (sig != 0) {
        log_term_site("C_PKILL", (uintptr_t)__builtin_return_address(0), sig);
    }
    return orig_pthread_kill ? orig_pthread_kill(thread, sig) : EINVAL;
}

static bool is_restricted_mach_service(const char *name) {
    if (!name || !name[0]) return false;
    if (strncmp(name, "cy:", 3) == 0 || strncmp(name, "lh:", 3) == 0 ||
        strncmp(name, "rbs:", 4) == 0) {
        return true;
    }
    static const char *const kSub[] = {
        "org.coolstar", "org.saurik", "com.saurik", "com.opa334",
        "me.jjolano", "jailbreakd", "corenext", "ellekit", "libhooker",
        "substitute", "kr.iolate", "ws.hbang", "net.angelxwind", "tigisoftware"
    };
    for (size_t i = 0; i < sizeof(kSub) / sizeof(kSub[0]); i++) {
        if (strstr(name, kSub[i]) != NULL) return true;
    }
    return false;
}

static bool is_restricted_write_target(const char *path) {
    if (!path || !path[0]) return false;
    if (core_path_is_restricted(path)) return true;
    char norm[1024];
    if (!core_path_normalize(path, norm, sizeof(norm))) return false;
    return strncmp(norm, "/private/", 9) == 0 && strchr(norm + 9, '/') == NULL;
}

static int hook_ptrace(int request, pid_t pid, char *addr, int data) {
    if (request == CORE_PT_DENY_ATTACH) {
        log_event("BLOCK_PTRACE", "PT_DENY_ATTACH");
        return 0;
    }
    return orig_ptrace ? orig_ptrace(request, pid, addr, data) : 0;
}

static pid_t hook_getppid(void) {
    (void)orig_getppid;
    return 1;
}

static int sanitize_csops_result(int rc, pid_t pid, unsigned int ops, void *useraddr, size_t usersize) {
    if (rc == 0 && (pid == 0 || pid == getpid()) &&
        ops == CORE_CS_OPS_STATUS && useraddr && usersize >= sizeof(uint32_t)) {
        uint32_t flags = 0;
        memcpy(&flags, useraddr, sizeof(flags));
        uint32_t patched = (flags | CORE_CS_VALID) & ~CORE_CS_DEBUGGED;
        if (patched != flags) {
            memcpy(useraddr, &patched, sizeof(patched));
            log_event("CSOPS_SANITIZE", "status");
        }
    }
    return rc;
}

static int hook_csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize) {
    int rc = orig_csops ? orig_csops(pid, ops, useraddr, usersize) : -1;
    return sanitize_csops_result(rc, pid, ops, useraddr, usersize);
}

static int hook_csops_audittoken(pid_t pid, unsigned int ops, void *useraddr,
                                 size_t usersize, void *audittoken) {
    int rc = orig_csops_audittoken ? orig_csops_audittoken(pid, ops, useraddr, usersize, audittoken) : -1;
    return sanitize_csops_result(rc, pid, ops, useraddr, usersize);
}

static bool sandbox_should_deny(const char *op, int type, const char *filter_arg) {
    if (!op) return false;
    if (strcmp(op, "process-fork") == 0) return true;
    int kind = type & 0x1F;
    if (!filter_arg) return false;
    if (kind == 1) return is_restricted_write_target(filter_arg);
    if (kind == 2 || kind == 3) return is_restricted_mach_service(filter_arg);
    return false;
}

static int hook_sandbox_check(pid_t pid, const char *operation, int type, ...) {
    va_list args;
    va_start(args, type);
    int kind = type & 0x1F;
    if (kind == 0) {
        va_end(args);
        if (sandbox_should_deny(operation, type, NULL)) {
            log_event("BLOCK_SANDBOX", operation ? operation : "fork");
            return 1;
        }
        return orig_sandbox_check ? orig_sandbox_check(pid, operation, type) : 0;
    }
    const char *farg = va_arg(args, const char *);
    va_end(args);
    if (sandbox_should_deny(operation, type, (kind <= 4) ? farg : NULL)) {
        log_event("BLOCK_SANDBOX", farg ? farg : (operation ? operation : "arg"));
        return 1;
    }
    return orig_sandbox_check ? orig_sandbox_check(pid, operation, type, farg) : 0;
}

static int hook_sandbox_check_by_audit_token(audit_token_t au, const char *operation, int type, ...) {
    va_list args;
    va_start(args, type);
    bool is_self = ((pid_t)au.val[5] == getpid());
    int kind = type & 0x1F;
    if (kind == 0) {
        va_end(args);
        if (is_self && sandbox_should_deny(operation, type, NULL)) {
            log_event("BLOCK_SANDBOX_AU", operation ? operation : "fork");
            return 1;
        }
        return orig_sandbox_check_by_audit_token ? orig_sandbox_check_by_audit_token(au, operation, type) : 0;
    }
    const char *farg = va_arg(args, const char *);
    va_end(args);
    if (is_self && sandbox_should_deny(operation, type, (kind <= 4) ? farg : NULL)) {
        log_event("BLOCK_SANDBOX_AU", farg ? farg : (operation ? operation : "arg"));
        return 1;
    }
    return orig_sandbox_check_by_audit_token ? orig_sandbox_check_by_audit_token(au, operation, type, farg) : 0;
}

static int hook_bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp) {
    if (is_restricted_mach_service(service_name)) {
        static _Atomic int s_bs_logs = 0;
        if (atomic_fetch_add_explicit(&s_bs_logs, 1, memory_order_relaxed) < 8) {
            log_event("BLOCK_BOOTSTRAP", service_name);
        }
        if (sp) *sp = MACH_PORT_NULL;
        return CORE_BOOTSTRAP_NOT_PRIVILEGED;
    }
    return orig_bootstrap_look_up ? orig_bootstrap_look_up(bp, service_name, sp) : CORE_BOOTSTRAP_NOT_PRIVILEGED;
}

static int hook_bootstrap_look_up2(mach_port_t bp, const char *service_name, mach_port_t *sp,
                                   pid_t target_pid, uint64_t flags) {
    if (is_restricted_mach_service(service_name)) {
        log_event("BLOCK_BOOTSTRAP2", service_name);
        if (sp) *sp = MACH_PORT_NULL;
        return CORE_BOOTSTRAP_NOT_PRIVILEGED;
    }
    return orig_bootstrap_look_up2 ? orig_bootstrap_look_up2(bp, service_name, sp, target_pid, flags) : CORE_BOOTSTRAP_NOT_PRIVILEGED;
}

static int hook_bootstrap_look_up3(mach_port_t bp, const char *service_name, mach_port_t *sp,
                                   pid_t target_pid, const void *uuid, uint64_t flags) {
    if (is_restricted_mach_service(service_name)) {
        log_event("BLOCK_BOOTSTRAP3", service_name);
        if (sp) *sp = MACH_PORT_NULL;
        return CORE_BOOTSTRAP_NOT_PRIVILEGED;
    }
    return orig_bootstrap_look_up3 ? orig_bootstrap_look_up3(bp, service_name, sp, target_pid, uuid, flags) : CORE_BOOTSTRAP_NOT_PRIVILEGED;
}

static int hook_bootstrap_check_in(mach_port_t bp, const char *service_name, mach_port_t *sp) {
    if (is_restricted_mach_service(service_name)) {
        log_event("BLOCK_BOOTSTRAP_CI", service_name);
        if (sp) *sp = MACH_PORT_NULL;
        return CORE_BOOTSTRAP_NOT_PRIVILEGED;
    }
    return orig_bootstrap_check_in ? orig_bootstrap_check_in(bp, service_name, sp) : CORE_BOOTSTRAP_NOT_PRIVILEGED;
}

static int hook_bootstrap_check_in2(mach_port_t bp, const char *service_name, mach_port_t *sp, uint64_t flags) {
    if (is_restricted_mach_service(service_name)) {
        log_event("BLOCK_BOOTSTRAP_CI2", service_name);
        if (sp) *sp = MACH_PORT_NULL;
        return CORE_BOOTSTRAP_NOT_PRIVILEGED;
    }
    return orig_bootstrap_check_in2 ? orig_bootstrap_check_in2(bp, service_name, sp, flags) : CORE_BOOTSTRAP_NOT_PRIVILEGED;
}

static mach_msg_return_t hook_mach_msg(mach_msg_header_t *msg, mach_msg_option_t option,
                                       mach_msg_size_t send_size, mach_msg_size_t rcv_size,
                                       mach_port_name_t rcv_name, mach_msg_timeout_t timeout,
                                       mach_port_name_t notify) {
    static _Atomic uintptr_t c_jb_pending_key = 0;
    if (msg && (option & MACH_SEND_MSG) && send_size >= sizeof(mach_msg_header_t) + 16U) {
        const uint64_t *body = (const uint64_t *)((const uint8_t *)msg + sizeof(mach_msg_header_t));
        if (body[0] == CORE_JBSERVER_MAGIC) {
            atomic_store_explicit(&c_jb_pending_key, hook_thread_key(), memory_order_release);
            log_event("BLOCK_MACH_JBPROBE", "send");
            if (!(option & MACH_RCV_MSG)) {
                return MACH_MSG_SUCCESS;
            }
        }
    }
    if (msg && (option & MACH_RCV_MSG) &&
        atomic_load_explicit(&c_jb_pending_key, memory_order_acquire) == hook_thread_key()) {
        atomic_store_explicit(&c_jb_pending_key, 0, memory_order_release);
        if (rcv_size >= sizeof(mach_msg_header_t) + 24U) {
            msg->msgh_bits = 0;
            msg->msgh_size = sizeof(mach_msg_header_t) + 24U;
            msg->msgh_remote_port = MACH_PORT_NULL;
            msg->msgh_local_port = MACH_PORT_NULL;
            uint64_t *body = (uint64_t *)((uint8_t *)msg + sizeof(mach_msg_header_t));
            body[0] = CORE_JBSERVER_MAGIC;
            body[1] = 0;
            body[2] = (uint64_t)-1;
            return MACH_MSG_SUCCESS;
        }
        return MACH_RCV_TOO_LARGE;
    }
    return orig_mach_msg(msg, option, send_size, rcv_size, rcv_name, timeout, notify);
}

static void *hook_xpc_connection_create_mach_service(const char *name, void *targetq, uint64_t flags) {
    if (is_restricted_mach_service(name)) {
        log_event("BLOCK_XPC_CREATE", name);
        char anon[64];
        snprintf(anon, sizeof(anon), "cn-unavail-%d", (int)getpid());
        return orig_xpc_connection_create_mach_service(anon, targetq, flags);
    }
    return orig_xpc_connection_create_mach_service(name, targetq, flags);
}

static void hook_xpc_connection_activate(void *conn) {
    if (orig_xpc_connection_activate) orig_xpc_connection_activate(conn);
}

static void hook_xpc_connection_resume(void *conn) {
    if (orig_xpc_connection_resume) orig_xpc_connection_resume(conn);
}

static void hook_xpc_connection_cancel(void *conn) {
    if (orig_xpc_connection_cancel) orig_xpc_connection_cancel(conn);
}

static kern_return_t hook_task_for_pid(mach_port_name_t target_tport, int pid, mach_port_name_t *t) {
    if (pid != (int)getpid()) {
        log_event("BLOCK_TASK_FOR_PID", "ext");
        if (t) *t = MACH_PORT_NULL;
        return KERN_FAILURE;
    }
    return orig_task_for_pid(target_tport, pid, t);
}

static kern_return_t hook_host_get_special_port(host_priv_t host_priv, int node, int which, mach_port_t *port) {
    kern_return_t r = orig_host_get_special_port(host_priv, node, which, port);
    if (r == KERN_SUCCESS && which == HOST_PRIV_PORT) {
        log_event("BLOCK_HOST_SPECIAL", "HOST_PRIV_PORT");
        if (port && *port != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *port);
            *port = MACH_PORT_NULL;
        }
        return KERN_FAILURE;
    }
    return r;
}

static kern_return_t hook_task_get_special_port(task_inspect_t task, int which_port, mach_port_t *special_port) {
    kern_return_t r = orig_task_get_special_port(task, which_port, special_port);
    if (r == KERN_SUCCESS && which_port != TASK_BOOTSTRAP_PORT && which_port != TASK_ACCESS_PORT) {
        log_event("BLOCK_TASK_SPECIAL", "elevated");
        if (special_port && *special_port != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *special_port);
            *special_port = MACH_PORT_NULL;
        }
        return KERN_FAILURE;
    }
    return r;
}

static int hook_proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize) {
    int r = orig_proc_pidinfo ? orig_proc_pidinfo(pid, flavor, arg, buffer, buffersize) : -1;
    if (r > 0 && buffer) {
        core_scrub_proc_info(pid, (int)getpid(), flavor, buffer, r);
    }
    return r;
}

static int hook_proc_pidpath(int pid, void *buffer, uint32_t buffersize) {
    int r = orig_proc_pidpath ? orig_proc_pidpath(pid, buffer, buffersize) : 0;
    if (r > 0 && buffer && core_objc_is_hidden_image_path((const char *)buffer)) {
        memset(buffer, 0, buffersize);
        errno = ESRCH;
        return 0;
    }
    return r;
}

static int hook_proc_regionfilename(int pid, uint64_t address, void *buffer, uint32_t buffersize) {
    int r = orig_proc_regionfilename ? orig_proc_regionfilename(pid, address, buffer, buffersize) : 0;
    if (r > 0 && buffer && core_objc_is_hidden_image_path((const char *)buffer)) {
        ((char *)buffer)[0] = '\0';
        return 0;
    }
    return r;
}

static bool addr_is_hidden_image(const void *fn) {
    if (!fn || !orig_dladdr) return false;
    Dl_info di;
    if (orig_dladdr(fn, &di) != 0 && di.dli_fname) {
        return core_objc_is_hidden_image_path(di.dli_fname);
    }
    return false;
}

static int hook_sigaction(int sig, const struct sigaction *act, struct sigaction *oact) {
    int r = orig_sigaction(sig, act, oact);
    if (r == 0 && oact) {
        const void *prev = (oact->sa_flags & SA_SIGINFO)
                               ? (const void *)oact->sa_sigaction
                               : (const void *)oact->sa_handler;
        if (prev != (const void *)SIG_DFL && prev != (const void *)SIG_IGN &&
            prev != (const void *)SIG_ERR && addr_is_hidden_image(prev)) {
            oact->sa_handler = SIG_DFL;
            oact->sa_flags = 0;
            memset(&oact->sa_mask, 0, sizeof(oact->sa_mask));
        }
    }
    return r;
}

static void (*hook_signal(int sig, void (*func)(int)))(int) {
    void (*prev)(int) = orig_signal(sig, func);
    if (prev != SIG_DFL && prev != SIG_IGN && prev != SIG_ERR &&
        addr_is_hidden_image((const void *)prev)) {
        return SIG_DFL;
    }
    return prev;
}

static bool sec_is_own_executable(const void *code) {
    if (!code || !orig_SecCodeCopyPath) return false;
    CFURLRef url = NULL;
    if (orig_SecCodeCopyPath(code, 0, &url) != 0 || !url) return false;
    char raw[1024];
    bool own = false;
    if (CFURLGetFileSystemRepresentation(url, true, (UInt8 *)raw, sizeof(raw))) {
        char canon[1024];
        const char *p = (orig_realpath && orig_realpath(raw, canon)) ? canon : raw;
        if (g_own_exec_path[0] && strcmp(p, g_own_exec_path) == 0) own = true;
        else if (g_own_bundle_path[0] && strcmp(p, g_own_bundle_path) == 0) own = true;
    }
    CFRelease(url);
    return own;
}

static int32_t hook_SecCodeCheckValidity(const void *code, uint32_t flags, const void *req) {
    int32_t rc = orig_SecCodeCheckValidity(code, flags, req);
    if (rc != 0 && sec_is_own_executable(code)) {
        log_event("SPOOF_SEC_VALID", "SecCodeCheckValidity");
        return 0;
    }
    return rc;
}

static int32_t hook_SecStaticCodeCheckValidity(const void *code, uint32_t flags, const void *req) {
    int32_t rc = orig_SecStaticCodeCheckValidity(code, flags, req);
    if (rc != 0 && sec_is_own_executable(code)) {
        log_event("SPOOF_SEC_VALID", "SecStaticCodeCheckValidity");
        return 0;
    }
    return rc;
}

static int32_t hook_SecStaticCodeCheckValidityWithErrors(const void *code, uint32_t flags,
                                                         const void *req, CFErrorRef *errors) {
    int32_t rc = orig_SecStaticCodeCheckValidityWithErrors(code, flags, req, errors);
    if (rc != 0 && sec_is_own_executable(code)) {
        log_event("SPOOF_SEC_VALID", "SecStaticCodeCheckValidityWithErrors");
        if (errors && *errors) {
            CFRelease(*errors);
            *errors = NULL;
        }
        return 0;
    }
    return rc;
}

#define CORE_DYLD_MAX_INFOS 2048
#define CORE_DYLD_MAX_UUIDS 512
static pthread_mutex_t g_dyld_sync_lock = PTHREAD_MUTEX_INITIALIZER;
static struct dyld_all_image_infos *g_all_infos = NULL;
static size_t g_all_infos_sz = 0;
static struct dyld_all_image_infos *g_dyld_mirror = NULL;
static struct dyld_image_info g_filt_infos[2][CORE_DYLD_MAX_INFOS];
static struct dyld_uuid_info g_filt_uuids[2][CORE_DYLD_MAX_UUIDS];
static int g_filt_buf_idx = 0;

static bool contains_addr(const uintptr_t *arr, size_t cnt, uintptr_t v) {
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i] == v) return true;
    }
    return false;
}

void core_dyld_sync_all_image_infos(void) {
    if (!orig_task_info) return;
    if (orig_access && orig_access("/tmp/cn_skip_dyld_infos", F_OK) == 0) return;

    pthread_mutex_lock(&g_dyld_sync_lock);
    if (!g_all_infos) {
        task_dyld_info_data_t ti;
        mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
        if (orig_task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&ti, &cnt) == KERN_SUCCESS &&
            cnt >= TASK_DYLD_INFO_COUNT &&
            ti.all_image_info_addr >= 0x100000000ULL &&
            ti.all_image_info_size >= sizeof(uint32_t) * 4) {
            g_all_infos = (struct dyld_all_image_infos *)(uintptr_t)ti.all_image_info_addr;
            g_all_infos_sz = (size_t)ti.all_image_info_size;
        }
    }

    struct dyld_all_image_infos *ai = g_all_infos;
    if (!ai || !ai->infoArray || ai->infoArrayCount == 0) {
        pthread_mutex_unlock(&g_dyld_sync_lock);
        return;
    }

    /* Rebuild only when dyld has not already pointed to our filtered array. */
    if (ai->infoArray != g_filt_infos[0] && ai->infoArray != g_filt_infos[1]) {
        uint32_t raw_cnt = ai->infoArrayCount;
        uint64_t raw_ci = (ai->version >= 16) ? (uint64_t)ai->compact_dyld_image_info_addr : 0;
        if (raw_cnt <= CORE_DYLD_MAX_INFOS) {
            int next_idx = 1 - g_filt_buf_idx;
            const struct dyld_image_info *src = ai->infoArray;
            uintptr_t hidden_addrs[32];
            size_t n_hidden = 0;
            uint32_t kept = 0;

            for (uint32_t i = 0; i < raw_cnt; i++) {
                if (src[i].imageFilePath && core_objc_is_hidden_image_path(src[i].imageFilePath)) {
                    if (n_hidden < 32) {
                        hidden_addrs[n_hidden++] = core_strip_ptr(src[i].imageLoadAddress);
                    }
                    continue;
                }
                g_filt_infos[next_idx][kept++] = src[i];
            }

            uint32_t kept_u = 0;
            if (ai->uuidArray && ai->uuidArrayCount > 0 && ai->uuidArrayCount <= CORE_DYLD_MAX_UUIDS) {
                const struct dyld_uuid_info *usrc = ai->uuidArray;
                for (uintptr_t i = 0; i < ai->uuidArrayCount; i++) {
                    uintptr_t la = core_strip_ptr(usrc[i].imageLoadAddress);
                    if (contains_addr(hidden_addrs, n_hidden, la)) continue;
                    g_filt_uuids[next_idx][kept_u++] = usrc[i];
                }
            }

            g_filt_buf_idx = next_idx;
            if (!g_dyld_mirror) {
                vm_address_t ma = 0;
                if (vm_allocate(mach_task_self(), &ma, (vm_size_t)vm_page_size, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                    g_dyld_mirror = (struct dyld_all_image_infos *)(uintptr_t)ma;
                }
            }
            if (g_dyld_mirror) {
                size_t cp_sz = (g_all_infos_sz > 0 && g_all_infos_sz < sizeof(*g_dyld_mirror))
                                   ? g_all_infos_sz
                                   : sizeof(*g_dyld_mirror);
                memset(g_dyld_mirror, 0, sizeof(*g_dyld_mirror));
                memcpy(g_dyld_mirror, ai, cp_sz);
                g_dyld_mirror->infoArrayCount = kept;
                g_dyld_mirror->infoArray = g_filt_infos[next_idx];
                if (ai->uuidArray) {
                    g_dyld_mirror->uuidArrayCount = kept_u;
                    g_dyld_mirror->uuidArray = kept_u ? g_filt_uuids[next_idx] : NULL;
                }
                g_dyld_mirror->dyldAllImageInfosAddress = g_dyld_mirror;
                if (g_dyld_mirror->version >= 16) {
                    g_dyld_mirror->compact_dyld_image_info_addr = 0;
                    g_dyld_mirror->compact_dyld_image_info_size = 0;
                }
            }

            mach_vm_size_t psz = (mach_vm_size_t)vm_page_size;
            vm_address_t page = (vm_address_t)((uintptr_t)ai & ~(uintptr_t)(psz - 1));
            vm_region_basic_info_data_64_t rinfo;
            mach_msg_type_number_t rcnt = VM_REGION_BASIC_INFO_COUNT_64;
            vm_address_t rbase = page;
            vm_size_t rsz = 0;
            mach_port_t obj = MACH_PORT_NULL;
            vm_prot_t restore_prot = VM_PROT_READ;
            if (vm_region_64(mach_task_self(), &rbase, &rsz, VM_REGION_BASIC_INFO_64,
                             (vm_region_info_t)&rinfo, &rcnt, &obj) == KERN_SUCCESS) {
                restore_prot = rinfo.protection;
                if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
            }
            if (g_vmg) core_vm_guard_enter_internal(g_vmg);
            if (vm_protect(mach_task_self(), page, (vm_size_t)psz, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                ai->infoArrayCount = kept;
                ai->infoArray = g_filt_infos[next_idx];
                if (ai->uuidArray) {
                    ai->uuidArrayCount = kept_u;
                    ai->uuidArray = kept_u ? g_filt_uuids[next_idx] : NULL;
                }
                if (ai->version >= 16) {
                    ai->compact_dyld_image_info_addr = 0;
                    ai->compact_dyld_image_info_size = 0;
                }
                vm_protect(mach_task_self(), page, (vm_size_t)psz, FALSE, restore_prot);
                {
                    char msg[160];
                    snprintf(msg, sizeof(msg), "ai=%p dyld=%p ci=%#llx raw=%u kept=%u nh=%zu mir=%p arr=%p",
                             (void *)ai, (void *)ai->dyldImageLoadAddress,
                             (unsigned long long)raw_ci, raw_cnt, kept, n_hidden,
                             (void *)g_dyld_mirror, (void *)ai->infoArray);
                    log_event("DYLD_SYNC_OK", msg);
                }
            } else {
                char msg[96];
                snprintf(msg, sizeof(msg), "ai=%p arr=%p mir=%p", (void *)ai, (void *)ai->infoArray, (void *)g_dyld_mirror);
                log_event("DYLD_SYNC_RO", msg);
            }
            if (g_vmg) core_vm_guard_leave_internal(g_vmg);
        }
    }
    pthread_mutex_unlock(&g_dyld_sync_lock);
}

static kern_return_t hook_task_info(task_name_t target_task, task_flavor_t flavor,
                                    task_info_t task_info_out, mach_msg_type_number_t *task_info_count) {
    kern_return_t kr = orig_task_info(target_task, flavor, task_info_out, task_info_count);
    if (kr == KERN_SUCCESS && flavor == TASK_DYLD_INFO && target_task == mach_task_self() &&
        task_info_out && task_info_count && *task_info_count >= TASK_DYLD_INFO_COUNT &&
        g_dyld_mirror && g_dyld_mirror->infoArray != NULL) {
        task_dyld_info_data_t *td = (task_dyld_info_data_t *)task_info_out;
        td->all_image_info_addr = (mach_vm_address_t)(uintptr_t)g_dyld_mirror;
    }
    return kr;
}

static kern_return_t hook_task_set_exception_ports(task_t task,
                                                   exception_mask_t exception_mask,
                                                   mach_port_t new_port,
                                                   exception_behavior_t behavior,
                                                   thread_state_flavor_t new_flavor) {
    if (task == mach_task_self() &&
        (exception_mask & EXC_MASK_BREAKPOINT) &&
        is_caller_external((uintptr_t)__builtin_return_address(0)) &&
        core_svc_hw_active()) {
        exception_mask_t filtered = exception_mask & ~(exception_mask_t)EXC_MASK_BREAKPOINT;
        log_event("EXC_PORT_KEEP", "task_set_exception_ports");
        if (filtered == 0) return KERN_SUCCESS;
        exception_mask = filtered;
    }
    return orig_task_set_exception_ports(task, exception_mask, new_port, behavior, new_flavor);
}

static kern_return_t hook_task_swap_exception_ports(task_t task,
                                                    exception_mask_t exception_mask,
                                                    mach_port_t new_port,
                                                    exception_behavior_t behavior,
                                                    thread_state_flavor_t new_flavor,
                                                    exception_mask_array_t masks,
                                                    mach_msg_type_number_t *masksCnt,
                                                    exception_handler_array_t old_handlers,
                                                    exception_behavior_array_t old_behaviors,
                                                    exception_flavor_array_t old_flavors) {
    if (task == mach_task_self() &&
        (exception_mask & EXC_MASK_BREAKPOINT) &&
        is_caller_external((uintptr_t)__builtin_return_address(0)) &&
        core_svc_hw_active()) {
        exception_mask_t filtered = exception_mask & ~(exception_mask_t)EXC_MASK_BREAKPOINT;
        log_event("EXC_PORT_KEEP", "task_swap_exception_ports");
        if (filtered == 0) {
            if (masksCnt) *masksCnt = 0;
            return KERN_SUCCESS;
        }
        exception_mask = filtered;
    }
    return orig_task_swap_exception_ports(task, exception_mask, new_port, behavior, new_flavor,
                                          masks, masksCnt, old_handlers, old_behaviors, old_flavors);
}

static int hook___mac_syscall(const char *policy, int call, void *arg) {
    if (!is_tweak_loading_thread() && policy && strcmp(policy, "Sandbox") == 0 && call == 2 &&
        (uintptr_t)arg >= 0x100000000ULL) {
        const uint64_t *blk = (const uint64_t *)arg;
        const char *op = (blk[2] >= 0x100000000ULL) ? (const char *)(uintptr_t)blk[2] : NULL;
        const char *path = (blk[4] >= 0x100000000ULL) ? (const char *)(uintptr_t)blk[4] : NULL;
        if (op && strncmp(op, "file-", 5) == 0 && path && core_path_is_restricted(path)) {
            if (blk[0] >= 0x100000000ULL) {
                uint32_t *res = (uint32_t *)(uintptr_t)blk[0];
                *res = ENOENT;
            }
            log_event("BLOCK_MAC_SYSCALL", path);
            return 0;
        }
    }
    return orig___mac_syscall ? orig___mac_syscall(policy, call, arg) : -1;
}

static int hook_connect(int socket, const struct sockaddr *address, socklen_t address_len) {
    if (!hook_is_active() && address && is_caller_external((uintptr_t)__builtin_return_address(0)) &&
        core_sockaddr_is_restricted_probe(address, (uint32_t)address_len)) {
        log_event("BLOCK_CONNECT", "27042");
        raw_errno_set(ECONNREFUSED);
        return -1;
    }
    return orig_connect ? orig_connect(socket, address, address_len) : -1;
}

static int hook_getifaddrs(struct ifaddrs **ifap) {
    if (!hook_is_active()) {
        uintptr_t caller = (uintptr_t)__builtin_return_address(0);
        if (is_caller_external(caller)) {
            core_svc_on_ifaddrs_probe(caller);
        }
    }
    return orig_getifaddrs ? orig_getifaddrs(ifap) : -1;
}

static void hook_freeifaddrs(struct ifaddrs *ifap) {
    if (orig_freeifaddrs) {
        orig_freeifaddrs(ifap);
    }
    if (!hook_is_active()) {
        uintptr_t caller = (uintptr_t)__builtin_return_address(0);
        if (is_caller_external(caller)) {
            core_svc_on_freeifaddrs_probe(caller);
        }
    }
}

static Class hook_objc_getClass(const char *name) {
    Class c = orig_objc_getClass(name);
    return (c && core_objc_is_hidden_class(c)) ? Nil : c;
}

static Class hook_objc_lookUpClass(const char *name) {
    Class c = orig_objc_lookUpClass(name);
    return (c && core_objc_is_hidden_class(c)) ? Nil : c;
}

static Class hook_objc_getMetaClass(const char *name) {
    Class c = orig_objc_getMetaClass(name);
    return (c && core_objc_is_hidden_class(c)) ? Nil : c;
}

static Class hook_NSClassFromString(NSString *name) {
    Class c = orig_NSClassFromString(name);
    return (c && core_objc_is_hidden_class(c)) ? Nil : c;
}

static IMP hook_class_getMethodImplementation(Class cls, SEL name) {
    IMP imp = orig_class_getMethodImplementation ? orig_class_getMethodImplementation(cls, name) : NULL;
    if (imp && g_prof.dlsym_stealth && is_caller_external((uintptr_t)__builtin_return_address(0))) {
        const void *orig = core_objc_lookup_orig_imp((const void *)imp);
        if (orig) return (IMP)orig;
    }
    return imp;
}

static IMP hook_method_getImplementation(Method m) {
    IMP imp = orig_method_getImplementation ? orig_method_getImplementation(m) : NULL;
    if (imp && g_prof.dlsym_stealth && is_caller_external((uintptr_t)__builtin_return_address(0))) {
        const void *orig = core_objc_lookup_orig_imp((const void *)imp);
        if (orig) return (IMP)orig;
    }
    return imp;
}

static void hook_dyld_register_func_for_add_image(core_add_image_cb_t func) {
    if (!orig_dyld_register_func_for_add_image || !func) return;
    uint32_t idx = __atomic_fetch_add(&g_add_img_cb_count, 1, __ATOMIC_RELAXED);
    if (idx < CORE_MAX_ADD_IMG_CBS) {
        g_add_img_cbs[idx] = func;
        orig_dyld_register_func_for_add_image(g_add_img_proxies[idx]);
    } else {
        orig_dyld_register_func_for_add_image(func);
    }
}

typedef struct {
    const char *raw_sym;
    void *replacement;
    uintptr_t orig_addr;
} core_rebind_entry_t;

static void *hook_dlsym(void *handle, const char *symbol);
static int hook_dladdr(const void *addr, Dl_info *info);

#if defined(__arm64__) || defined(__aarch64__)
#include <mach/arm/thread_status.h>
extern kern_return_t thread_get_state(thread_read_t target_act, thread_state_flavor_t flavor,
                                      thread_state_t old_state, mach_msg_type_number_t *old_stateCnt);
extern kern_return_t task_get_state(task_read_t target_task, thread_state_flavor_t flavor,
                                    thread_state_t old_state, mach_msg_type_number_t *old_stateCnt);
static kern_return_t (*orig_thread_get_state)(thread_read_t, thread_state_flavor_t,
                                              thread_state_t, mach_msg_type_number_t *) = NULL;
static kern_return_t (*orig_task_get_state)(task_read_t, thread_state_flavor_t,
                                            thread_state_t, mach_msg_type_number_t *) = NULL;
static kern_return_t hook_thread_get_state(thread_read_t t, thread_state_flavor_t f,
                                           thread_state_t s, mach_msg_type_number_t *c);
static kern_return_t hook_task_get_state(task_read_t t, thread_state_flavor_t f,
                                         thread_state_t s, mach_msg_type_number_t *c);
#endif

static bool hook_os_log_type_enabled(void *oslog, uint8_t type) {
    if (raw_access("/tmp/cn_trace_api", F_OK) == 0 &&
        is_caller_external((uintptr_t)__builtin_return_address(0))) {
        return true;
    }
    return orig_os_log_type_enabled ? orig_os_log_type_enabled(oslog, type) : false;
}

static void hook_os_log_impl(void *dso, void *log, uint8_t type,
                             const char *format, uint8_t *buf, uint32_t size) {
    if (format && g_diag && raw_access("/tmp/cn_trace_api", F_OK) == 0 && !hook_is_active()) {
        int slot = hook_enter();
        uintptr_t ra = (uintptr_t)__builtin_return_address(0);
        Dl_info di;
        memset(&di, 0, sizeof(di));
        uintptr_t match_pc = 0;
        if (orig_dladdr && orig_dladdr((const void *)core_strip_u64((uint64_t)ra), &di) &&
            di.dli_fname && (strstr(di.dli_fname, ".app/") != NULL || strstr(di.dli_fname, ".framework/") != NULL)) {
            match_pc = (uintptr_t)core_strip_u64((uint64_t)ra);
        } else if (orig_dladdr) {
            NSArray<NSNumber *> *addrs = [NSThread callStackReturnAddresses];
            NSUInteger lim = [addrs count] < 7 ? [addrs count] : 7;
            for (NSUInteger fi = 1; fi < lim; fi++) {
                uintptr_t fp = (uintptr_t)core_strip_u64((uint64_t)[addrs[fi] unsignedLongLongValue]);
                Dl_info fdi;
                memset(&fdi, 0, sizeof(fdi));
                if (orig_dladdr((const void *)fp, &fdi) && fdi.dli_fname &&
                    (strstr(fdi.dli_fname, ".app/") != NULL || strstr(fdi.dli_fname, ".framework/") != NULL)) {
                    di = fdi;
                    match_pc = fp;
                    break;
                }
            }
        }
        if (match_pc != 0 && di.dli_fname && di.dli_fbase) {
            const char *bn = strrchr(di.dli_fname, '/');
            bn = bn ? bn + 1 : di.dli_fname;
            char arg0[96] = "";
            if (buf && size >= 12) {
                uint32_t off = 2;
                while (off + 2 <= size && arg0[0] == '\0') {
                    uint8_t desc = buf[off];
                    uint8_t asz = buf[off + 1];
                    uint8_t kind = (desc >> 4) & 0xfU;
                    off += 2;
                    if (off + asz > size) break;
                    if ((kind == 2U || kind == 3U) && asz == 8U) {
                        uint64_t ptr = 0;
                        memcpy(&ptr, buf + off, 8);
                        if (ptr >= 0x100000000ULL) {
                            char tmp[96];
                            vm_size_t got = 0;
                            if (vm_read_overwrite(mach_task_self(), (vm_address_t)ptr,
                                                  sizeof(tmp) - 1, (vm_address_t)tmp, &got) == KERN_SUCCESS && got > 0) {
                                tmp[got < sizeof(tmp) ? got : sizeof(tmp) - 1] = '\0';
                                if ((uint8_t)tmp[0] >= 0x20U && (uint8_t)tmp[0] < 0x7fU) {
                                    snprintf(arg0, sizeof(arg0), "%.80s", tmp);
                                }
                            }
                        }
                    }
                    off += asz;
                }
            }
            if (strstr(arg0, "ResultNavShowBlock") == NULL) {
                char msg[CORE_DIAG_LINE_MAX];
                snprintf(msg, sizeof(msg), "%s +%#lx | %.80s | %.80s",
                         bn, (unsigned long)(match_pc - (uintptr_t)di.dli_fbase),
                         format ? format : "", arg0);
                log_event("OSLOG", msg);
                core_next_flush_diag_now();
            }
        }
        hook_leave(slot);
    }
    if (orig_os_log_impl) {
        orig_os_log_impl(dso, log, type, format, buf, size);
    }
}

static const core_rebind_entry_t *get_rebind_table(size_t *out_cnt) {
    static core_rebind_entry_t tbl[128];
    static size_t s_cnt = 0;
    static bool ready = false;
    if (!ready) {
        size_t i = 0;
#define ADD_RB(sym, repl, orig) do { \
    if (i < (sizeof(tbl) / sizeof(tbl[0]))) { \
        tbl[i++] = (core_rebind_entry_t){ (sym), (orig) ? (void *)(repl) : NULL, core_strip_ptr((const void *)(orig)) }; \
    } \
} while (0)
        ADD_RB("_access", hook_access, orig_access);
        ADD_RB("_stat", hook_stat, orig_stat);
        ADD_RB("_lstat", hook_lstat, orig_lstat);
        ADD_RB("_open", hook_open, orig_open);
        ADD_RB("_openat", hook_openat, orig_openat);
        bool skip_ff = (raw_access("/tmp/cn_skip_ff", F_OK) == 0);
        tbl[i++] = (core_rebind_entry_t){ "_fopen", skip_ff ? NULL : (void *)hook_fopen, core_strip_ptr((const void *)orig_fopen) };
        tbl[i++] = (core_rebind_entry_t){ "_opendir", skip_ff ? NULL : (void *)hook_opendir, core_strip_ptr((const void *)orig_opendir) };
        tbl[i++] = (core_rebind_entry_t){ "___opendir2", skip_ff ? NULL : (void *)hook___opendir2, core_strip_ptr((const void *)orig___opendir2) };
        tbl[i++] = (core_rebind_entry_t){ "_readdir", skip_ff ? NULL : (void *)hook_readdir, core_strip_ptr((const void *)orig_readdir) };
        tbl[i++] = (core_rebind_entry_t){ "_readdir_r", skip_ff ? NULL : (void *)hook_readdir_r, core_strip_ptr((const void *)orig_readdir_r) };
        tbl[i++] = (core_rebind_entry_t){ "_closedir", skip_ff ? NULL : (void *)hook_closedir, core_strip_ptr((const void *)orig_closedir) };
        tbl[i++] = (core_rebind_entry_t){ "_readlink", skip_ff ? NULL : (void *)hook_readlink, core_strip_ptr((const void *)orig_readlink) };
        tbl[i++] = (core_rebind_entry_t){ "_fork", skip_ff ? NULL : (void *)hook_fork, core_strip_ptr((const void *)orig_fork) };
        ADD_RB("_faccessat", hook_faccessat, orig_faccessat);
        ADD_RB("_unmount", hook_unmount, orig_unmount);
        ADD_RB("_pathconf", hook_pathconf, orig_pathconf);
        ADD_RB("_utimes", hook_utimes, orig_utimes);
        ADD_RB("_realpath$DARWIN_EXTSN", hook_realpath, orig_realpath);
        ADD_RB("_getfsstat", hook_getfsstat, orig_getfsstat);
        ADD_RB("_getfsstat64", hook_getfsstat64, orig_getfsstat64);
        ADD_RB("_getmntinfo", hook_getmntinfo, orig_getmntinfo);
        ADD_RB("_getmntinfo$INODE64", hook_getmntinfo64, orig_getmntinfo64);
        ADD_RB("_getmntinfo64", hook_getmntinfo64, orig_getmntinfo64);
        ADD_RB("_statfs", hook_statfs, orig_statfs);
        ADD_RB("_statfs64", hook_statfs64, orig_statfs64);
        ADD_RB("_sysctl", hook_sysctl, orig_sysctl);
        ADD_RB("___sysctl", hook_sysctl, orig_sysctl);
        ADD_RB("_sysctlbyname", hook_sysctlbyname, orig_sysctlbyname);
#if defined(__arm64__) || defined(__aarch64__)
        if (!orig_thread_get_state) orig_thread_get_state = thread_get_state;
        if (!orig_task_get_state) orig_task_get_state = task_get_state;
        ADD_RB("_thread_get_state", hook_thread_get_state, orig_thread_get_state);
        ADD_RB("_task_get_state", hook_task_get_state, orig_task_get_state);
#endif
        ADD_RB("_vm_protect", hook_vm_protect, orig_vm_protect);
        ADD_RB("_vm_region_64", hook_vm_region_64, orig_vm_region_64);
        ADD_RB("_vm_region_recurse_64", hook_vm_region_recurse_64, orig_vm_region_recurse_64);
        ADD_RB("_mach_vm_region", hook_mach_vm_region, orig_mach_vm_region);
        ADD_RB("_mach_vm_region_recurse", hook_mach_vm_region_recurse, orig_mach_vm_region_recurse);
        ADD_RB("_mprotect", hook_mprotect, orig_mprotect);
        ADD_RB("_dlsym", hook_dlsym, orig_dlsym);
        ADD_RB("_dladdr", hook_dladdr, orig_dladdr);
        ADD_RB("_dlopen", hook_dlopen, orig_dlopen);
        ADD_RB("_xpc_pipe_routine", hook_xpc_pipe_routine, orig_xpc_pipe_routine);
        ADD_RB("_xpc_pipe_routine_with_flags", hook_xpc_pipe_routine_with_flags, orig_xpc_pipe_routine_with_flags);
        ADD_RB("__dyld_image_count", hook_dyld_image_count, orig_dyld_image_count);
        ADD_RB("__dyld_get_image_name", hook_dyld_get_image_name, orig_dyld_get_image_name);
        ADD_RB("__dyld_get_image_header", hook_dyld_get_image_header, orig_dyld_get_image_header);
        ADD_RB("__dyld_get_image_vmaddr_slide", hook_dyld_get_image_vmaddr_slide, orig_dyld_get_image_vmaddr_slide);
        bool skip_ai = (raw_access("/tmp/cn_skip_addimg", F_OK) == 0);
        tbl[i++] = (core_rebind_entry_t){ "__dyld_register_func_for_add_image", skip_ai ? NULL : (void *)hook_dyld_register_func_for_add_image, core_strip_ptr((const void *)orig_dyld_register_func_for_add_image) };
        ADD_RB("_dyld_has_inserted_or_interposing_libraries", hook_dyld_has_inserted_or_interposing_libraries, orig_dyld_has_inserted_or_interposing_libraries);
        ADD_RB("_getenv", hook_getenv, orig_getenv);
        ADD_RB("_UIApplicationMain", hook_UIApplicationMain, orig_UIApplicationMain);
        ADD_RB("_exit", hook_exit, orig_exit);
        ADD_RB("__exit", hook__exit, orig__exit);
        ADD_RB("_abort", hook_abort, orig_abort);
        ADD_RB("_abort_with_payload", hook_abort_with_payload, orig_abort_with_payload);
        ADD_RB("_kill", hook_kill, orig_kill);
        ADD_RB("_pthread_kill", hook_pthread_kill, orig_pthread_kill);

        /* Batch 2: Anti-debug, Mach/Bootstrap/XPC, Sandbox, Libproc, Security, ObjC runtime */
        ADD_RB("_ptrace", hook_ptrace, orig_ptrace);
        ADD_RB("_getppid", hook_getppid, orig_getppid);
        ADD_RB("_csops", hook_csops, orig_csops);
        ADD_RB("_csops_audittoken", hook_csops_audittoken, orig_csops_audittoken);
        ADD_RB("_sandbox_check", hook_sandbox_check, orig_sandbox_check);
        ADD_RB("_sandbox_check_by_audit_token", hook_sandbox_check_by_audit_token, orig_sandbox_check_by_audit_token);
        ADD_RB("_bootstrap_look_up", hook_bootstrap_look_up, orig_bootstrap_look_up);
        ADD_RB("_bootstrap_look_up2", hook_bootstrap_look_up2, orig_bootstrap_look_up2);
        ADD_RB("_bootstrap_look_up3", hook_bootstrap_look_up3, orig_bootstrap_look_up3);
        ADD_RB("_bootstrap_check_in", hook_bootstrap_check_in, orig_bootstrap_check_in);
        ADD_RB("_bootstrap_check_in2", hook_bootstrap_check_in2, orig_bootstrap_check_in2);
        ADD_RB("_mach_msg", hook_mach_msg, orig_mach_msg);
        ADD_RB("_xpc_connection_create_mach_service", hook_xpc_connection_create_mach_service, orig_xpc_connection_create_mach_service);
        ADD_RB("_xpc_connection_activate", hook_xpc_connection_activate, orig_xpc_connection_activate);
        ADD_RB("_xpc_connection_resume", hook_xpc_connection_resume, orig_xpc_connection_resume);
        ADD_RB("_xpc_connection_cancel", hook_xpc_connection_cancel, orig_xpc_connection_cancel);
        ADD_RB("_task_for_pid", hook_task_for_pid, orig_task_for_pid);
        ADD_RB("_host_get_special_port", hook_host_get_special_port, orig_host_get_special_port);
        ADD_RB("_task_get_special_port", hook_task_get_special_port, orig_task_get_special_port);
        ADD_RB("_proc_pidinfo", hook_proc_pidinfo, orig_proc_pidinfo);
        ADD_RB("_proc_pidpath", hook_proc_pidpath, orig_proc_pidpath);
        ADD_RB("_proc_regionfilename", hook_proc_regionfilename, orig_proc_regionfilename);
        ADD_RB("_sigaction", hook_sigaction, orig_sigaction);
        ADD_RB("_signal", hook_signal, orig_signal);
        ADD_RB("_SecCodeCheckValidity", hook_SecCodeCheckValidity, orig_SecCodeCheckValidity);
        ADD_RB("_SecStaticCodeCheckValidity", hook_SecStaticCodeCheckValidity, orig_SecStaticCodeCheckValidity);
        ADD_RB("_SecStaticCodeCheckValidityWithErrors", hook_SecStaticCodeCheckValidityWithErrors, orig_SecStaticCodeCheckValidityWithErrors);
        ADD_RB("_task_info", hook_task_info, orig_task_info);
        ADD_RB("_task_set_exception_ports", hook_task_set_exception_ports, orig_task_set_exception_ports);
        ADD_RB("_task_swap_exception_ports", hook_task_swap_exception_ports, orig_task_swap_exception_ports);
        ADD_RB("___mac_syscall", hook___mac_syscall, orig___mac_syscall);
        ADD_RB("_connect", hook_connect, orig_connect);
        ADD_RB("_connect$NOCANCEL", hook_connect, orig_connect);
        ADD_RB("_getifaddrs", hook_getifaddrs, orig_getifaddrs);
        ADD_RB("_freeifaddrs", hook_freeifaddrs, orig_freeifaddrs);
        ADD_RB("_objc_getClass", hook_objc_getClass, orig_objc_getClass);
        ADD_RB("_objc_lookUpClass", hook_objc_lookUpClass, orig_objc_lookUpClass);
        ADD_RB("_objc_getMetaClass", hook_objc_getMetaClass, orig_objc_getMetaClass);
        ADD_RB("_NSClassFromString", hook_NSClassFromString, orig_NSClassFromString);
        ADD_RB("_class_getMethodImplementation", hook_class_getMethodImplementation, orig_class_getMethodImplementation);
        ADD_RB("_method_getImplementation", hook_method_getImplementation, orig_method_getImplementation);
        if (orig_os_log_impl && raw_access("/tmp/cn_trace_api", F_OK) == 0) {
            ADD_RB("__os_log_impl", hook_os_log_impl, orig_os_log_impl);
            ADD_RB("__os_log_error_impl", hook_os_log_impl, orig_os_log_impl);
            ADD_RB("_os_log_type_enabled", hook_os_log_type_enabled, orig_os_log_type_enabled);
        }
        if (orig_swift_allocError && raw_access("/tmp/cn_trace_api", F_OK) == 0) {
            ADD_RB("_swift_allocError", hook_swift_allocError, orig_swift_allocError);
        }
#undef ADD_RB
        s_cnt = i;
        ready = true;
    }
    *out_cnt = s_cnt;
    return tbl;
}

static void *hook_dlsym(void *handle, const char *symbol) {
    void *res = orig_dlsym(handle, symbol);
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!res || !symbol || !is_caller_external(caller)) {
        return res;
    }
    if (raw_access("/tmp/cn_trace_dlsym", F_OK) == 0) {
        Dl_info cdi;
        memset(&cdi, 0, sizeof(cdi));
        if (orig_dladdr && orig_dladdr((const void *)caller, &cdi) && cdi.dli_fname &&
            (strstr(cdi.dli_fname, ".app/") != NULL || strstr(cdi.dli_fname, ".framework/") != NULL)) {
            char msg[128];
            const char *bn = strrchr(cdi.dli_fname, '/');
            bn = bn ? bn + 1 : cdi.dli_fname;
            uintptr_t off = caller - (uintptr_t)cdi.dli_fbase;
            snprintf(msg, sizeof(msg), "%s +%#lx %s", bn, (unsigned long)off, symbol);
            log_event("DLSYM_APP", msg);
            core_next_flush_diag_now();
        }
    }
    if (strcmp(symbol, "xpc_dictionary_set_string") == 0) {
        orig_diag_xpc_set_str = (void (*)(void *, const char *, const char *))res;
        return (void *)diag_xpc_set_str;
    }
    if (g_ps && !core_svc_is_indirect_slot_caller(caller)) {
        const core_stealth_sym_t *st = core_pointer_stealth_lookup_name(g_ps, symbol);
        if (st) return (void *)st->hook_addr;
    }
    return res;
}

static int hook_dladdr(const void *addr, Dl_info *info) {
    if (addr && g_ps && g_prof.dlsym_stealth) {
        const core_stealth_sym_t *st = core_pointer_stealth_lookup_hook(g_ps, (uintptr_t)addr);
        if (st) {
            int r = orig_dladdr(addr, info);
            if (r != 0 && info) {
                info->dli_fname = st->spoof_fname;
                info->dli_fbase = (void *)st->spoof_fbase;
                info->dli_sname = st->sym_name;
                info->dli_saddr = (void *)st->orig_addr;
            }
            return r;
        }
        const void *sw_orig = core_objc_lookup_orig_imp(addr);
        if (sw_orig) {
            return orig_dladdr(sw_orig, info);
        }
    }
    int r = orig_dladdr(addr, info);
    if (r != 0 && info && info->dli_fname && core_objc_is_hidden_image_path(info->dli_fname)) {
        memset(info, 0, sizeof(*info));
        return 0;
    }
    return r;
}

static void register_stealth_sym(const char *name, void *orig_ptr, void *hook_ptr) {
    if (!g_ps || !orig_ptr || !hook_ptr || !orig_dladdr) return;
    Dl_info di;
    if (orig_dladdr(orig_ptr, &di) && di.dli_fname) {
        core_pointer_stealth_register(g_ps, name, (uintptr_t)orig_ptr,
                                      (uintptr_t)hook_ptr, di.dli_fname, (uintptr_t)di.dli_fbase);
    }
}

void core_hooks_init(const core_profile_t *profile,
                     core_vm_guard_t *vm_guard,
                     core_sysctl_tracker_t *sysctl_tracker,
                     core_pointer_stealth_t *ptr_stealth,
                     core_diag_ring_t *diag_ring,
                     const void *self_mh) {
    g_prof = *profile;
    g_vmg = vm_guard;
    g_sct = sysctl_tracker;
    g_ps = ptr_stealth;
    g_diag = diag_ring;

    core_path_set_readlink_fn(raw_readlink_noerrno, NULL);

    if (self_mh) {
        core_rebind_image_t simg;
        core_rebind_parse_image(&simg, self_mh);
        for (uint32_t i = 0; i < simg.nseg; i++) {
            if (strncmp(simg.seg[i]->segname, "__TEXT", 6) == 0) {
                g_self_start = (uintptr_t)((intptr_t)simg.seg[i]->vmaddr + (intptr_t)simg.slide);
                g_self_end = g_self_start + (uintptr_t)simg.seg[i]->vmsize;
                break;
            }
        }
    }

    orig_dlsym = dlsym;
    orig_dladdr = dladdr;
    orig_access = access;
    orig_stat = stat;
    orig_lstat = lstat;
    orig_open = open;
    orig_openat = openat;
    orig_realpath = (char *(*)(const char *, char *))orig_dlsym(RTLD_DEFAULT, "realpath$DARWIN_EXTSN");
    if (!orig_realpath) orig_realpath = realpath;
    orig_getfsstat = getfsstat;
    orig_getfsstat64 = (int (*)(void *, int, int))orig_dlsym(RTLD_DEFAULT, "getfsstat64");
    orig_getmntinfo = (int (*)(struct statfs **, int))orig_dlsym(RTLD_DEFAULT, "getmntinfo");
    orig_getmntinfo64 = (int (*)(struct statfs **, int))orig_dlsym(RTLD_DEFAULT, "getmntinfo$INODE64");
    if (!orig_getmntinfo64) {
        orig_getmntinfo64 = (int (*)(struct statfs **, int))orig_dlsym(RTLD_DEFAULT, "getmntinfo64");
    }
    orig_statfs = statfs;
    orig_statfs64 = (int (*)(const char *, void *))orig_dlsym(RTLD_DEFAULT, "statfs64");
    orig_sysctl = sysctl;
    orig_sysctlbyname = sysctlbyname;
    orig_vm_protect = vm_protect;
    orig_vm_region_64 = (kern_return_t (*)(vm_map_read_t, vm_address_t *, vm_size_t *,
                                           vm_region_flavor_t, vm_region_info_t,
                                           mach_msg_type_number_t *, mach_port_t *))orig_dlsym(RTLD_DEFAULT, "vm_region_64");
    orig_vm_region_recurse_64 = (kern_return_t (*)(vm_map_read_t, vm_address_t *, vm_size_t *,
                                                   natural_t *, vm_region_recurse_info_t,
                                                   mach_msg_type_number_t *))orig_dlsym(RTLD_DEFAULT, "vm_region_recurse_64");
    orig_mach_vm_region = (kern_return_t (*)(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *,
                                             vm_region_flavor_t, vm_region_info_t,
                                             mach_msg_type_number_t *, mach_port_t *))orig_dlsym(RTLD_DEFAULT, "mach_vm_region");
    orig_mach_vm_region_recurse = (kern_return_t (*)(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *,
                                                     natural_t *, vm_region_recurse_info_t,
                                                     mach_msg_type_number_t *))orig_dlsym(RTLD_DEFAULT, "mach_vm_region_recurse");
    orig_mprotect = mprotect;
    orig_xpc_pipe_routine = (int (*)(void *, void *, void **))orig_dlsym(RTLD_DEFAULT, "xpc_pipe_routine");
    orig_xpc_pipe_routine_with_flags = (int (*)(void *, void *, void **, uint32_t))orig_dlsym(RTLD_DEFAULT, "xpc_pipe_routine_with_flags");
    orig_dyld_image_count = _dyld_image_count;
    orig_dyld_get_image_name = _dyld_get_image_name;
    orig_dyld_get_image_header = _dyld_get_image_header;
    orig_dyld_get_image_vmaddr_slide = _dyld_get_image_vmaddr_slide;
    orig_dyld_register_func_for_add_image = _dyld_register_func_for_add_image;
    orig_dyld_has_inserted_or_interposing_libraries = (bool (*)(void))orig_dlsym(RTLD_DEFAULT, "dyld_has_inserted_or_interposing_libraries");
    orig_dlopen = dlopen;
    orig_getenv = getenv;
    orig_fork = (pid_t (*)(void))orig_dlsym(RTLD_DEFAULT, "fork");
    orig_fopen = fopen;
    orig_opendir = (void *(*)(const char *))orig_dlsym(RTLD_DEFAULT, "opendir");
    orig___opendir2 = (void *(*)(const char *, int))orig_dlsym(RTLD_DEFAULT, "__opendir2");
    orig_readdir = (struct dirent *(*)(DIR *))orig_dlsym(RTLD_DEFAULT, "readdir");
    orig_readdir_r = (int (*)(DIR *, struct dirent *, struct dirent **))orig_dlsym(RTLD_DEFAULT, "readdir_r");
    orig_closedir = (int (*)(DIR *))orig_dlsym(RTLD_DEFAULT, "closedir");
    orig_readlink = readlink;
    orig_faccessat = (int (*)(int, const char *, int, int))orig_dlsym(RTLD_DEFAULT, "faccessat");
    orig_unmount = (int (*)(const char *, int))orig_dlsym(RTLD_DEFAULT, "unmount");
    orig_pathconf = (long (*)(const char *, int))orig_dlsym(RTLD_DEFAULT, "pathconf");
    orig_utimes = (int (*)(const char *, const struct timeval *))orig_dlsym(RTLD_DEFAULT, "utimes");
    orig_exit = (void (*)(int))orig_dlsym(RTLD_DEFAULT, "exit");
    orig__exit = (void (*)(int))orig_dlsym(RTLD_DEFAULT, "_exit");
    orig_abort = (void (*)(void))orig_dlsym(RTLD_DEFAULT, "abort");
    orig_abort_with_payload = (void (*)(uint32_t, uint64_t, void *, uint32_t, const char *, uint64_t))orig_dlsym(RTLD_DEFAULT, "abort_with_payload");
    orig_kill = (int (*)(pid_t, int))orig_dlsym(RTLD_DEFAULT, "kill");
    orig_pthread_kill = (int (*)(pthread_t, int))orig_dlsym(RTLD_DEFAULT, "pthread_kill");
    orig_UIApplicationMain = (int (*)(int, char **, void *, void *))orig_dlsym(RTLD_DEFAULT, "UIApplicationMain");
    orig_ptrace = (int (*)(int, pid_t, char *, int))orig_dlsym(RTLD_DEFAULT, "ptrace");
    orig_getppid = getppid;
    orig_csops = (int (*)(pid_t, unsigned int, void *, size_t))orig_dlsym(RTLD_DEFAULT, "csops");
    orig_csops_audittoken = (int (*)(pid_t, unsigned int, void *, size_t, void *))orig_dlsym(RTLD_DEFAULT, "csops_audittoken");
    orig_sandbox_check = (int (*)(pid_t, const char *, int, ...))orig_dlsym(RTLD_DEFAULT, "sandbox_check");
    orig_sandbox_check_by_audit_token = (int (*)(audit_token_t, const char *, int, ...))orig_dlsym(RTLD_DEFAULT, "sandbox_check_by_audit_token");
    orig_bootstrap_look_up = (int (*)(mach_port_t, const char *, mach_port_t *))orig_dlsym(RTLD_DEFAULT, "bootstrap_look_up");
    orig_bootstrap_look_up2 = (int (*)(mach_port_t, const char *, mach_port_t *, pid_t, uint64_t))orig_dlsym(RTLD_DEFAULT, "bootstrap_look_up2");
    orig_bootstrap_look_up3 = (int (*)(mach_port_t, const char *, mach_port_t *, pid_t, const void *, uint64_t))orig_dlsym(RTLD_DEFAULT, "bootstrap_look_up3");
    orig_bootstrap_check_in = (int (*)(mach_port_t, const char *, mach_port_t *))orig_dlsym(RTLD_DEFAULT, "bootstrap_check_in");
    orig_bootstrap_check_in2 = (int (*)(mach_port_t, const char *, mach_port_t *, uint64_t))orig_dlsym(RTLD_DEFAULT, "bootstrap_check_in2");
    orig_mach_msg = mach_msg;
    orig_xpc_connection_create_mach_service = (void *(*)(const char *, void *, uint64_t))orig_dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    orig_xpc_connection_activate = (void (*)(void *))orig_dlsym(RTLD_DEFAULT, "xpc_connection_activate");
    orig_xpc_connection_resume = (void (*)(void *))orig_dlsym(RTLD_DEFAULT, "xpc_connection_resume");
    orig_xpc_connection_cancel = (void (*)(void *))orig_dlsym(RTLD_DEFAULT, "xpc_connection_cancel");
    orig_task_for_pid = task_for_pid;
    orig_host_get_special_port = host_get_special_port;
    orig_task_get_special_port = task_get_special_port;
    orig_proc_pidinfo = (int (*)(int, int, uint64_t, void *, int))orig_dlsym(RTLD_DEFAULT, "proc_pidinfo");
    orig_proc_pidpath = (int (*)(int, void *, uint32_t))orig_dlsym(RTLD_DEFAULT, "proc_pidpath");
    orig_proc_regionfilename = (int (*)(int, uint64_t, void *, uint32_t))orig_dlsym(RTLD_DEFAULT, "proc_regionfilename");
    orig_sigaction = sigaction;
    orig_signal = signal;
    orig_SecCodeCheckValidity = (int32_t (*)(const void *, uint32_t, const void *))orig_dlsym(RTLD_DEFAULT, "SecCodeCheckValidity");
    orig_SecStaticCodeCheckValidity = (int32_t (*)(const void *, uint32_t, const void *))orig_dlsym(RTLD_DEFAULT, "SecStaticCodeCheckValidity");
    orig_SecStaticCodeCheckValidityWithErrors = (int32_t (*)(const void *, uint32_t, const void *, CFErrorRef *))orig_dlsym(RTLD_DEFAULT, "SecStaticCodeCheckValidityWithErrors");
    orig_SecCodeCopyPath = (int32_t (*)(const void *, uint32_t, CFURLRef *))orig_dlsym(RTLD_DEFAULT, "SecCodeCopyPath");
    orig_task_info = task_info;
    orig_task_set_exception_ports = task_set_exception_ports;
    orig_task_swap_exception_ports = task_swap_exception_ports;
    orig___mac_syscall = (int (*)(const char *, int, void *))orig_dlsym(RTLD_DEFAULT, "__mac_syscall");
    orig_connect = connect;
    orig_getifaddrs = (int (*)(struct ifaddrs **))orig_dlsym(RTLD_DEFAULT, "getifaddrs");
    orig_freeifaddrs = (void (*)(struct ifaddrs *))orig_dlsym(RTLD_DEFAULT, "freeifaddrs");
    orig_objc_getClass = objc_getClass;
    orig_objc_lookUpClass = objc_lookUpClass;
    orig_objc_getMetaClass = objc_getMetaClass;
    orig_NSClassFromString = NSClassFromString;
    orig_class_getMethodImplementation = class_getMethodImplementation;
    orig_method_getImplementation = method_getImplementation;
    orig_os_log_impl = (void (*)(void *, void *, uint8_t, const char *, uint8_t *, uint32_t))orig_dlsym(RTLD_DEFAULT, "_os_log_impl");
    orig_os_log_type_enabled = (bool (*)(void *, uint8_t))orig_dlsym(RTLD_DEFAULT, "os_log_type_enabled");
    orig_swift_allocError = (core_swift_err_pair_t (*)(void *, void *, void *, bool))orig_dlsym(RTLD_DEFAULT, "swift_allocError");
    core_dyld_sync_all_image_infos();

    {
        char exe[1024];
        uint32_t esz = sizeof(exe);
        if (_NSGetExecutablePath(exe, &esz) == 0) {
            if (!orig_realpath || !orig_realpath(exe, g_own_exec_path)) {
                strlcpy(g_own_exec_path, exe, sizeof(g_own_exec_path));
            }
        }
        NSString *bp = [[NSBundle mainBundle] bundlePath];
        const char *bpu = bp ? [bp UTF8String] : NULL;
        if (bpu && bpu[0]) {
            if (!orig_realpath || !orig_realpath(bpu, g_own_bundle_path)) {
                strlcpy(g_own_bundle_path, bpu, sizeof(g_own_bundle_path));
            }
        }
    }

    if (g_diag) {
        char msg[64];
        snprintf(msg, sizeof(msg), "UIAppMain=%p", (void *)orig_UIApplicationMain);
        core_diag_ring_push(g_diag, msg);
    }
    xpc_dict_get_u64 = (uint64_t (*)(void *, const char *))orig_dlsym(RTLD_DEFAULT, "xpc_dictionary_get_uint64");
    xpc_dict_create = (void *(*)(const char *const *, const void *const *, size_t))orig_dlsym(RTLD_DEFAULT, "xpc_dictionary_create");
    xpc_dict_set_i64 = (void (*)(void *, const char *, int64_t))orig_dlsym(RTLD_DEFAULT, "xpc_dictionary_set_int64");

    register_stealth_sym("access", (void *)orig_access, (void *)hook_access);
    register_stealth_sym("stat", (void *)orig_stat, (void *)hook_stat);
    register_stealth_sym("lstat", (void *)orig_lstat, (void *)hook_lstat);
    register_stealth_sym("sysctl", (void *)orig_sysctl, (void *)hook_sysctl);
    register_stealth_sym("sysctlbyname", (void *)orig_sysctlbyname, (void *)hook_sysctlbyname);
    register_stealth_sym("vm_protect", (void *)orig_vm_protect, (void *)hook_vm_protect);
    register_stealth_sym("vm_region_64", (void *)orig_vm_region_64, (void *)hook_vm_region_64);
    register_stealth_sym("vm_region_recurse_64", (void *)orig_vm_region_recurse_64, (void *)hook_vm_region_recurse_64);
    register_stealth_sym("mach_vm_region", (void *)orig_mach_vm_region, (void *)hook_mach_vm_region);
    register_stealth_sym("mach_vm_region_recurse", (void *)orig_mach_vm_region_recurse, (void *)hook_mach_vm_region_recurse);
    register_stealth_sym("xpc_pipe_routine_with_flags", (void *)orig_xpc_pipe_routine_with_flags, (void *)hook_xpc_pipe_routine_with_flags);
    if (raw_access("/tmp/cn_skip_new_stealth", F_OK) != 0) {
        register_stealth_sym("open", (void *)orig_open, (void *)hook_open);
        register_stealth_sym("fopen", (void *)orig_fopen, (void *)hook_fopen);
        register_stealth_sym("fork", (void *)orig_fork, (void *)hook_fork);
        register_stealth_sym("faccessat", (void *)orig_faccessat, (void *)hook_faccessat);
        register_stealth_sym("unmount", (void *)orig_unmount, (void *)hook_unmount);
        register_stealth_sym("pathconf", (void *)orig_pathconf, (void *)hook_pathconf);
        register_stealth_sym("utimes", (void *)orig_utimes, (void *)hook_utimes);
        register_stealth_sym("syscall", orig_dlsym(RTLD_DEFAULT, "syscall"), (void *)hook_syscall);
        register_stealth_sym("getfsstat", (void *)orig_getfsstat, (void *)hook_getfsstat);
        register_stealth_sym("getfsstat64", (void *)orig_getfsstat64, (void *)hook_getfsstat64);
        register_stealth_sym("getmntinfo", (void *)orig_getmntinfo, (void *)hook_getmntinfo);
        register_stealth_sym("getmntinfo$INODE64", (void *)orig_getmntinfo64, (void *)hook_getmntinfo64);
        register_stealth_sym("statfs", (void *)orig_statfs, (void *)hook_statfs);
        register_stealth_sym("statfs64", (void *)orig_statfs64, (void *)hook_statfs64);
        register_stealth_sym("readlink", (void *)orig_readlink, (void *)hook_readlink);
        register_stealth_sym("realpath$DARWIN_EXTSN", (void *)orig_realpath, (void *)hook_realpath);
        register_stealth_sym("mprotect", (void *)orig_mprotect, (void *)hook_mprotect);
        register_stealth_sym("xpc_pipe_routine", (void *)orig_xpc_pipe_routine, (void *)hook_xpc_pipe_routine);
        register_stealth_sym("getenv", (void *)orig_getenv, (void *)hook_getenv);
        register_stealth_sym("_dyld_image_count", (void *)orig_dyld_image_count, (void *)hook_dyld_image_count);
        register_stealth_sym("_dyld_get_image_name", (void *)orig_dyld_get_image_name, (void *)hook_dyld_get_image_name);
        register_stealth_sym("_dyld_get_image_header", (void *)orig_dyld_get_image_header, (void *)hook_dyld_get_image_header);
        register_stealth_sym("_dyld_get_image_vmaddr_slide", (void *)orig_dyld_get_image_vmaddr_slide, (void *)hook_dyld_get_image_vmaddr_slide);
        if (orig_dyld_has_inserted_or_interposing_libraries) {
            register_stealth_sym("dyld_has_inserted_or_interposing_libraries",
                                 (void *)orig_dyld_has_inserted_or_interposing_libraries,
                                 (void *)hook_dyld_has_inserted_or_interposing_libraries);
        }
        register_stealth_sym("dladdr", (void *)orig_dladdr, (void *)hook_dladdr);
        register_stealth_sym("__mac_syscall", (void *)orig___mac_syscall, (void *)hook___mac_syscall);
        register_stealth_sym("connect", (void *)orig_connect, (void *)hook_connect);
        register_stealth_sym("ptrace", (void *)orig_ptrace, (void *)hook_ptrace);
        register_stealth_sym("getppid", (void *)orig_getppid, (void *)hook_getppid);
        register_stealth_sym("csops", (void *)orig_csops, (void *)hook_csops);
        register_stealth_sym("csops_audittoken", (void *)orig_csops_audittoken, (void *)hook_csops_audittoken);
        register_stealth_sym("sandbox_check", (void *)orig_sandbox_check, (void *)hook_sandbox_check);
        register_stealth_sym("sandbox_check_by_audit_token", (void *)orig_sandbox_check_by_audit_token, (void *)hook_sandbox_check_by_audit_token);
        register_stealth_sym("bootstrap_look_up", (void *)orig_bootstrap_look_up, (void *)hook_bootstrap_look_up);
        register_stealth_sym("bootstrap_look_up2", (void *)orig_bootstrap_look_up2, (void *)hook_bootstrap_look_up2);
        register_stealth_sym("bootstrap_look_up3", (void *)orig_bootstrap_look_up3, (void *)hook_bootstrap_look_up3);
        register_stealth_sym("bootstrap_check_in", (void *)orig_bootstrap_check_in, (void *)hook_bootstrap_check_in);
        register_stealth_sym("bootstrap_check_in2", (void *)orig_bootstrap_check_in2, (void *)hook_bootstrap_check_in2);
        register_stealth_sym("mach_msg", (void *)orig_mach_msg, (void *)hook_mach_msg);
        register_stealth_sym("xpc_connection_create_mach_service", (void *)orig_xpc_connection_create_mach_service, (void *)hook_xpc_connection_create_mach_service);
        register_stealth_sym("task_for_pid", (void *)orig_task_for_pid, (void *)hook_task_for_pid);
        register_stealth_sym("host_get_special_port", (void *)orig_host_get_special_port, (void *)hook_host_get_special_port);
        register_stealth_sym("task_get_special_port", (void *)orig_task_get_special_port, (void *)hook_task_get_special_port);
        register_stealth_sym("proc_pidinfo", (void *)orig_proc_pidinfo, (void *)hook_proc_pidinfo);
        register_stealth_sym("proc_pidpath", (void *)orig_proc_pidpath, (void *)hook_proc_pidpath);
        register_stealth_sym("proc_regionfilename", (void *)orig_proc_regionfilename, (void *)hook_proc_regionfilename);
        register_stealth_sym("sigaction", (void *)orig_sigaction, (void *)hook_sigaction);
        register_stealth_sym("signal", (void *)orig_signal, (void *)hook_signal);
        register_stealth_sym("SecCodeCheckValidity", (void *)orig_SecCodeCheckValidity, (void *)hook_SecCodeCheckValidity);
        register_stealth_sym("SecStaticCodeCheckValidity", (void *)orig_SecStaticCodeCheckValidity, (void *)hook_SecStaticCodeCheckValidity);
        register_stealth_sym("SecStaticCodeCheckValidityWithErrors", (void *)orig_SecStaticCodeCheckValidityWithErrors, (void *)hook_SecStaticCodeCheckValidityWithErrors);
        register_stealth_sym("task_info", (void *)orig_task_info, (void *)hook_task_info);
        register_stealth_sym("task_set_exception_ports", (void *)orig_task_set_exception_ports, (void *)hook_task_set_exception_ports);
        register_stealth_sym("task_swap_exception_ports", (void *)orig_task_swap_exception_ports, (void *)hook_task_swap_exception_ports);
        register_stealth_sym("objc_getClass", (void *)orig_objc_getClass, (void *)hook_objc_getClass);
        register_stealth_sym("objc_lookUpClass", (void *)orig_objc_lookUpClass, (void *)hook_objc_lookUpClass);
        register_stealth_sym("objc_getMetaClass", (void *)orig_objc_getMetaClass, (void *)hook_objc_getMetaClass);
        register_stealth_sym("NSClassFromString", (void *)orig_NSClassFromString, (void *)hook_NSClassFromString);
        register_stealth_sym("class_getMethodImplementation",
                           (void *)orig_class_getMethodImplementation,
                           (void *)hook_class_getMethodImplementation);
        register_stealth_sym("method_getImplementation",
                           (void *)orig_method_getImplementation,
                           (void *)hook_method_getImplementation);
#if defined(__arm64__) || defined(__aarch64__)
        register_stealth_sym("thread_get_state", (void *)thread_get_state, (void *)hook_thread_get_state);
        register_stealth_sym("task_get_state", (void *)task_get_state, (void *)hook_task_get_state);
#endif
    }
}

static void *lookup_rebind(const char *symbol, void *ctx) {
    (void)ctx;
    size_t cnt = 0;
    const core_rebind_entry_t *tbl = get_rebind_table(&cnt);
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(tbl[i].raw_sym, symbol) == 0) {
            return tbl[i].replacement;
        }
    }
    return NULL;
}

static void *lookup_addr_rebind(uintptr_t resolved_addr, void *ctx) {
    (void)ctx;
    if (!resolved_addr) return NULL;
    size_t cnt = 0;
    const core_rebind_entry_t *tbl = get_rebind_table(&cnt);
    for (size_t i = 0; i < cnt; i++) {
        if (tbl[i].replacement && tbl[i].orig_addr != 0 && tbl[i].orig_addr == resolved_addr) {
            return tbl[i].replacement;
        }
    }
    return NULL;
}

#if defined(__arm64__) || defined(__aarch64__)
static void sanitize_arm_debug_state(thread_state_flavor_t f, thread_state_t s,
                                     const mach_msg_type_number_t *c) {
    if (f == ARM_DEBUG_STATE64 && s && c && *c >= ARM_DEBUG_STATE64_COUNT && g_prof.hook_hw_bp) {
        arm_debug_state64_t *dbg = (arm_debug_state64_t *)s;
        memset(dbg->__bvr, 0, sizeof(dbg->__bvr));
        memset(dbg->__bcr, 0, sizeof(dbg->__bcr));
        memset(dbg->__wvr, 0, sizeof(dbg->__wvr));
        memset(dbg->__wcr, 0, sizeof(dbg->__wcr));
        dbg->__mdscr_el1 &= ~1ULL;
    }
}

static kern_return_t hook_thread_get_state(thread_read_t t, thread_state_flavor_t f,
                                           thread_state_t s, mach_msg_type_number_t *c) {
    kern_return_t kr = orig_thread_get_state ? orig_thread_get_state(t, f, s, c)
                                             : thread_get_state(t, f, s, c);
    if (kr == KERN_SUCCESS) sanitize_arm_debug_state(f, s, c);
    return kr;
}

static kern_return_t hook_task_get_state(task_read_t t, thread_state_flavor_t f,
                                         thread_state_t s, mach_msg_type_number_t *c) {
    kern_return_t kr = orig_task_get_state ? orig_task_get_state(t, f, s, c)
                                           : task_get_state(t, f, s, c);
    if (kr == KERN_SUCCESS) sanitize_arm_debug_state(f, s, c);
    return kr;
}
#endif

static bool is_cluster_rt_safe_sym(const char *sn) {
    if (!sn) return false;
    static const char *const kAllow[] = {
        "access", "lstat", "stat", "open", "fopen", "opendir", "__opendir2", "readdir", "readdir_r", "closedir",
        "getfsstat", "realpath$DARWIN_EXTSN",
        "sysctl", "sysctlbyname",
        "_dyld_image_count", "_dyld_get_image_name", "_dyld_get_image_header", "_dyld_get_image_vmaddr_slide",
        "_dyld_register_func_for_add_image", "vm_protect", "vm_region_64", "signal", "__mprotect",
        "dlsym", "__connect", "utimes", "NSClassFromString", "objc_getClass"
    };
    for (size_t i = 0; i < sizeof(kAllow) / sizeof(kAllow[0]); i++) {
        if (strcmp(sn, kAllow[i]) == 0) return true;
    }
    return false;
}

static void *lookup_cluster_rt_safe(uintptr_t resolved_addr, void *ctx) {
    Dl_info di;
    memset(&di, 0, sizeof(di));
    const char *sn = (orig_dladdr && orig_dladdr((const void *)resolved_addr, &di) && di.dli_sname) ? di.dli_sname : NULL;
    if (!sn) return NULL;
#if defined(__arm64__) || defined(__aarch64__)
    if (strcmp(sn, "thread_get_state") == 0) {
        if (!orig_thread_get_state) orig_thread_get_state = (void *)resolved_addr;
        return (void *)hook_thread_get_state;
    }
    if (strcmp(sn, "task_get_state") == 0) {
        if (!orig_task_get_state) orig_task_get_state = (void *)resolved_addr;
        return (void *)hook_task_get_state;
    }
#endif
    if (!is_cluster_rt_safe_sym(sn)) return NULL;
    return lookup_addr_rebind(resolved_addr, ctx);
}

static bool store_got_slot(uintptr_t slot, void *replacement, void *ctx) {
    (void)ctx;
    void **cell = (void **)slot;
    if (*cell == replacement) return false;

    vm_address_t page = (vm_address_t)(slot & ~(uintptr_t)0x3fffULL);
    if (g_vmg) core_vm_guard_enter_internal(g_vmg);
    kern_return_t kr = orig_vm_protect(mach_task_self(), page, 0x4000, FALSE,
                                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    bool wrote = false;
    if (kr == KERN_SUCCESS) {
        *cell = replacement;
        wrote = true;
    }
    if (g_vmg) core_vm_guard_leave_internal(g_vmg);
    return wrote;
}

#define CORE_MAX_DATA_STUB_IMGS 16
static const void *g_data_stub_mhs[CORE_MAX_DATA_STUB_IMGS];
static _Atomic size_t g_data_stub_mh_cnt = 0;

static void on_data_stub_match(uintptr_t slot, uintptr_t resolved_addr, void *ctx) {
    (void)slot;
    (void)ctx;
    static _Atomic int s_ds_log = 0;
    if (atomic_fetch_add(&s_ds_log, 1) < 25) {
        Dl_info di;
        memset(&di, 0, sizeof(di));
        const char *sn = (orig_dladdr && orig_dladdr((const void *)resolved_addr, &di) && di.dli_sname)
                             ? di.dli_sname
                             : "?";
        log_event("IND_SLOT_DATA_STUB", sn);
    }
}

static bool store_data_slot(uintptr_t slot, void *replacement, void *ctx) {
    (void)ctx;
    void **cell = (void **)slot;
    if (*cell == replacement) return false;
    vm_region_basic_info_data_64_t rinfo;
    mach_msg_type_number_t rcnt = VM_REGION_BASIC_INFO_COUNT_64;
    vm_address_t rbase = (vm_address_t)(slot & ~(uintptr_t)0x3fffULL);
    vm_size_t rsz = 0;
    mach_port_t obj = MACH_PORT_NULL;
    if ((orig_vm_region_64 ? orig_vm_region_64 : vm_region_64)(
            mach_task_self(), &rbase, &rsz, VM_REGION_BASIC_INFO_64,
            (vm_region_info_t)&rinfo, &rcnt, &obj) == KERN_SUCCESS) {
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (rinfo.protection & VM_PROT_WRITE) {
            *cell = replacement;
            return true;
        }
    }
    return store_got_slot(slot, replacement, ctx);
}

size_t core_hooks_rebind_data_stubs(void) {
    size_t total = 0;
    const void *slot_mh = core_svc_indirect_slot_mh();
    if (slot_mh) {
        total += core_rebind_data_stubs_by_addr(slot_mh, lookup_addr_rebind, store_data_slot, on_data_stub_match, NULL);
    } else {
        size_t cnt = atomic_load_explicit(&g_data_stub_mh_cnt, memory_order_acquire);
        if (cnt > CORE_MAX_DATA_STUB_IMGS) cnt = CORE_MAX_DATA_STUB_IMGS;
        for (size_t i = 0; i < cnt; i++) {
            const void *mh = g_data_stub_mhs[i];
            if (mh && core_svc_is_indirect_slot_image(mh)) {
                total += core_rebind_data_stubs_by_addr(mh, lookup_addr_rebind, store_data_slot, on_data_stub_match, NULL);
            }
        }
    }
    if (total > 0) {
        char msg[48];
        snprintf(msg, sizeof(msg), "count=%zu", total);
        log_event("IND_SLOT_DATA_REBOUND", msg);
    }
    return total;
}

size_t core_hooks_bind_image_ex(const void *mh, const char *path, bool allow_got_by_addr) {
    if (!mh || (uintptr_t)mh == g_self_start) return 0;
    {
        size_t cur = atomic_load_explicit(&g_data_stub_mh_cnt, memory_order_acquire);
        bool exists = false;
        for (size_t k = 0; k < cur && k < CORE_MAX_DATA_STUB_IMGS; k++) {
            if (g_data_stub_mhs[k] == mh) { exists = true; break; }
        }
        if (!exists && cur < CORE_MAX_DATA_STUB_IMGS) {
            g_data_stub_mhs[cur] = mh;
            atomic_store_explicit(&g_data_stub_mh_cnt, cur + 1, memory_order_release);
        }
    }
    uint32_t bound = core_rebind_image(mh, lookup_rebind, store_got_slot, NULL);
    uint32_t got_bound = 0;
    bool is_slot_img = core_svc_is_indirect_slot_image(mh);
    bool is_cluster_rt = (path && core_path_has_prefix_hash(path, 0x77ffc2dd27ca5f3dULL, 11));
    if (!is_slot_img && ((bound == 0 && allow_got_by_addr) || is_cluster_rt)) {
        got_bound = core_rebind_got_by_addr(mh, is_cluster_rt ? lookup_cluster_rt_safe : lookup_addr_rebind,
                                            is_cluster_rt ? store_data_slot : store_got_slot, NULL);
    }
    uint32_t total = bound + got_bound;
    if (total > 0) {
        char msg[CORE_DIAG_LINE_MAX];
        snprintf(msg, sizeof(msg), "%u+%u %s", bound, got_bound, path ? path : "?");
        log_event("REBOUND", msg);
    }
    return total;
}

size_t core_hooks_bind_image(const void *mh, const char *path) {
    return core_hooks_bind_image_ex(mh, path, true);
}

__attribute__((visibility("default")))
void *core_next_dlsym_stealth(const char *symbol, const void *caller) {
    if (!symbol || !g_ps || !g_prof.dlsym_stealth) return NULL;
    if (caller && !is_caller_external((uintptr_t)caller)) return NULL;
    if (caller && core_svc_is_indirect_slot_caller((uintptr_t)caller)) return NULL;
    const core_stealth_sym_t *st = core_pointer_stealth_lookup_name(g_ps, symbol);
    return st ? (void *)st->hook_addr : NULL;
}

__attribute__((visibility("default")))
void core_next_set_shim_range(uintptr_t start, uintptr_t end) {
    g_shim_start = core_strip_u64((uint64_t)start);
    g_shim_end = core_strip_u64((uint64_t)end);
}

__attribute__((visibility("default")))
void core_next_set_tweak_loading(bool loading) {
    uintptr_t k = loading ? hook_thread_key() : 0U;
    atomic_store_explicit(&g_tweak_loading_key, k, memory_order_release);
    core_objc_set_tweak_loading(loading);
}

bool core_next_is_tweak_loading(void) {
    return is_tweak_loading_thread();
}

__attribute__((visibility("default")))
void core_next_register_hidden_image(const char *path, uintptr_t mh_addr) {
    if (path && path[0] != '\0') {
        core_path_register_hidden_image(path);
    }
    if (mh_addr != 0) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)(uintptr_t)core_strip_u64((uint64_t)mh_addr);
        if (mh->magic == MH_MAGIC_64) {
            intptr_t slide = 0;
            uintptr_t text_start = (uintptr_t)mh;
            uintptr_t text_end = 0;
            const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
            bool found_text = false;
            for (uint32_t i = 0; i < mh->ncmds; i++) {
                const struct load_command *lc = (const struct load_command *)lc_ptr;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64 *sc = (const struct segment_command_64 *)lc_ptr;
                    if (strncmp(sc->segname, "__TEXT", 16) == 0 && sc->vmsize > 0) {
                        slide = (intptr_t)((uintptr_t)mh - (uintptr_t)sc->vmaddr);
                        text_start = (uintptr_t)((intptr_t)sc->vmaddr + slide);
                        text_end = text_start + (uintptr_t)sc->vmsize;
                        found_text = true;
                        break;
                    }
                }
                lc_ptr += lc->cmdsize;
            }
            if (found_text && text_end > text_start) {
                pthread_mutex_lock(&g_ctl_lock);
                size_t cnt = atomic_load_explicit(&g_tweak_range_cnt, memory_order_relaxed);
                bool exists = false;
                for (size_t i = 0; i < cnt && i < CORE_MAX_TWEAK_RANGES; i++) {
                    if (g_tweak_ranges[i].start == text_start) {
                        exists = true;
                        break;
                    }
                }
                if (!exists && cnt < CORE_MAX_TWEAK_RANGES) {
                    g_tweak_ranges[cnt].start = text_start;
                    g_tweak_ranges[cnt].end = text_end;
                    atomic_store_explicit(&g_tweak_range_cnt, cnt + 1U, memory_order_release);
                }
                pthread_mutex_unlock(&g_ctl_lock);
            }
        }
    }
    pthread_mutex_lock(&g_vis_map_lock);
    g_vis_raw_total = 0;
    pthread_mutex_unlock(&g_vis_map_lock);
    if (path) {
        log_event("HIDE_TWEAK_IMG", path);
    }
}

static bool is_system_image_for_late_hide(const char *path, const char *main_exec) {
    if (!path || path[0] == '\0') return false;
    if (main_exec && strcmp(path, main_exec) == 0) return false;
    if (strncmp(path, "/System/", 8) == 0) return false;
    if (strncmp(path, "/usr/lib/system/", 16) == 0) return false;
    if (strncmp(path, "/Developer/", 11) == 0) return false;
    if (strcmp(path, "/usr/lib/dyld") == 0) return false;
    return true;
}

__attribute__((visibility("default")))
int core_next_load_late_tweaks(int mode, const char *custom_csv, const char *jb_root) {
    if (!jb_root || jb_root[0] != '/') return 0;
    if (mode != 1 && mode != 2) return 0;

    uint32_t (*cnt_fn)(void) = orig_dyld_image_count ? orig_dyld_image_count : _dyld_image_count;
    const char *(*name_fn)(uint32_t) = orig_dyld_get_image_name ? orig_dyld_get_image_name : _dyld_get_image_name;
    const struct mach_header *(*hdr_fn)(uint32_t) = orig_dyld_get_image_header ? orig_dyld_get_image_header : _dyld_get_image_header;
    void *(*dl_fn)(const char *, int) = orig_dlopen ? orig_dlopen : dlopen;

    uint32_t prev_imgs = cnt_fn();
    int loaded = 0;
    core_next_set_tweak_loading(true);

    if (mode == 1) {
        char tl_path[PATH_MAX];
        int n = snprintf(tl_path, sizeof(tl_path), "%s/usr/lib/TweakLoader.dylib", jb_root);
        if (n > 0 && (size_t)n < sizeof(tl_path) && raw_access(tl_path, F_OK) == 0) {
            void *h = dl_fn(tl_path, RTLD_NOW);
            if (h) {
                loaded++;
                dlclose(h);
            }
        }
    } else if (custom_csv && custom_csv[0] != '\0') {
        char list_copy[1024];
        strlcpy(list_copy, custom_csv, sizeof(list_copy));
        char *cursor = list_copy;
        while (cursor && *cursor != '\0') {
            char *comma = strchr(cursor, ',');
            if (comma) *comma = '\0';
            const char *name = cursor;
            while (*name == ' ' || *name == '\t') name++;
            size_t nlen = strlen(name);
            while (nlen > 0 && (name[nlen - 1] == ' ' || name[nlen - 1] == '\t')) nlen--;
            if (nlen > 0 && nlen < 256) {
                char clean[256];
                memcpy(clean, name, nlen);
                clean[nlen] = '\0';
                if (strchr(clean, '/') == NULL && strstr(clean, "..") == NULL) {
                    char full[PATH_MAX];
                    int fn = snprintf(full, sizeof(full), "%s/usr/lib/TweakInject/%s", jb_root, clean);
                    if (fn > 0 && (size_t)fn < sizeof(full) && raw_access(full, F_OK) == 0) {
                        if (dl_fn(full, RTLD_NOW) != NULL) {
                            loaded++;
                        }
                    }
                }
            }
            cursor = comma ? (comma + 1) : NULL;
        }
    }

    uint32_t after_imgs = cnt_fn();
    const char *main_exec = name_fn(0);
    for (uint32_t i = prev_imgs; i < after_imgs; i++) {
        const char *nm = name_fn(i);
        const struct mach_header *mh = hdr_fn(i);
        if (is_system_image_for_late_hide(nm, main_exec)) {
            core_next_register_hidden_image(nm, (uintptr_t)mh);
        }
    }

    core_next_set_tweak_loading(false);
    core_next_flush_diag_now();
    return loaded;
}

__attribute__((visibility("default")))
bool core_next_is_hidden_image(const char *path) {
    return is_hidden_dyld_name(path);
}

__attribute__((visibility("default")))
void core_next_set_dyld_raws(uint32_t (*raw_count)(void),
                             const char *(*raw_name)(uint32_t),
                             const void *(*raw_hdr)(uint32_t),
                             intptr_t (*raw_slide)(uint32_t),
                             int (*raw_dladdr)(const void *, void *)) {
    if (raw_count) orig_dyld_image_count = raw_count;
    if (raw_name) orig_dyld_get_image_name = raw_name;
    if (raw_hdr) orig_dyld_get_image_header = (const struct mach_header *(*)(uint32_t))raw_hdr;
    if (raw_slide) orig_dyld_get_image_vmaddr_slide = raw_slide;
    if (raw_dladdr) orig_dladdr = (int (*)(const void *, Dl_info *))raw_dladdr;
}

__attribute__((visibility("default")))
int core_next_dladdr_post(const void *addr, void *info_ptr, int raw_ret) {
    Dl_info *info = (Dl_info *)info_ptr;
    if (addr && g_ps && g_prof.dlsym_stealth) {
        const core_stealth_sym_t *st = core_pointer_stealth_lookup_hook(g_ps, (uintptr_t)addr);
        if (st) {
            if (raw_ret != 0 && info) {
                info->dli_fname = st->spoof_fname;
                info->dli_fbase = (void *)st->spoof_fbase;
                info->dli_sname = st->sym_name;
                info->dli_saddr = (void *)st->orig_addr;
            }
            return raw_ret;
        }
        const void *sw_orig = core_objc_lookup_orig_imp(addr);
        if (sw_orig && orig_dladdr) {
            return orig_dladdr(sw_orig, info);
        }
    }
    if (raw_ret != 0 && info && info->dli_fname && core_objc_is_hidden_image_path(info->dli_fname)) {
        memset(info, 0, sizeof(*info));
        return 0;
    }
    return raw_ret;
}

__attribute__((visibility("default")))
int core_next_raw_hook_access(const char *path, int mode) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_ACCESS", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return raw_access(path, mode);
}

__attribute__((visibility("default")))
int core_next_raw_hook_stat(const char *path, struct stat *st) {
    uintptr_t caller_ra = (uintptr_t)__builtin_return_address(0);
    if (hook_should_block_path(path, caller_ra)) {
        log_event("BLOCK_STAT", path);
        if (path && strncmp(path, "/private/preboot/", 17) == 0 && g_diag && orig_dladdr) {
            Dl_info di;
            memset(&di, 0, sizeof(di));
            if (orig_dladdr((const void *)caller_ra, &di) && di.dli_fname && di.dli_fbase) {
                const char *bn = strrchr(di.dli_fname, '/');
                bn = bn ? bn + 1 : di.dli_fname;
                char msg[128];
                snprintf(msg, sizeof(msg), "%s+0x%lx", bn, (unsigned long)(caller_ra - (uintptr_t)di.dli_fbase));
                log_event("BLOCK_STAT_RA", msg);
            }
            if (raw_access("/tmp/cn_trace_api", F_OK) == 0) {
                NSArray<NSNumber *> *addrs = [NSThread callStackReturnAddresses];
                char bt[CORE_DIAG_LINE_MAX];
                size_t pos = 0;
                NSUInteger lim = [addrs count] < 9 ? [addrs count] : 9;
                for (NSUInteger i = 1; i < lim && pos + 32 < sizeof(bt); i++) {
                    uintptr_t p = (uintptr_t)[addrs[i] unsignedLongLongValue];
                    Dl_info bi;
                    memset(&bi, 0, sizeof(bi));
                    if (orig_dladdr((const void *)p, &bi) && bi.dli_fname && bi.dli_fbase) {
                        const char *bn = strrchr(bi.dli_fname, '/');
                        bn = bn ? bn + 1 : bi.dli_fname;
                        int w = snprintf(bt + pos, sizeof(bt) - pos, "%s%s+0x%lx",
                                         pos > 0 ? "<" : "", bn, (unsigned long)(p - (uintptr_t)bi.dli_fbase));
                        if (w > 0) pos += (size_t)w;
                    }
                }
                if (pos > 0) {
                    log_event("BLOCK_STAT_BT", bt);
                    core_next_flush_diag_now();
                }
            }
        }
        raw_errno_set(ENOENT);
        return -1;
    }
    return raw_stat(path, st);
}

__attribute__((visibility("default")))
int core_next_raw_hook_lstat(const char *path, struct stat *st) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_LSTAT", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return raw_lstat(path, st);
}

__attribute__((visibility("default")))
ssize_t core_next_raw_hook_readlink(const char *path, char *buf, size_t bufsiz) {
    if (hook_should_block_path(path, (uintptr_t)__builtin_return_address(0))) {
        log_event("BLOCK_READLINK", path);
        raw_errno_set(ENOENT);
        return -1;
    }
    return raw_readlink(path, buf, bufsiz);
}
