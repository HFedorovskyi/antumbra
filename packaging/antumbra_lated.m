#import <Foundation/Foundation.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xpc/xpc.h>
#include <xpc_private.h>

extern char **environ;

#include "../../corenext/include/core_pac.h"
#include "../../corenext/src/policy/crash_guard.h"

/* Avoid __cfstring literals for Procursus clang-16 arm64e compatibility. */
#define NSSTR(s) [NSString stringWithUTF8String:(s)]

@interface BKSApplicationStateMonitor : NSObject
- (instancetype)initWithBundleIDs:(NSArray *)bundleIDs states:(unsigned int)states;
@property (nonatomic, copy) void (^handler)(NSDictionary *info);
- (void)invalidate;
@end

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t *);
extern int pthread_create_from_mach_thread(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
extern char *sandbox_extension_issue_file(const char *ext_class, const char *path, uint32_t flags);
extern int64_t sandbox_extension_consume(const char *token);
extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t buffersize);

enum {
    CN_MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES = 2,
    CN_MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK = 5,
    CN_MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES = 8,
    CN_JETSAM_PRIORITY_SYSTEM_DAEMON = 180,
    CN_JETSAM_SOFT_LIMIT_MB = 32,
};

typedef struct {
    int32_t priority;
    uint64_t user_data;
} cn_memorystatus_priority_properties_t;

typedef struct {
    int32_t memlimit_active;
    uint32_t memlimit_active_attr;
    int32_t memlimit_inactive;
    uint32_t memlimit_inactive_attr;
} cn_memorystatus_memlimit_properties_t;

static uint64_t g_rop_loop = 0;

static void safe_port_dealloc(mach_port_t port) {
    if (port == MACH_PORT_NULL || port == MACH_PORT_DEAD) return;
    mach_port_type_t ptype = 0;
    if (mach_port_type(mach_task_self(), port, &ptype) == KERN_SUCCESS &&
        (ptype & MACH_PORT_TYPE_ALL_RIGHTS) != 0) {
        mach_port_deallocate(mach_task_self(), port);
    }
}

static bool task_is_suspended(task_t task) {
    struct task_basic_info tbi;
    mach_msg_type_number_t cnt = TASK_BASIC_INFO_COUNT;
    if (task_info(task, TASK_BASIC_INFO, (task_info_t)&tbi, &cnt) != KERN_SUCCESS) return false;
    return tbi.suspend_count > 0;
}

static void lated_dlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void lated_dlog(const char *fmt, ...) {
    if (access("/tmp/corenext_diag.enable", F_OK) != 0) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    int fd = open("/tmp/antumbra_lated.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
    }
}

static void set_thread_pc_lr_sp(arm_thread_state64_t *st, uint64_t pc, uint64_t lr, uint64_t sp) {
#if defined(__arm64e__) || defined(CORE_HAS_PTRAUTH)
    arm_thread_state64_set_pc_fptr(*st, (void *)(uintptr_t)pc);
    arm_thread_state64_set_lr_fptr(*st, (void *)(uintptr_t)lr);
    arm_thread_state64_set_sp(*st, sp);
#else
    st->__pc = pc;
    st->__lr = lr;
    st->__sp = sp;
#endif
}

static uint64_t read_thread_pc_stripped(const arm_thread_state64_t *st) {
    return (uint64_t)core_strip_u64((uint64_t)arm_thread_state64_get_pc(*st));
}

static uint64_t find_bdot_security(void) {
    dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (!n || !strstr(n, "/Security.framework/Security")) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const uint8_t *p = (const uint8_t *)(mh + 1);
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sc = (const struct segment_command_64 *)p;
                if (strncmp(sc->segname, "__TEXT", 16) == 0) {
                    const struct section_64 *sec = (const struct section_64 *)(sc + 1);
                    for (uint32_t s = 0; s < sc->nsects; s++) {
                        if (strncmp(sec[s].sectname, "__text", 16) == 0) {
                            const uint32_t *ins = (const uint32_t *)((uintptr_t)sec[s].addr + slide);
                            for (uint64_t k = 0; k < sec[s].size / 4; k++) {
                                if (ins[k] == 0x14000000U) {
                                    return (uint64_t)core_strip_u64((uint64_t)(uintptr_t)&ins[k]);
                                }
                            }
                        }
                    }
                }
            }
            p += lc->cmdsize;
        }
    }
    return 0;
}

static void resolve_jbroot(char *out, size_t cap) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if ([fm fileExistsAtPath:NSSTR("/var/jb/basebin") isDirectory:&isDir] && isDir) {
        snprintf(out, cap, "/var/jb");
        return;
    }
    NSString *preboot = NSSTR("/private/preboot");
    NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:preboot error:nil];
    for (NSString *uuid in uuids) {
        NSString *uDir = [preboot stringByAppendingPathComponent:uuid];
        NSArray<NSString *> *subs = [fm contentsOfDirectoryAtPath:uDir error:nil];
        for (NSString *sub in subs) {
            if ([sub hasPrefix:NSSTR("dopamine-")]) {
                NSString *candRoot = [[uDir stringByAppendingPathComponent:sub]
                    stringByAppendingPathComponent:NSSTR("procursus")];
                NSString *candBase = [candRoot stringByAppendingPathComponent:NSSTR("basebin")];
                if ([fm fileExistsAtPath:candBase isDirectory:&isDir] && isDir) {
                    snprintf(out, cap, "%s", [candRoot UTF8String]);
                    return;
                }
            }
        }
    }
    snprintf(out, cap, "/var/jb");
}

static bool read_file_buf(const char *path, char *buf, size_t cap) {
    buf[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return true;
}

static uint64_t write_remote_str(task_t task, mach_vm_address_t *cursor, const char *s) {
    size_t len = strlen(s) + 1;
    mach_vm_address_t addr = *cursor;
    if (mach_vm_write(task, addr, (vm_offset_t)s, (mach_msg_type_number_t)len) != KERN_SUCCESS) return 0;
    *cursor += (len + 15ULL) & ~15ULL;
    return (uint64_t)addr;
}

static int call_in_thread(thread_act_t th, uint64_t rop_loop, uint64_t stack_top,
                          uint64_t fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t *out_ret) {
    if (thread_suspend(th) != KERN_SUCCESS) return -1;
    arm_thread_state64_t st;
    mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(th, ARM_THREAD_STATE64, (thread_state_t)&st, &cnt) != KERN_SUCCESS) {
        thread_resume(th);
        return -2;
    }
    memset(&st, 0, sizeof(st));
    st.__x[0] = a0;
    st.__x[1] = a1;
    st.__x[2] = a2;
    set_thread_pc_lr_sp(&st, fn, rop_loop, stack_top);
    if (thread_set_state(th, ARM_THREAD_STATE64, (thread_state_t)&st, ARM_THREAD_STATE64_COUNT) != KERN_SUCCESS) {
        thread_resume(th);
        return -3;
    }
    if (thread_resume(th) != KERN_SUCCESS) return -4;

    uint64_t rop_stripped = core_strip_u64(rop_loop);
    for (int i = 0; i < 10000; i++) {
        usleep(200);
        cnt = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(th, ARM_THREAD_STATE64, (thread_state_t)&st, &cnt) != KERN_SUCCESS) return -5;
        if (read_thread_pc_stripped(&st) == rop_stripped) {
            if (out_ret) *out_ret = st.__x[0];
            return 0;
        }
    }
    return -6;
}

static bool get_proc_starttime(pid_t pid, struct timeval *out_st) {
    struct kinfo_proc kp;
    size_t sz = sizeof(kp);
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (sysctl(mib, 4, &kp, &sz, NULL, 0) != 0 || sz != sizeof(kp)) return false;
    *out_st = kp.kp_proc.p_un.__p_starttime;
    return true;
}

static long elapsed_ms(const struct timeval *st) {
    if (!st || st->tv_sec == 0) return -1;
    struct timeval now;
    gettimeofday(&now, NULL);
    return (long)(now.tv_sec - st->tv_sec) * 1000L + (long)(now.tv_usec - st->tv_usec) / 1000L;
}

typedef struct {
    pid_t pid;
    long sec;
    long usec;
} seen_proc_t;

static seen_proc_t g_seen[64];
static size_t g_seen_cursor = 0;
static pthread_mutex_t g_seen_lock = PTHREAD_MUTEX_INITIALIZER;

static bool claim_proc_once(pid_t pid) {
    struct timeval st = {0, 0};
    if (!get_proc_starttime(pid, &st)) return false;
    pthread_mutex_lock(&g_seen_lock);
    for (size_t i = 0; i < 64; i++) {
        if (g_seen[i].pid == pid && g_seen[i].sec == st.tv_sec && g_seen[i].usec == st.tv_usec) {
            pthread_mutex_unlock(&g_seen_lock);
            return false;
        }
    }
    g_seen[g_seen_cursor].pid = pid;
    g_seen[g_seen_cursor].sec = (long)st.tv_sec;
    g_seen[g_seen_cursor].usec = (long)st.tv_usec;
    g_seen_cursor = (g_seen_cursor + 1U) % 64U;
    pthread_mutex_unlock(&g_seen_lock);
    return true;
}

static bool g_bl_inited = false;
static struct timespec g_bl_mtime = {0, 0};
static NSSet<NSString *> *g_bl_bundle_ids = nil;
static NSSet<NSString *> *g_bl_exec_paths = nil;
static pthread_mutex_t g_bl_lock = PTHREAD_MUTEX_INITIALIZER;

static void refresh_blacklist_cache_locked(const char *jbroot) {
    char cfg_path[PATH_MAX];
    snprintf(cfg_path, sizeof(cfg_path), "%s/basebin/config.plist", jbroot);
    struct stat st;
    if (stat(cfg_path, &st) != 0) {
        if (!g_bl_inited) {
            g_bl_bundle_ids = [NSSet set];
            g_bl_exec_paths = [NSSet set];
            g_bl_inited = true;
        }
        return;
    }
    if (g_bl_inited &&
        st.st_mtimespec.tv_sec == g_bl_mtime.tv_sec &&
        st.st_mtimespec.tv_nsec == g_bl_mtime.tv_nsec) {
        return;
    }
    g_bl_mtime = st.st_mtimespec;
    g_bl_inited = true;

    NSMutableSet<NSString *> *bids = [NSMutableSet set];
    NSMutableSet<NSString *> *paths = [NSMutableSet set];
    NSData *raw = [NSData dataWithContentsOfFile:NSSTR(cfg_path)];
    if (raw) {
        id obj = [NSPropertyListSerialization propertyListWithData:raw
                                                           options:NSPropertyListImmutable
                                                            format:NULL
                                                             error:nil];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            id arr = [(NSDictionary *)obj objectForKey:NSSTR("ProcessBlacklist")];
            if ([arr isKindOfClass:[NSArray class]]) {
                for (id item in (NSArray *)arr) {
                    if (![item isKindOfClass:[NSString class]]) continue;
                    NSString *exe = (NSString *)item;
                    [paths addObject:exe];
                    if ([exe hasPrefix:NSSTR("/private/var/")]) {
                        [paths addObject:[NSSTR("/var/") stringByAppendingString:[exe substringFromIndex:13]]];
                    } else if ([exe hasPrefix:NSSTR("/var/")]) {
                        [paths addObject:[NSSTR("/private") stringByAppendingString:exe]];
                    }
                    NSString *appDir = [exe stringByDeletingLastPathComponent];
                    if ([appDir hasSuffix:NSSTR(".app")]) {
                        NSString *plistPath = [appDir stringByAppendingPathComponent:NSSTR("Info.plist")];
                        NSData *pd = [NSData dataWithContentsOfFile:plistPath];
                        if (pd) {
                            id po = [NSPropertyListSerialization propertyListWithData:pd
                                                                              options:NSPropertyListImmutable
                                                                               format:NULL
                                                                                error:nil];
                            if ([po isKindOfClass:[NSDictionary class]]) {
                                id bid = [(NSDictionary *)po objectForKey:NSSTR("CFBundleIdentifier")];
                                if ([bid isKindOfClass:[NSString class]] && [(NSString *)bid length] > 0) {
                                    [bids addObject:(NSString *)bid];
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    g_bl_bundle_ids = [bids copy];
    g_bl_exec_paths = [paths copy];
}

static bool bundle_id_is_blacklisted(NSString *bid) {
    if (!bid || bid.length == 0) return false;
    char jbroot[PATH_MAX];
    resolve_jbroot(jbroot, sizeof(jbroot));
    pthread_mutex_lock(&g_bl_lock);
    refresh_blacklist_cache_locked(jbroot);
    bool match = g_bl_bundle_ids ? [g_bl_bundle_ids containsObject:bid] : false;
    pthread_mutex_unlock(&g_bl_lock);
    return match;
}

static bool exec_path_is_blacklisted(const char *exec_path, const char *jbroot) {
    if (!exec_path || exec_path[0] == '\0') return false;
    pthread_mutex_lock(&g_bl_lock);
    refresh_blacklist_cache_locked(jbroot);
    bool match = g_bl_exec_paths ? [g_bl_exec_paths containsObject:NSSTR(exec_path)] : false;
    pthread_mutex_unlock(&g_bl_lock);
    return match;
}

static bool precheck_main_exec_rules(task_t task, const char *jbroot, mach_vm_address_t *out_info_addr,
                                    core_rule_eval_t *out_ev, core_inject_eval_t *out_inj) {
    struct task_dyld_info dyld_info;
    mach_vm_address_t info_addr = 0;
    for (int i = 0; i < 500; i++) {
        mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
        if (task_info(task, TASK_DYLD_INFO, (task_info_t)&dyld_info, &count) == KERN_SUCCESS &&
            dyld_info.all_image_info_addr != 0) {
            info_addr = dyld_info.all_image_info_addr;
            break;
        }
        usleep(1000);
    }
    if (!info_addr) return false;
    *out_info_addr = info_addr;

    char main_exec[PATH_MAX];
    main_exec[0] = '\0';
    for (int i = 0; i < 500; i++) {
        struct dyld_all_image_infos infos;
        mach_vm_size_t sz = sizeof(infos);
        if (mach_vm_read_overwrite(task, info_addr, sizeof(infos), (mach_vm_address_t)&infos, &sz) == KERN_SUCCESS &&
            infos.infoArray && infos.infoArrayCount > 0 && infos.infoArrayCount <= 2048) {
            struct dyld_image_info first;
            mach_vm_size_t fsz = sizeof(first);
            if (mach_vm_read_overwrite(task, (mach_vm_address_t)(uintptr_t)infos.infoArray,
                                       fsz, (mach_vm_address_t)&first, &fsz) == KERN_SUCCESS &&
                first.imageFilePath) {
                mach_vm_size_t psz = sizeof(main_exec) - 1;
                if (mach_vm_read_overwrite(task, (mach_vm_address_t)(uintptr_t)first.imageFilePath,
                                           psz, (mach_vm_address_t)main_exec, &psz) == KERN_SUCCESS &&
                    main_exec[0] != '\0') {
                    break;
                }
            }
        }
        usleep(1000);
    }
    if (main_exec[0] == '\0') {
        lated_dlog("precheck_no_exec");
        return false;
    }
    if (!exec_path_is_blacklisted(main_exec, jbroot)) {
        lated_dlog("precheck_not_bl exec=%s", main_exec);
        return false;
    }

    char targets_path[PATH_MAX], ov_path[PATH_MAX];
    char def_buf[8192], ov_buf[16384];
    snprintf(targets_path, sizeof(targets_path), "%s/basebin/corenext_targets.txt", jbroot);
    snprintf(ov_path, sizeof(ov_path), "%s/var/mobile/Library/Preferences/me.fedorovskyi.antumbra.targets.txt", jbroot);
    bool has_def = read_file_buf(targets_path, def_buf, sizeof(def_buf));
    bool has_ov = read_file_buf(ov_path, ov_buf, sizeof(ov_buf));
    if (!has_def && !has_ov) {
        lated_dlog("precheck_no_rules exec=%s", main_exec);
        return false;
    }

    core_rule_eval_t ev = core_target_rule_eval_layers(has_def ? def_buf : NULL, has_ov ? ov_buf : NULL, main_exec);
    if (ev.mode == CORE_RULE_NONE || ev.mode == CORE_RULE_OFF) {
        lated_dlog("precheck_rule_off mode=%d exec=%s", (int)ev.mode, main_exec);
        return false;
    }
    if (out_ev) *out_ev = ev;
    if (out_inj) *out_inj = core_target_inject_eval(has_ov ? ov_buf : NULL, main_exec);
    return true;
}

static bool read_macho_text_range(task_t task, uint64_t base, uint64_t *out_start, uint64_t *out_end) {
    if (!base) return false;
    struct mach_header_64 mh;
    mach_vm_size_t msz = sizeof(mh);
    if (mach_vm_read_overwrite(task, (mach_vm_address_t)base, sizeof(mh),
                               (mach_vm_address_t)&mh, &msz) != KERN_SUCCESS ||
        msz != sizeof(mh) || mh.magic != MH_MAGIC_64 ||
        mh.ncmds == 0 || mh.ncmds > 128 || mh.sizeofcmds == 0) {
        return false;
    }
    uint32_t read_sz = mh.sizeofcmds <= 8192U ? mh.sizeofcmds : 8192U;
    uint8_t cmd_buf[8192];
    mach_vm_size_t csz = read_sz;
    if (mach_vm_read_overwrite(task, (mach_vm_address_t)(base + sizeof(mh)),
                               read_sz, (mach_vm_address_t)cmd_buf, &csz) != KERN_SUCCESS) {
        return false;
    }
    uint32_t off = 0;
    for (uint32_t c = 0; c < mh.ncmds && off + sizeof(struct load_command) <= csz; c++) {
        const struct load_command *lc = (const struct load_command *)(cmd_buf + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > csz) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
            if (strncmp(sc->segname, "__TEXT", 16) == 0 && sc->vmsize > 0) {
                *out_start = base;
                *out_end = base + sc->vmsize;
                return true;
            }
        }
        off += lc->cmdsize;
    }
    return false;
}

static int count_thread_dyld_frames(task_t task, thread_act_t th, uint64_t dyld_start, uint64_t dyld_end,
                                    bool *out_pc_in_dyld) {
    if (out_pc_in_dyld) *out_pc_in_dyld = false;
    arm_thread_state64_t ts;
    mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(th, ARM_THREAD_STATE64, (thread_state_t)&ts, &cnt) != KERN_SUCCESS) {
        return -1;
    }
    int hits = 0;
    uint64_t pc = read_thread_pc_stripped(&ts);
    if (pc >= dyld_start && pc < dyld_end) {
        hits++;
        if (out_pc_in_dyld) *out_pc_in_dyld = true;
    }
    uint64_t fp = (uint64_t)ts.__fp;
    for (int d = 0; d < 48 && fp >= 0x10000ULL && (fp & 7ULL) == 0; d++) {
        uint64_t pair[2] = {0, 0};
        mach_vm_size_t rsz = sizeof(pair);
        if (mach_vm_read_overwrite(task, (mach_vm_address_t)fp, sizeof(pair),
                                   (mach_vm_address_t)pair, &rsz) != KERN_SUCCESS ||
            rsz != sizeof(pair)) {
            break;
        }
        uint64_t lr = (uint64_t)core_strip_u64(pair[1]);
        if (!lr) break;
        if (lr >= dyld_start && lr < dyld_end) hits++;
        uint64_t next_fp = pair[0];
        if (next_fp <= fp || (next_fp - fp) > 0x1000000ULL) break;
        fp = next_fp;
    }
    return hits;
}

static bool wait_libsystem_initialized(task_t task, mach_vm_address_t info_addr, int max_iters,
                                       uint64_t *out_dyld_start, uint64_t *out_dyld_end) {
    if (out_dyld_start) *out_dyld_start = 0;
    if (out_dyld_end) *out_dyld_end = 0;
    for (int i = 0; i < max_iters; i++) {
        struct dyld_all_image_infos infos;
        mach_vm_size_t sz = sizeof(infos);
        if (mach_vm_read_overwrite(task, info_addr, sizeof(infos),
                                   (mach_vm_address_t)&infos, &sz) == KERN_SUCCESS) {
            if (infos.libSystemInitialized && infos.infoArrayCount > 0) {
                if (out_dyld_start && out_dyld_end && infos.dyldImageLoadAddress) {
                    (void)read_macho_text_range(task, (uint64_t)(uintptr_t)infos.dyldImageLoadAddress,
                                                out_dyld_start, out_dyld_end);
                }
                return true;
            }
        }
        usleep(500);
    }
    return false;
}

/*
 * Wait until initial dyld static/ObjC initializers unwind on the target threads
 * (< 4 dyld frames and no active dyld init frame) before calling dlopen()
 * from our remote thread, preventing lock-order deadlocks between dyld and objc.
 */
static bool wait_dyld_init_quiescent(task_t task, uint64_t dyld_start, uint64_t dyld_end) {
    if (!dyld_start || dyld_end <= dyld_start) return true;
    for (int i = 0; i < 4000; i++) {
        thread_act_array_t th_list = NULL;
        mach_msg_type_number_t th_cnt = 0;
        if (task_threads(task, &th_list, &th_cnt) != KERN_SUCCESS || !th_list) {
            return false;
        }
        bool busy = false;
        for (mach_msg_type_number_t t = 0; t < th_cnt; t++) {
            bool pc_in_dyld = false;
            int dyld_frames = count_thread_dyld_frames(task, th_list[t], dyld_start, dyld_end, &pc_in_dyld);
            if (dyld_frames < 0 || dyld_frames >= 4 || (pc_in_dyld && dyld_frames >= 3)) {
                busy = true;
            }
            safe_port_dealloc(th_list[t]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)th_list, (vm_size_t)th_cnt * sizeof(thread_act_t));
        if (!busy) return true;
        usleep(200);
    }
    return false;
}

static int lated_set_process_debugged(pid_t pid, bool fully_debugged) {
    if (pid <= 1) return -1;
    mach_port_t launchd_port = MACH_PORT_NULL;
    if (task_get_bootstrap_port(mach_task_self(), &launchd_port) != KERN_SUCCESS ||
        !MACH_PORT_VALID(launchd_port)) {
        return -2;
    }
    xpc_object_t pipe = xpc_pipe_create_from_port(launchd_port, 0);
    safe_port_dealloc(launchd_port);
    if (!pipe) return -3;

    xpc_object_t xdict = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(xdict, "jb-domain", 2ULL);
    xpc_dictionary_set_uint64(xdict, "action", 1ULL);
    xpc_dictionary_set_uint64(xdict, "pid", (uint64_t)pid);
    xpc_dictionary_set_bool(xdict, "fully-debugged", fully_debugged);

    xpc_object_t xreply = NULL;
    int perr = xpc_pipe_routine_with_flags(pipe, xdict, &xreply, 0);
    if (perr != 0 || !xreply) return -4;
    int rc = (int)xpc_dictionary_get_int64(xreply, "result");
    return rc;
}

static void add_remote_sandbox_ext(task_t task, mach_vm_address_t *str_cur,
                                   uint64_t *r_ext, size_t *r_ext_cnt, size_t max_ext,
                                   const char *path, bool with_exec) {
    if (!path || !str_cur || !r_ext || !r_ext_cnt || *r_ext_cnt >= max_ext) return;
    char rp[PATH_MAX];
    if (!realpath(path, rp)) return;
    char *tr = sandbox_extension_issue_file("com.apple.app-sandbox.read", rp, 0);
    if (tr) {
        uint64_t ra = write_remote_str(task, str_cur, tr);
        if (ra) r_ext[(*r_ext_cnt)++] = ra;
        free(tr);
    }
    if (with_exec && *r_ext_cnt < max_ext) {
        char *tx = sandbox_extension_issue_file("com.apple.sandbox.executable", rp, 0);
        if (tx) {
            uint64_t ra = write_remote_str(task, str_cur, tx);
            if (ra) r_ext[(*r_ext_cnt)++] = ra;
            free(tx);
        }
    }
}

static void inject_corenext_into_pid(pid_t pid) {
    if (pid <= 1 || !g_rop_loop) return;
    struct timeval start_tv = {0, 0};
    (void)get_proc_starttime(pid, &start_tv);

    char jbroot[PATH_MAX];
    resolve_jbroot(jbroot, sizeof(jbroot));

    char safe_path[PATH_MAX], dylib_path[PATH_MAX], targets_path[PATH_MAX], ov_path[PATH_MAX];
    snprintf(safe_path, sizeof(safe_path), "%s/basebin/.safe_mode", jbroot);
    if (access(safe_path, F_OK) == 0) return;

    snprintf(dylib_path, sizeof(dylib_path), "%s/basebin/CoreNext.dylib", jbroot);
    if (access(dylib_path, F_OK) != 0) return;

    snprintf(targets_path, sizeof(targets_path), "%s/basebin/corenext_targets.txt", jbroot);
    snprintf(ov_path, sizeof(ov_path), "%s/var/mobile/Library/Preferences/me.fedorovskyi.antumbra.targets.txt", jbroot);

    task_t task = MACH_PORT_NULL;
    kern_return_t tfp_kr = task_for_pid(mach_task_self(), pid, &task);
    if (tfp_kr != KERN_SUCCESS || task == MACH_PORT_NULL) {
        lated_dlog("pid=%d tfp_err=%d", pid, tfp_kr);
        return;
    }

    if (task_is_suspended(task)) {
        lated_dlog("pid=%d suspended_skip", pid);
        safe_port_dealloc(task);
        return;
    }

    /* Do ALL path checks, rule checks, VM alloc, and string writes while dyld is still booting. */
    mach_vm_address_t info_addr = 0;
    core_rule_eval_t ev = {0};
    core_inject_eval_t inj = {0};
    if (!precheck_main_exec_rules(task, jbroot, &info_addr, &ev, &inj)) {
        lated_dlog("pid=%d precheck_fail", pid);
        safe_port_dealloc(task);
        return;
    }

    mach_vm_address_t rmem = 0;
    kern_return_t alloc_kr = mach_vm_allocate(task, &rmem, 0x40000, VM_FLAGS_ANYWHERE);
    if (alloc_kr != KERN_SUCCESS) {
        lated_dlog("pid=%d vm_alloc_err=%d", pid, alloc_kr);
        safe_port_dealloc(task);
        return;
    }

    uint64_t stack1 = (uint64_t)rmem + 0x18000ULL;
    uint64_t stack2 = (uint64_t)rmem + 0x38000ULL;
    mach_vm_address_t pt_out = rmem + 0x39000ULL;
    mach_vm_address_t str_cur = rmem + 0x3a000ULL;

    uint64_t r_ext[32] = {0};
    size_t r_ext_cnt = 0;
    add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, dylib_path, true);
    add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, targets_path, false);
    add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, ov_path, false);
    add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, "/tmp/corenext_diag.enable", false);

    if (inj.mode == CORE_INJECT_ALL || inj.mode == CORE_INJECT_CUSTOM) {
        char jb_lib[PATH_MAX], dyn_lib[PATH_MAX], jb_prefs[PATH_MAX];
        snprintf(jb_lib, sizeof(jb_lib), "%s/usr/lib", jbroot);
        snprintf(dyn_lib, sizeof(dyn_lib), "%s/Library/MobileSubstrate/DynamicLibraries", jbroot);
        snprintf(jb_prefs, sizeof(jb_prefs), "%s/var/mobile/Library/Preferences", jbroot);
        add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, jb_lib, true);
        add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, dyn_lib, true);
        add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, jb_prefs, false);
        if (inj.mode == CORE_INJECT_ALL) {
            char tl_path[PATH_MAX];
            snprintf(tl_path, sizeof(tl_path), "%s/usr/lib/TweakLoader.dylib", jbroot);
            add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, tl_path, true);
        } else if (inj.custom_list[0] != '\0') {
            char list_copy[1024];
            strlcpy(list_copy, inj.custom_list, sizeof(list_copy));
            char *cursor = list_copy;
            while (cursor && *cursor != '\0' && r_ext_cnt < 30) {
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
                        char tw_path[PATH_MAX];
                        snprintf(tw_path, sizeof(tw_path), "%s/usr/lib/TweakInject/%s", jbroot, clean);
                        add_remote_sandbox_ext(task, &str_cur, r_ext, &r_ext_cnt, 32, tw_path, true);
                    }
                }
                cursor = comma ? (comma + 1) : NULL;
            }
        }
    }

    const char *tier_str = (ev.mode == CORE_RULE_STANDARD) ? "standard" : "hardened";
    uint64_t rtk = write_remote_str(task, &str_cur, "__CN_TIER");
    uint64_t rtv = write_remote_str(task, &str_cur, tier_str);
    uint64_t rk = write_remote_str(task, &str_cur, "__CN_JB_ROOT");
    uint64_t rv = write_remote_str(task, &str_cur, jbroot);
    uint64_t rd = write_remote_str(task, &str_cur, dylib_path);
    uint64_t r_sym_tweaks = (inj.mode != CORE_INJECT_DISABLED)
                                ? write_remote_str(task, &str_cur, "core_next_load_late_tweaks")
                                : 0;
    uint64_t r_csv = (inj.mode == CORE_INJECT_CUSTOM && inj.custom_list[0] != '\0')
                         ? write_remote_str(task, &str_cur, inj.custom_list)
                         : 0;

    uint64_t fn_pcreate = (uint64_t)core_strip_u64((uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "pthread_create_from_mach_thread"));
    uint64_t fn_consume = (uint64_t)core_strip_u64((uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "sandbox_extension_consume"));
    uint64_t fn_setenv = (uint64_t)core_strip_u64((uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setenv"));
    uint64_t fn_dlopen = (uint64_t)core_strip_u64((uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "dlopen"));
    uint64_t fn_dlsym = (uint64_t)core_strip_u64((uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "dlsym"));
    uint64_t fn_pexit = (uint64_t)core_strip_u64((uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "pthread_exit"));

    lated_dlog("pid=%d prepared age=%ldms tier=%s inj=%d ext=%zu",
               pid, elapsed_ms(&start_tv), tier_str, (int)inj.mode, r_ext_cnt);

    /* Wait for libSystemInitialized=1 and initial dyld initializers to unwind before dlopen(). */
    uint64_t dyld_start = 0, dyld_end = 0;
    int max_wait_iters = (elapsed_ms(&start_tv) > 15000L) ? 200 : 8000;
    if (!wait_libsystem_initialized(task, info_addr, max_wait_iters, &dyld_start, &dyld_end)) {
        lated_dlog("pid=%d libsys_timeout age=%ldms", pid, elapsed_ms(&start_tv));
        mach_vm_deallocate(task, rmem, 0x40000);
        safe_port_dealloc(task);
        return;
    }
    long ready_age = elapsed_ms(&start_tv);
    bool q_ok = wait_dyld_init_quiescent(task, dyld_start, dyld_end);
    lated_dlog("pid=%d ready=%ldms safe=%ldms q=%d",
               pid, ready_age, elapsed_ms(&start_tv), q_ok ? 1 : 0);

    if (task_is_suspended(task)) {
        lated_dlog("pid=%d suspended_before_bth", pid);
        mach_vm_deallocate(task, rmem, 0x40000);
        safe_port_dealloc(task);
        return;
    }

    arm_thread_state64_t bst;
    memset(&bst, 0, sizeof(bst));
    bst.__x[0] = (uint64_t)pt_out;
    bst.__x[1] = 0;
    bst.__x[2] = g_rop_loop;
    bst.__x[3] = 0;
    set_thread_pc_lr_sp(&bst, fn_pcreate, g_rop_loop, stack1);

    thread_act_t bth = MACH_PORT_NULL;
    kern_return_t tc_kr = thread_create_running(task, ARM_THREAD_STATE64, (thread_state_t)&bst, ARM_THREAD_STATE64_COUNT, &bth);
    if (tc_kr != KERN_SUCCESS) {
        lated_dlog("pid=%d bth_create_err=%d", pid, tc_kr);
        mach_vm_deallocate(task, rmem, 0x40000);
        safe_port_dealloc(task);
        return;
    }

    uint64_t pt_val = 0;
    for (int i = 0; i < 5000; i++) {
        usleep(200);
        mach_vm_size_t out_sz = 8;
        if (mach_vm_read_overwrite(task, pt_out, 8, (mach_vm_address_t)&pt_val, &out_sz) != KERN_SUCCESS) break;
        if (pt_val != 0) break;
    }

    thread_act_array_t th_list = NULL;
    mach_msg_type_number_t th_cnt = 0;
    thread_act_t pth = MACH_PORT_NULL;
    uint64_t rop_stripped = core_strip_u64(g_rop_loop);
    if (pt_val != 0 && task_threads(task, &th_list, &th_cnt) == KERN_SUCCESS && th_list) {
        for (mach_msg_type_number_t i = 0; i < th_cnt; i++) {
            if (th_list[i] == bth) {
                safe_port_dealloc(th_list[i]);
                continue;
            }
            arm_thread_state64_t ts;
            mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
            if (!pth && thread_get_state(th_list[i], ARM_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                if (read_thread_pc_stripped(&ts) == rop_stripped) {
                    pth = th_list[i];
                    continue;
                }
            }
            safe_port_dealloc(th_list[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)th_list, (vm_size_t)th_cnt * sizeof(thread_act_t));
    }

    thread_terminate(bth);
    safe_port_dealloc(bth);

    if (!pth) {
        lated_dlog("pid=%d no_pth pt=%#llx", pid, (unsigned long long)pt_val);
        mach_vm_deallocate(task, rmem, 0x40000);
        safe_port_dealloc(task);
        return;
    }

    uint64_t ret = 0;
    for (size_t i = 0; i < r_ext_cnt; i++) {
        (void)call_in_thread(pth, g_rop_loop, stack2, fn_consume, r_ext[i], 0, 0, &ret);
    }
    if (rtk && rtv) {
        (void)call_in_thread(pth, g_rop_loop, stack2, fn_setenv, rtk, rtv, 1, &ret);
    }
    if (rk && rv) {
        (void)call_in_thread(pth, g_rop_loop, stack2, fn_setenv, rk, rv, 1, &ret);
    }
    int drc = rd ? call_in_thread(pth, g_rop_loop, stack2, fn_dlopen, rd, 2, 0, &ret) : -9;
    lated_dlog("pid=%d ready=%ldms done=%ldms drc=%d handle=%#llx",
               pid, ready_age, elapsed_ms(&start_tv), drc, (unsigned long long)ret);

    if (drc == 0 && ret != 0 && r_sym_tweaks && fn_dlsym && rv) {
        int dbg_rc = lated_set_process_debugged(pid, true);
        lated_dlog("pid=%d set_dbg rc=%d", pid, dbg_rc);
        uint64_t fn_tw = 0;
        int src = call_in_thread(pth, g_rop_loop, stack2, fn_dlsym, ret, r_sym_tweaks, 0, &fn_tw);
        if (src == 0 && fn_tw != 0) {
            uint64_t tw_ret = 0;
            int trc = call_in_thread(pth, g_rop_loop, stack2, core_strip_u64(fn_tw),
                                     (uint64_t)inj.mode, r_csv, rv, &tw_ret);
            lated_dlog("pid=%d tweaks_rc=%d loaded=%lld", pid, trc, (long long)tw_ret);
        } else {
            lated_dlog("pid=%d tweaks_dlsym_rc=%d fn=%#llx", pid, src, (unsigned long long)fn_tw);
        }
    }

    if (thread_suspend(pth) == KERN_SUCCESS) {
        arm_thread_state64_t st;
        mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(pth, ARM_THREAD_STATE64, (thread_state_t)&st, &cnt) == KERN_SUCCESS) {
            memset(&st, 0, sizeof(st));
            st.__x[0] = 0;
            set_thread_pc_lr_sp(&st, fn_pexit, g_rop_loop, stack2);
            thread_set_state(pth, ARM_THREAD_STATE64, (thread_state_t)&st, ARM_THREAD_STATE64_COUNT);
        }
        thread_resume(pth);
        for (int i = 0; i < 100; i++) {
            usleep(500);
            cnt = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(pth, ARM_THREAD_STATE64, (thread_state_t)&st, &cnt) != KERN_SUCCESS) {
                mach_vm_deallocate(task, rmem, 0x40000);
                break;
            }
        }
    }

    safe_port_dealloc(pth);
    safe_port_dealloc(task);
}

static void configure_jetsam_policy(void) {
    pid_t self = getpid();
    cn_memorystatus_priority_properties_t prio = {
        .priority = CN_JETSAM_PRIORITY_SYSTEM_DAEMON,
        .user_data = 0,
    };
    int prc = memorystatus_control(CN_MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES,
                                   self, 0, &prio, sizeof(prio));

    cn_memorystatus_memlimit_properties_t cur = {0};
    int grc = memorystatus_control(CN_MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES,
                                   self, 0, &cur, sizeof(cur));
    int lrc = 0;
    if (grc != 0 || cur.memlimit_active < CN_JETSAM_SOFT_LIMIT_MB ||
        cur.memlimit_inactive < CN_JETSAM_SOFT_LIMIT_MB ||
        cur.memlimit_inactive_attr != 0) {
        lrc = memorystatus_control(CN_MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK,
                                   self, CN_JETSAM_SOFT_LIMIT_MB, NULL, 0);
    }
    lated_dlog("jetsam pid=%d prio_rc=%d lim_rc=%d prev=%d/%u,%d/%u",
               self, prc, lrc, cur.memlimit_active, cur.memlimit_active_attr,
               cur.memlimit_inactive, cur.memlimit_inactive_attr);
}

static void run_blacklist_sync(void) {
    char jbroot[PATH_MAX];
    resolve_jbroot(jbroot, sizeof(jbroot));

    char bin[PATH_MAX];
    snprintf(bin, sizeof(bin), "%s/basebin/antumbra-blacklist", jbroot);
    if (access(bin, X_OK) != 0) {
        snprintf(bin, sizeof(bin), "%s/usr/libexec/antumbra/antumbra-blacklist", jbroot);
        if (access(bin, X_OK) != 0) return;
    }

    char *argv[] = { bin, NULL };
    pid_t child = -1;
    int rc = posix_spawn(&child, bin, NULL, NULL, argv, environ);
    if (rc == 0 && child > 0) {
        int st = 0;
        (void)waitpid(child, &st, 0);
        lated_dlog("bl_sync rc=%d status=%d", rc, st);
    } else {
        lated_dlog("bl_sync spawn_err=%d", rc);
    }
}

static void start_bundle_sync_watcher(void) {
    static int s_apps_fd = -1;
    static dispatch_source_t s_vnode_src = nil;
    static dispatch_queue_t s_sync_q = nil;
    static atomic_bool s_sync_pending = false;

    s_sync_q = dispatch_queue_create("me.fedorovskyi.antumbra.blsync", DISPATCH_QUEUE_SERIAL);
    dispatch_async(s_sync_q, ^{
        run_blacklist_sync();
    });

    s_apps_fd = open("/private/var/containers/Bundle/Application", O_EVTONLY);
    if (s_apps_fd < 0) return;

    s_vnode_src = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, (uintptr_t)s_apps_fd,
                                         DISPATCH_VNODE_WRITE, s_sync_q);
    if (!s_vnode_src) {
        close(s_apps_fd);
        s_apps_fd = -1;
        return;
    }
    dispatch_source_set_event_handler(s_vnode_src, ^{
        bool expected = false;
        if (!atomic_compare_exchange_strong(&s_sync_pending, &expected, true)) {
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), s_sync_q, ^{
            atomic_store(&s_sync_pending, false);
            run_blacklist_sync();
        });
    });
    dispatch_source_set_cancel_handler(s_vnode_src, ^{
        if (s_apps_fd >= 0) {
            close(s_apps_fd);
            s_apps_fd = -1;
        }
    });
    dispatch_resume(s_vnode_src);
}

int main(void) {
    @autoreleasepool {
        configure_jetsam_policy();
        g_rop_loop = find_bdot_security();
        if (!g_rop_loop) return 1;

        start_bundle_sync_watcher();

        dlopen("/System/Library/PrivateFrameworks/BackBoardServices.framework/BackBoardServices", RTLD_NOW);
        Class cls = NSClassFromString(NSSTR("BKSApplicationStateMonitor"));
        if (!cls) return 1;

        static id s_monitor = nil;
        static dispatch_queue_t s_q = nil;
        s_monitor = [[cls alloc] initWithBundleIDs:nil states:0xffffffffU];
        if (!s_monitor) return 1;

        s_q = dispatch_queue_create("me.fedorovskyi.antumbra.lated", DISPATCH_QUEUE_CONCURRENT);
        [s_monitor setHandler:^(NSDictionary *info) {
            NSString *displayID = [info objectForKey:NSSTR("SBApplicationStateDisplayIDKey")];
            if (!bundle_id_is_blacklisted(displayID)) return;
            NSNumber *pidNum = [info objectForKey:NSSTR("SBApplicationStateProcessIDKey")];
            NSNumber *stNum = [info objectForKey:NSSTR("SBApplicationStateKey")];
            pid_t pid = pidNum ? (pid_t)[pidNum intValue] : -1;
            unsigned int st = stNum ? [stNum unsignedIntValue] : 0U;
            lated_dlog("bks_bl id=%s pid=%d st=%u", displayID ? [displayID UTF8String] : "?", pid, st);
            if (!pidNum || !stNum) return;
            if (pid <= 1 || st == 0U || st == 1U || st == 2U) return;
            if (!claim_proc_once(pid)) return;
            dispatch_async(s_q, ^{
                inject_corenext_into_pid(pid);
            });
        }];
    }
    dispatch_main();
    return 0;
}
