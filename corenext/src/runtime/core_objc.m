#import "core_objc.h"

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

extern void core_next_flush_diag_now(void);

#include "../../include/core_pac.h"
#include "../policy/path_norm.h"

static core_diag_ring_t *g_objc_diag = NULL;
static _Atomic uintptr_t g_objc_tweak_loading_tid = 0;

void core_objc_set_tweak_loading(bool loading) {
    uintptr_t val = loading ? (uintptr_t)pthread_self() : 0U;
    atomic_store_explicit(&g_objc_tweak_loading_tid, val, memory_order_release);
}

static bool objc_is_tweak_loading_thread(void) {
    uintptr_t cur = atomic_load_explicit(&g_objc_tweak_loading_tid, memory_order_acquire);
    return cur != 0U && cur == (uintptr_t)pthread_self();
}

typedef struct {
    uintptr_t hook_stripped;
    const void *orig_imp;
} core_swizzle_rec_t;

#define CORE_MAX_SWIZZLES 64
static core_swizzle_rec_t g_swizzles[CORE_MAX_SWIZZLES];
static _Atomic size_t g_swizzle_cnt = 0;
static os_unfair_lock g_swizzle_lock = OS_UNFAIR_LOCK_INIT;

static BOOL (*orig_fileExistsAtPath)(id, SEL, NSString *);
static BOOL (*orig_fileExistsAtPathIsDir)(id, SEL, NSString *, BOOL *);
static BOOL (*orig_isReadableFileAtPath)(id, SEL, NSString *);
static BOOL (*orig_isWritableFileAtPath)(id, SEL, NSString *);
static BOOL (*orig_isExecutableFileAtPath)(id, SEL, NSString *);
static BOOL (*orig_isDeletableFileAtPath)(id, SEL, NSString *);
static NSDictionary *(*orig_attributesOfItemAtPath)(id, SEL, NSString *, NSError **);
static NSArray<NSString *> *(*orig_contentsOfDirectoryAtPath)(id, SEL, NSString *, NSError **);
static NSArray<NSURL *> *(*orig_contentsOfDirectoryAtURL)(id, SEL, NSURL *, NSArray<NSURLResourceKey> *, NSDirectoryEnumerationOptions, NSError **);
static BOOL (*orig_createFileAtPath)(id, SEL, NSString *, NSData *, NSDictionary<NSFileAttributeKey, id> *);
static NSString *(*orig_destinationOfSymbolicLinkAtPath)(id, SEL, NSString *, NSError **);
static BOOL (*orig_urlCheckReachable)(id, SEL, NSError **);
static BOOL (*orig_urlGetResourceValue)(id, SEL, id *, NSURLResourceKey, NSError **);
static NSURL *(*orig_urlResolvingSymlinks)(id, SEL);
static NSURL *(*orig_urlFilePathURL)(id, SEL);
static NSURL *(*orig_urlFileReferenceURL)(id, SEL);
static NSString *(*orig_strResolvingSymlinks)(id, SEL);
static BOOL (*orig_strWriteToFile)(id, SEL, NSString *, BOOL, NSStringEncoding, NSError **);
static BOOL (*orig_dataWriteToFileAtom)(id, SEL, NSString *, BOOL);
static BOOL (*orig_dataWriteToFileOpts)(id, SEL, NSString *, NSDataWritingOptions, NSError **);
static NSArray<NSBundle *> *(*orig_allBundles)(id, SEL);
static NSArray<NSBundle *> *(*orig_allFrameworks)(id, SEL);
static NSBundle *(*orig_bundleWithPath)(id, SEL, NSString *);
static NSBundle *(*orig_bundleWithURL)(id, SEL, NSURL *);
static NSBundle *(*orig_bundleWithIdentifier)(id, SEL, NSString *);
static NSBundle *(*orig_bundleForClass)(id, SEL, Class);
static id (*orig_objectForInfoKey)(id, SEL, NSString *);
static BOOL (*orig_canOpenURL)(id, SEL, NSURL *);
static BOOL (*orig_lsw_can_open_url)(id, SEL, NSURL *);
static BOOL (*orig_lsw_avail_err)(id, SEL, NSURL *, NSError *__autoreleasing *);
static BOOL (*orig_lsw_avail_priv_err)(id, SEL, NSURL *, BOOL, NSError *__autoreleasing *);
static BOOL (*orig_lsw_avail_common_err)(id, SEL, NSURL *, BOOL, NSError *__autoreleasing *);
static NSArray *(*orig_lsw_apps_for_scheme)(id, SEL, NSString *);
static NSURL *(*orig_lsw_url_override)(id, SEL, NSURL *);
static void (*orig_setDelegate)(id, SEL, id);
static _Atomic bool g_uikit_url_installed = false;
static _Atomic bool g_lsw_installed = false;
static _Atomic bool g_delegate_guard_installed = false;
static _Atomic bool g_cluster_rt_seen = false;
static _Atomic bool g_objc_guard_a_installed = false;
static _Atomic bool g_objc_guard_b_installed = false;
static _Atomic bool g_wk_cookie_installed = false;
static void (*orig_ns_cookie_setCookie)(id, SEL, NSHTTPCookie *);
static void (*orig_wk_cookie_setCookie)(id, SEL, NSHTTPCookie *, id);
static NSDictionary<NSString *, NSString *> *(*orig_procEnvironment)(id, SEL);

static NSError *make_no_such_file_err(NSString *path) {
    NSDictionary *info = path ? @{ NSFilePathErrorKey : path } : nil;
    return [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:info];
}

static NSError *make_write_perm_err(NSString *path) {
    NSDictionary *info = path ? @{ NSFilePathErrorKey : path } : nil;
    return [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:info];
}

bool core_objc_is_hidden_image_path(const char *path) {
    return core_path_is_hidden_image(path);
}

bool core_objc_is_hidden_class(Class cls) {
    if (!cls) return false;
    enum { OBJC_CLS_CACHE_SZ = 512 };
    static _Atomic uintptr_t s_cls_cache[OBJC_CLS_CACHE_SZ];
    uintptr_t k = (uintptr_t)cls & ~(uintptr_t)3ULL;
    size_t idx = ((k >> 4) ^ (k >> 13)) & (OBJC_CLS_CACHE_SZ - 1U);
    uintptr_t entry = atomic_load_explicit(&s_cls_cache[idx], memory_order_relaxed);
    if ((entry & ~(uintptr_t)3ULL) == k && (entry & 3ULL) != 0) {
        return (entry & 3ULL) == 2ULL;
    }
    const char *img = class_getImageName(cls);
    bool hid = img ? core_objc_is_hidden_image_path(img) : false;
    if (img != NULL) {
        atomic_store_explicit(&s_cls_cache[idx], k | (hid ? 2ULL : 1ULL), memory_order_relaxed);
    }
    return hid;
}

const void *core_objc_lookup_orig_imp(const void *hook_addr) {
    if (!hook_addr) return NULL;
    uintptr_t stripped = core_strip_ptr(hook_addr);
    size_t cnt = atomic_load_explicit(&g_swizzle_cnt, memory_order_acquire);
    if (cnt > CORE_MAX_SWIZZLES) cnt = CORE_MAX_SWIZZLES;
    for (size_t i = 0; i < cnt; i++) {
        if (g_swizzles[i].hook_stripped == stripped) {
            return g_swizzles[i].orig_imp;
        }
    }
    return NULL;
}

static bool nsstr_is_restricted(NSString *path) {
    if (objc_is_tweak_loading_thread()) return false;
    if (!path || [path length] == 0) return false;
    const char *u = [path UTF8String];
    return u && core_path_is_restricted(u);
}

static bool nsstr_is_restricted_write(NSString *path) {
    if (!path || [path length] == 0) return false;
    const char *u = [path UTF8String];
    if (!u) return false;
    if (core_path_is_restricted(u)) return true;
    char norm[1024];
    if (!core_path_normalize(u, norm, sizeof(norm))) return false;
    return strncmp(norm, "/private/", 9) == 0 && strchr(norm + 9, '/') == NULL;
}

static bool nsurl_is_restricted(NSURL *url) {
    if (!url || ![url isFileURL]) return false;
    return nsstr_is_restricted([url path]);
}

static void objc_logf(const char *tag, const char *detail) {
    if (!g_objc_diag) return;
    char line[CORE_DIAG_LINE_MAX];
    snprintf(line, sizeof(line), "%s %s", tag, detail ? detail : "");
    core_diag_ring_push(g_objc_diag, line);
}

static bool is_hidden_bundle(NSBundle *b) {
    NSString *p = [b bundlePath];
    if (!p) return false;
    const char *utf8 = [p UTF8String];
    return utf8 && core_objc_is_hidden_image_path(utf8);
}

static BOOL hook_fileExistsAtPath(id self, SEL _cmd, NSString *path) {
    if (!objc_is_tweak_loading_thread() && path) {
        const char *u = [path UTF8String];
        if (u && core_path_is_restricted(u)) {
            objc_logf("BLOCK_NSFM", u);
            return NO;
        }
    }
    return orig_fileExistsAtPath(self, _cmd, path);
}

static BOOL hook_fileExistsAtPathIsDir(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (!objc_is_tweak_loading_thread() && path) {
        const char *u = [path UTF8String];
        if (u && core_path_is_restricted(u)) {
            objc_logf("BLOCK_NSFM_DIR", u);
            if (isDir) *isDir = NO;
            return NO;
        }
    }
    return orig_fileExistsAtPathIsDir(self, _cmd, path, isDir);
}

static BOOL hook_isReadableFileAtPath(id self, SEL _cmd, NSString *path) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_READ", [path UTF8String]);
        return NO;
    }
    return orig_isReadableFileAtPath(self, _cmd, path);
}

static BOOL hook_isWritableFileAtPath(id self, SEL _cmd, NSString *path) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_WRITE", [path UTF8String]);
        return NO;
    }
    return orig_isWritableFileAtPath(self, _cmd, path);
}

static BOOL hook_isExecutableFileAtPath(id self, SEL _cmd, NSString *path) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_EXEC", [path UTF8String]);
        return NO;
    }
    return orig_isExecutableFileAtPath(self, _cmd, path);
}

static BOOL hook_isDeletableFileAtPath(id self, SEL _cmd, NSString *path) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_DEL", [path UTF8String]);
        return NO;
    }
    return orig_isDeletableFileAtPath(self, _cmd, path);
}

static NSDictionary *hook_attributesOfItemAtPath(id self, SEL _cmd, NSString *path, NSError **error) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_ATTR", [path UTF8String]);
        if (error) *error = make_no_such_file_err(path);
        return nil;
    }
    return orig_attributesOfItemAtPath(self, _cmd, path, error);
}

static NSArray<NSString *> *hook_contentsOfDirectoryAtPath(id self, SEL _cmd, NSString *path, NSError **error) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_LIST", [path UTF8String]);
        if (error) *error = make_no_such_file_err(path);
        return nil;
    }
    NSArray<NSString *> *raw = orig_contentsOfDirectoryAtPath(self, _cmd, path, error);
    if (!raw || [raw count] == 0) return raw;
    NSMutableArray<NSString *> *kept = [NSMutableArray arrayWithCapacity:[raw count]];
    for (NSString *entry in raw) {
        NSString *full = path ? [path stringByAppendingPathComponent:entry] : entry;
        if (!nsstr_is_restricted(full)) [kept addObject:entry];
    }
    return [kept count] == [raw count] ? raw : [kept copy];
}

static NSArray<NSURL *> *hook_contentsOfDirectoryAtURL(
    id self, SEL _cmd, NSURL *url, NSArray<NSURLResourceKey> *keys,
    NSDirectoryEnumerationOptions mask, NSError **error) {
    if (nsurl_is_restricted(url)) {
        objc_logf("BLOCK_NSFM_LISTURL", [[url path] UTF8String]);
        if (error) *error = make_no_such_file_err([url path]);
        return nil;
    }
    NSArray<NSURL *> *raw = orig_contentsOfDirectoryAtURL(self, _cmd, url, keys, mask, error);
    if (!raw || [raw count] == 0) return raw;
    NSMutableArray<NSURL *> *kept = [NSMutableArray arrayWithCapacity:[raw count]];
    for (NSURL *item in raw) {
        if (!nsurl_is_restricted(item)) [kept addObject:item];
    }
    return [kept count] == [raw count] ? raw : [kept copy];
}

static BOOL hook_createFileAtPath(id self, SEL _cmd, NSString *path, NSData *data,
                                  NSDictionary<NSFileAttributeKey, id> *attr) {
    if (nsstr_is_restricted_write(path)) {
        objc_logf("BLOCK_NSFM_CREATE", [path UTF8String]);
        return NO;
    }
    return orig_createFileAtPath(self, _cmd, path, data, attr);
}

static NSString *hook_destinationOfSymbolicLinkAtPath(id self, SEL _cmd, NSString *path, NSError **error) {
    if (nsstr_is_restricted(path)) {
        objc_logf("BLOCK_NSFM_LINK", [path UTF8String]);
        if (error) *error = make_no_such_file_err(path);
        return nil;
    }
    NSString *dst = orig_destinationOfSymbolicLinkAtPath(self, _cmd, path, error);
    if (dst && nsstr_is_restricted(dst)) {
        objc_logf("BLOCK_NSFM_LINKDST", [dst UTF8String]);
        if (error) *error = make_no_such_file_err(path);
        return nil;
    }
    return dst;
}

static BOOL hook_urlCheckReachable(id self, SEL _cmd, NSError **error) {
    if (nsurl_is_restricted((NSURL *)self)) {
        objc_logf("BLOCK_NSURL_REACH", [[(NSURL *)self path] UTF8String]);
        if (error) *error = make_no_such_file_err([(NSURL *)self path]);
        return NO;
    }
    return orig_urlCheckReachable(self, _cmd, error);
}

static BOOL hook_urlGetResourceValue(id self, SEL _cmd, id *value, NSURLResourceKey key, NSError **error) {
    if (nsurl_is_restricted((NSURL *)self)) {
        objc_logf("BLOCK_NSURL_RES", [[(NSURL *)self path] UTF8String]);
        if (value) *value = nil;
        if (error) *error = make_no_such_file_err([(NSURL *)self path]);
        return NO;
    }
    return orig_urlGetResourceValue(self, _cmd, value, key, error);
}

static NSURL *hook_urlResolvingSymlinks(id self, SEL _cmd) {
    NSURL *res = orig_urlResolvingSymlinks(self, _cmd);
    if (nsurl_is_restricted((NSURL *)self) || nsurl_is_restricted(res)) {
        objc_logf("BLOCK_NSURL_SYML", [[(NSURL *)self path] UTF8String]);
        return [(NSURL *)self URLByStandardizingPath];
    }
    return res;
}

static NSURL *hook_urlFilePathURL(id self, SEL _cmd) {
    NSURL *res = orig_urlFilePathURL(self, _cmd);
    if (nsurl_is_restricted(res)) {
        objc_logf("BLOCK_NSURL_FPATH", [[res path] UTF8String]);
        return nil;
    }
    return res;
}

static NSURL *hook_urlFileReferenceURL(id self, SEL _cmd) {
    NSURL *res = orig_urlFileReferenceURL(self, _cmd);
    if (nsurl_is_restricted((NSURL *)self) || nsurl_is_restricted(res)) {
        objc_logf("BLOCK_NSURL_FREF", [[(NSURL *)self path] UTF8String]);
        return nil;
    }
    return res;
}

static NSString *hook_strResolvingSymlinks(id self, SEL _cmd) {
    NSString *res = orig_strResolvingSymlinks(self, _cmd);
    if (nsstr_is_restricted((NSString *)self) || nsstr_is_restricted(res)) {
        objc_logf("BLOCK_NSSTR_SYML", [(NSString *)self UTF8String]);
        return [(NSString *)self stringByStandardizingPath];
    }
    return res;
}

static BOOL hook_strWriteToFile(id self, SEL _cmd, NSString *path, BOOL useAux,
                                NSStringEncoding enc, NSError **error) {
    if (nsstr_is_restricted_write(path)) {
        objc_logf("BLOCK_NSSTR_WRITE", [path UTF8String]);
        if (error) *error = make_write_perm_err(path);
        return NO;
    }
    return orig_strWriteToFile(self, _cmd, path, useAux, enc, error);
}

static BOOL hook_dataWriteToFileAtom(id self, SEL _cmd, NSString *path, BOOL useAux) {
    if (nsstr_is_restricted_write(path)) {
        objc_logf("BLOCK_NSDATA_WRITE", [path UTF8String]);
        return NO;
    }
    return orig_dataWriteToFileAtom(self, _cmd, path, useAux);
}

static BOOL hook_dataWriteToFileOpts(id self, SEL _cmd, NSString *path,
                                     NSDataWritingOptions opts, NSError **error) {
    if (nsstr_is_restricted_write(path)) {
        objc_logf("BLOCK_NSDATA_WRITE_OPT", [path UTF8String]);
        if (error) *error = make_write_perm_err(path);
        return NO;
    }
    return orig_dataWriteToFileOpts(self, _cmd, path, opts, error);
}

static NSDictionary<NSString *, NSString *> *hook_procEnvironment(id self, SEL _cmd) {
    NSDictionary<NSString *, NSString *> *raw = orig_procEnvironment(self, _cmd);
    if (!raw || (!raw[@"DYLD_INSERT_LIBRARIES"] && !raw[@"_MSSafeMode"] && !raw[@"DISABLE_TWEAKS"])) {
        return raw;
    }
    NSMutableDictionary<NSString *, NSString *> *clean = [raw mutableCopy];
    [clean removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
    [clean removeObjectForKey:@"_MSSafeMode"];
    [clean removeObjectForKey:@"DISABLE_TWEAKS"];
    objc_logf("STRIP_PROC_ENV", "DYLD_INSERT_LIBRARIES");
    return [clean copy];
}

static NSArray<NSBundle *> *filter_bundles(NSArray<NSBundle *> *raw) {
    if (!raw || [raw count] == 0) return raw;
    NSMutableArray<NSBundle *> *filtered = nil;
    for (NSBundle *b in raw) {
        if (is_hidden_bundle(b)) {
            if (!filtered) {
                filtered = [NSMutableArray arrayWithCapacity:[raw count]];
                for (NSBundle *prev in raw) {
                    if (prev == b) break;
                    [filtered addObject:prev];
                }
            }
            continue;
        }
        if (filtered) {
            [filtered addObject:b];
        }
    }
    return filtered ? [filtered copy] : raw;
}

static NSArray<NSBundle *> *hook_allBundles(id self, SEL _cmd) {
    return filter_bundles(orig_allBundles(self, _cmd));
}

static NSArray<NSBundle *> *hook_allFrameworks(id self, SEL _cmd) {
    return filter_bundles(orig_allFrameworks(self, _cmd));
}

static NSBundle *hook_bundleWithPath(id self, SEL _cmd, NSString *path) {
    if (objc_is_tweak_loading_thread()) {
        return orig_bundleWithPath(self, _cmd, path);
    }
    if (path && core_objc_is_hidden_image_path([path UTF8String])) {
        objc_logf("BLOCK_BUNDLE_PATH", [path UTF8String]);
        return nil;
    }
    NSBundle *b = orig_bundleWithPath(self, _cmd, path);
    return (b && is_hidden_bundle(b)) ? nil : b;
}

static NSBundle *hook_bundleWithURL(id self, SEL _cmd, NSURL *url) {
    if (objc_is_tweak_loading_thread()) {
        return orig_bundleWithURL(self, _cmd, url);
    }
    if (url && [url isFileURL]) {
        NSString *p = [url path];
        if (p && core_objc_is_hidden_image_path([p UTF8String])) {
            objc_logf("BLOCK_BUNDLE_URL", [p UTF8String]);
            return nil;
        }
    }
    NSBundle *b = orig_bundleWithURL(self, _cmd, url);
    return (b && is_hidden_bundle(b)) ? nil : b;
}

static NSBundle *hook_bundleWithIdentifier(id self, SEL _cmd, NSString *ident) {
    if (ident) {
        const char *u = [ident UTF8String];
        if (u && (strstr(u, "cydia") || strstr(u, "sileo") || strstr(u, "opa334") ||
                  strstr(u, "ellekit") || strstr(u, "corenext") || strstr(u, "coolstar"))) {
            objc_logf("BLOCK_BUNDLE_ID", u);
            return nil;
        }
    }
    NSBundle *b = orig_bundleWithIdentifier(self, _cmd, ident);
    if (b && is_hidden_bundle(b)) {
        objc_logf("BLOCK_BUNDLE_ID", ident ? [ident UTF8String] : "");
        return nil;
    }
    return b;
}

static NSBundle *hook_bundleForClass(id self, SEL _cmd, Class aClass) {
    if (core_objc_is_hidden_class(aClass)) {
        objc_logf("BLOCK_BUNDLE_CLS", class_getName(aClass));
        return nil;
    }
    NSBundle *b = orig_bundleForClass(self, _cmd, aClass);
    return (b && is_hidden_bundle(b)) ? nil : b;
}

static id hook_objectForInfoKey(id self, SEL _cmd, NSString *key) {
    if (key && [key isEqualToString:@"SignerIdentity"]) {
        objc_logf("BLOCK_INFO_KEY", "SignerIdentity");
        return nil;
    }
    return orig_objectForInfoKey(self, _cmd, key);
}

static BOOL is_jb_scheme(NSString *scheme) {
    if (!scheme) return NO;
    NSString *low = [scheme lowercaseString];
    return [low isEqualToString:@"cydia"] || [low isEqualToString:@"sileo"] ||
           [low isEqualToString:@"zbra"] || [low isEqualToString:@"zebra"] ||
           [low isEqualToString:@"undecimus"] || [low isEqualToString:@"filza"] ||
           [low isEqualToString:@"activator"] || [low isEqualToString:@"santander"];
}

static BOOL is_jb_url(NSURL *url) {
    if (!url) return NO;
    if (is_jb_scheme([url scheme])) return YES;
    NSString *abs = [[url absoluteString] lowercaseString];
    if (abs && [abs hasPrefix:@"apple-magnifier://install"]) return YES;
    return NO;
}

static BOOL hook_canOpenURL(id self, SEL _cmd, NSURL *url) {
    if (url && access("/tmp/cn_trace_api", F_OK) == 0) {
        const char *sc = [[url absoluteString] UTF8String];
        objc_logf("TR_URL", sc ? sc : "?");
        core_next_flush_diag_now();
    }
    if (is_jb_url(url)) {
        objc_logf("BLOCK_URL", [[url scheme] UTF8String]);
        return NO;
    }
    return orig_canOpenURL(self, _cmd, url);
}

static BOOL hook_lsw_can_open_url(id self, SEL _cmd, NSURL *url) {
    if (url && access("/tmp/cn_trace_api", F_OK) == 0) {
        const char *us = [[url absoluteString] UTF8String];
        objc_logf("TR_LSW_URL", us ? us : "?");
        core_next_flush_diag_now();
    }
    if (is_jb_url(url)) {
        objc_logf("BLOCK_LSW_URL", [[url absoluteString] UTF8String]);
        return NO;
    }
    return orig_lsw_can_open_url ? orig_lsw_can_open_url(self, _cmd, url) : NO;
}

static BOOL hook_lsw_avail_err(id self, SEL _cmd, NSURL *url, NSError *__autoreleasing *err) {
    if (is_jb_url(url)) {
        objc_logf("BLOCK_LSW_AVAIL2", [[url absoluteString] UTF8String]);
        if (err) {
            *err = [NSError errorWithDomain:NSOSStatusErrorDomain code:-10814 userInfo:nil];
        }
        return NO;
    }
    return orig_lsw_avail_err ? orig_lsw_avail_err(self, _cmd, url, err) : NO;
}

static BOOL hook_lsw_avail_priv_err(id self, SEL _cmd, NSURL *url, BOOL priv, NSError *__autoreleasing *err) {
    if (is_jb_url(url)) {
        objc_logf("BLOCK_LSW_AVAIL3", [[url absoluteString] UTF8String]);
        if (err) {
            *err = [NSError errorWithDomain:NSOSStatusErrorDomain code:-10814 userInfo:nil];
        }
        return NO;
    }
    BOOL orig_ok = orig_lsw_avail_priv_err ? orig_lsw_avail_priv_err(self, _cmd, url, priv, err) : NO;
    if (url && access("/tmp/cn_trace_api", F_OK) == 0) {
        NSError *oe = err ? *err : nil;
        char msg[256];
        snprintf(msg, sizeof(msg), "url=%.120s priv=%d orig=%d err=%s/%ld",
                 [[url absoluteString] UTF8String], (int)priv, (int)orig_ok,
                 oe ? [[oe domain] UTF8String] : "nil", oe ? (long)[oe code] : 0L);
        objc_logf("TR_LSW_AVAIL3", msg);
        core_next_flush_diag_now();
    }
    return orig_ok;
}

static BOOL hook_lsw_avail_common_err(id self, SEL _cmd, NSURL *url, BOOL priv, NSError *__autoreleasing *err) {
    if (is_jb_url(url)) {
        objc_logf("BLOCK_LSW_COMMON", [[url absoluteString] UTF8String]);
        if (err) {
            *err = [NSError errorWithDomain:NSOSStatusErrorDomain code:-10814 userInfo:nil];
        }
        return NO;
    }
    return orig_lsw_avail_common_err ? orig_lsw_avail_common_err(self, _cmd, url, priv, err) : NO;
}

static NSArray *hook_lsw_apps_for_scheme(id self, SEL _cmd, NSString *scheme) {
    if (scheme && access("/tmp/cn_trace_api", F_OK) == 0) {
        objc_logf("TR_LSW_SCH", [scheme UTF8String]);
        core_next_flush_diag_now();
    }
    if (is_jb_scheme(scheme)) {
        objc_logf("BLOCK_LSW_SCH", [scheme UTF8String]);
        return @[];
    }
    return orig_lsw_apps_for_scheme ? orig_lsw_apps_for_scheme(self, _cmd, scheme) : @[];
}

static NSURL *hook_lsw_url_override(id self, SEL _cmd, NSURL *url) {
    NSURL *oret = orig_lsw_url_override ? orig_lsw_url_override(self, _cmd, url) : url;
    if (url && access("/tmp/cn_trace_api", F_OK) == 0) {
        char msg[256];
        snprintf(msg, sizeof(msg), "in=%.100s orig=%.100s",
                 [[url absoluteString] UTF8String],
                 oret ? [[oret absoluteString] UTF8String] : "nil");
        objc_logf("TR_LSW_OVR", msg);
        core_next_flush_diag_now();
    }
    if (is_jb_url(url)) {
        objc_logf("BLOCK_LSW_OVR", [[url absoluteString] UTF8String]);
        return url;
    }
    return oret;
}

static void unmask_ascii_cstr(const uint8_t *enc, size_t len, char *out) {
    volatile uint8_t seed = 0x5aU;
    uint8_t s = seed;
    for (size_t i = 0; i < len; i++) {
        uint8_t k = (uint8_t)(s ^ (uint8_t)((i * 13U) & 0xffU));
        out[i] = (char)(enc[i] ^ k);
    }
}

static Class lookup_masked_class(const uint8_t *enc, size_t len) {
    char buf[96];
    if (!enc || len == 0 || len > sizeof(buf)) return Nil;
    unmask_ascii_cstr(enc, len, buf);
    buf[len - 1] = '\0';
    Class c = objc_getClass(buf);
    volatile char *vp = buf;
    for (size_t i = 0; i < len; i++) vp[i] = '\0';
    return c;
}

static void hook_setDelegate(id self, SEL _cmd, id delegate) {
    const char *cname = delegate ? class_getName(object_getClass(delegate)) : "(nil)";
    const char *img = delegate ? class_getImageName(object_getClass(delegate)) : NULL;
    if (delegate && !img) {
        objc_logf("DELEGATE_BLOCK_PROXY", cname);
        return;
    }
    objc_logf("DELEGATE_PASS", cname);
    if (orig_setDelegate) {
        orig_setDelegate(self, _cmd, delegate);
    }
}

static _Atomic uint32_t g_cluster_rt_scanned_cnt = 0;

static bool has_cluster_runtime(const char *loaded_path) {
    if (atomic_load_explicit(&g_cluster_rt_seen, memory_order_acquire)) return true;
    static const uint64_t kClusterRtSuffix2Hash = 0xd52edc8f26ce384eULL;
    if (loaded_path) {
        if (core_path_matches_suffix2_hash(loaded_path, kClusterRtSuffix2Hash)) {
            atomic_store_explicit(&g_cluster_rt_seen, true, memory_order_release);
            return true;
        }
        return false;
    }
    uint32_t cnt = _dyld_image_count();
    uint32_t prev = atomic_load_explicit(&g_cluster_rt_scanned_cnt, memory_order_relaxed);
    if (cnt == prev) return false;
    atomic_store_explicit(&g_cluster_rt_scanned_cnt, cnt, memory_order_relaxed);
    for (uint32_t i = 0; i < cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && core_path_matches_suffix2_hash(name, kClusterRtSuffix2Hash)) {
            atomic_store_explicit(&g_cluster_rt_seen, true, memory_order_release);
            return true;
        }
    }
    return false;
}

static void record_swizzle(IMP repl, IMP orig) {
    if (!repl || !orig) return;
    os_unfair_lock_lock(&g_swizzle_lock);
    size_t idx = atomic_load_explicit(&g_swizzle_cnt, memory_order_relaxed);
    if (idx < CORE_MAX_SWIZZLES) {
        g_swizzles[idx].hook_stripped = core_strip_ptr((const void *)repl);
        g_swizzles[idx].orig_imp = (const void *)orig;
        atomic_store_explicit(&g_swizzle_cnt, idx + 1, memory_order_release);
    }
    os_unfair_lock_unlock(&g_swizzle_lock);
}

static void swizzle_method(Class cls, SEL sel, IMP repl, IMP *out_orig, bool is_class_method) {
    if (!cls) return;
    Method m = is_class_method ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP orig = method_setImplementation(m, repl);
    *out_orig = orig;
    record_swizzle(repl, orig);
}

static BOOL hook_objc_guard_yes(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static void try_install_objc_guard_a(void) {
    if (atomic_load_explicit(&g_objc_guard_a_installed, memory_order_acquire)) return;
    static const uint8_t kRootCls[] = {
        0x0e, 0x25, 0x21, 0x13, 0x1d, 0x7a, 0x7f, 0x75, 0x61, 0x6b, 0x93, 0xfb, 0x92, 0xb8, 0xb8, 0xd0,
        0xd2, 0xc0, 0xc5, 0xcc, 0x2c, 0x2f, 0x16, 0x1e, 0x0d, 0x6b, 0x4b, 0x6d, 0x53, 0x40, 0xb7, 0xc9
    };
    Class rootCls = lookup_masked_class(kRootCls, sizeof(kRootCls));
    if (!rootCls) return;

    static const uint8_t kChk0[] = {
        0x0e, 0x25, 0x21, 0x13, 0x1d, 0x7a, 0x7f, 0x75, 0x61, 0x6b, 0x93, 0xfb, 0x92, 0xb8, 0xb8, 0xda,
        0xe5, 0xea, 0xc0, 0xdf, 0x31, 0x26, 0x2d, 0x02, 0x07, 0x7b, 0x4e, 0x6c, 0x5a, 0x46, 0x9f, 0xa1,
        0x9f, 0x94, 0x8b, 0x9d
    };
    static const uint8_t kChk2[] = {
        0x0e, 0x25, 0x21, 0x13, 0x1d, 0x7a, 0x7f, 0x75, 0x61, 0x6b, 0x93, 0xfb, 0x92, 0xb8, 0xb8, 0xd0,
        0xd2, 0xc0, 0xc5, 0xcc, 0x2c, 0x2f, 0x07, 0x1e, 0x06, 0x7a, 0x41, 0x6b, 0x42, 0x46, 0xbb, 0xbb,
        0x93, 0x83, 0x99, 0xde, 0xe6, 0xde, 0xd7, 0xca, 0x52
    };
    static const uint8_t kChk3[] = {
        0x0e, 0x25, 0x21, 0x13, 0x1d, 0x7a, 0x7f, 0x75, 0x61, 0x6b, 0x93, 0xfb, 0x92, 0xb8, 0xb8, 0xdd,
        0xef, 0xe5, 0xc5, 0xca, 0x39, 0x2e, 0x36, 0x32, 0x0a, 0x7a, 0x6b, 0x6e, 0x36
    };
    static const uint8_t kChk4[] = {
        0x0e, 0x25, 0x21, 0x13, 0x1d, 0x7a, 0x7f, 0x75, 0x61, 0x6b, 0x93, 0xfb, 0x92, 0xb8, 0xb8, 0xd0,
        0xd2, 0xc0, 0xc5, 0xcc, 0x2c, 0x2f, 0x00, 0x14, 0x00, 0x6a, 0x6f, 0x62, 0x53, 0x51, 0x9f, 0xa1,
        0x9f, 0x94, 0x8b, 0x9d
    };
    static const uint8_t kHandlerCls[] = {
        0x0e, 0x1c, 0x14, 0x2e, 0x0b, 0x78, 0x61, 0x73, 0x5b, 0x5b, 0xa1, 0x96, 0xae, 0x96, 0x8f, 0xf2,
        0xc2, 0xe6, 0xde, 0xc9, 0x32, 0x2e, 0x36, 0x71
    };
    const struct { const uint8_t *enc; size_t len; } kSecClasses[] = {
        { kChk0, sizeof(kChk0) },
        { kRootCls, sizeof(kRootCls) },
        { kChk2, sizeof(kChk2) },
        { kChk3, sizeof(kChk3) },
        { kChk4, sizeof(kChk4) },
    };
    SEL isSec = sel_registerName("isSecure");
    int cnt = 0;
    for (size_t i = 0; i < sizeof(kSecClasses) / sizeof(kSecClasses[0]); i++) {
        Class c = lookup_masked_class(kSecClasses[i].enc, kSecClasses[i].len);
        if (c && class_getInstanceMethod(c, isSec)) {
            IMP orig = NULL;
            swizzle_method(c, isSec, (IMP)hook_objc_guard_yes, &orig, false);
            cnt++;
        }
    }
    Class hCls = lookup_masked_class(kHandlerCls, sizeof(kHandlerCls));
    SEL didPass = sel_registerName("didPassChecks");
    if (hCls && class_getInstanceMethod(hCls, didPass)) {
        IMP orig = NULL;
        swizzle_method(hCls, didPass, (IMP)hook_objc_guard_yes, &orig, false);
        cnt++;
    }
    if (cnt > 0) {
        bool exp = false;
        if (atomic_compare_exchange_strong(&g_objc_guard_a_installed, &exp, true) && g_objc_diag) {
            core_diag_ring_push(g_objc_diag, "objc_guard_a_installed");
        }
    }
}

static BOOL hook_objc_guard_b_no0(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return NO;
}

static BOOL hook_objc_guard_b_no1(id self, SEL _cmd, id a) {
    (void)self;
    (void)_cmd;
    (void)a;
    return NO;
}

static BOOL hook_objc_guard_b_no2(id self, SEL _cmd, id a, id b) {
    (void)self;
    (void)_cmd;
    (void)a;
    (void)b;
    return NO;
}

static void hook_objc_guard_b_noop0(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
}

static void hook_objc_guard_b_noop2(id self, SEL _cmd, id a, id b) {
    (void)self;
    (void)_cmd;
    (void)a;
    (void)b;
}

static BOOL hook_objc_guard_b_is_jb(id self, SEL _cmd, id cb) {
    (void)self;
    (void)_cmd;
    if (cb) ((void (^)(BOOL))cb)(NO);
    return NO;
}

static void hook_objc_guard_b_determine(id self, SEL _cmd, BOOL rep, id cb) {
    (void)self;
    (void)_cmd;
    (void)rep;
    if (cb) ((void (^)(BOOL))cb)(NO);
}

static void try_install_objc_guard_b(void) {
    if (atomic_load_explicit(&g_objc_guard_b_installed, memory_order_acquire)) return;
    static const uint8_t kItemCls[] = {
        0x1e, 0x03, 0x10, 0x0f, 0x01, 0x6f, 0x71, 0x62, 0x46, 0x46, 0xb7, 0xbb, 0x8f, 0x87, 0x89, 0xf4, 0x8a
    };
    static const uint8_t kJbCls[] = {
        0x1e, 0x03, 0x0a, 0x1c, 0x07, 0x77, 0x76, 0x73, 0x57, 0x4e, 0xb3, 0xa6, 0xc6
    };
    static const uint8_t kCfgCls[] = {
        0x1e, 0x03, 0x0d, 0x12, 0x0c, 0x72, 0x78, 0x64, 0x62, 0x5d, 0xb7, 0xa1, 0xa3, 0x90, 0x98, 0xda,
        0xe5, 0xe9, 0xd6, 0xc4, 0x39, 0x3e, 0x36, 0x10, 0x16, 0x76, 0x67, 0x6b, 0x36
    };
    Class pi = lookup_masked_class(kItemCls, sizeof(kItemCls));
    if (!pi) return;
    Class jb = lookup_masked_class(kJbCls, sizeof(kJbCls));
    Class cfg = lookup_masked_class(kCfgCls, sizeof(kCfgCls));
    struct { Class cls; const char *sel; IMP fn; } items[] = {
        { pi,  "terminateApp:withReason:", (IMP)hook_objc_guard_b_noop2 },
        { pi,  "terminateApp", (IMP)hook_objc_guard_b_noop0 },
        { pi,  "shouldBlock", (IMP)hook_objc_guard_b_no0 },
        { pi,  "shouldBlockFromCaller:", (IMP)hook_objc_guard_b_no1 },
        { jb,  "isJailbroken:", (IMP)hook_objc_guard_b_is_jb },
        { jb,  "determineIfJailbrokenAndReportEvents:withCallback:", (IMP)hook_objc_guard_b_determine },
        { cfg, "shouldBlockDataType:fromCaller:", (IMP)hook_objc_guard_b_no2 },
    };
    int cnt = 0;
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        Class c = items[i].cls;
        SEL s = sel_registerName(items[i].sel);
        if (c && class_getInstanceMethod(c, s)) {
            IMP orig = NULL;
            swizzle_method(c, s, items[i].fn, &orig, false);
            cnt++;
        }
    }
    if (cnt > 0) {
        bool exp = false;
        if (atomic_compare_exchange_strong(&g_objc_guard_b_installed, &exp, true) && g_objc_diag) {
            core_diag_ring_push(g_objc_diag, "objc_guard_b_installed");
        }
    }
}

static id maybe_sanitize_xs_cookie(id cookie) {
    if (!cookie || ![cookie isKindOfClass:[NSHTTPCookie class]]) return cookie;
    NSHTTPCookie *c = (NSHTTPCookie *)cookie;
    NSString *name = [c name];
    if (!name || ![name isEqualToString:@"xs"]) return cookie;
    NSString *val = [c value];
    if (!val || [val length] == 0 || [val length] >= 512) return cookie;
    const char *raw = [val UTF8String];
    char clean[512];
    if (!raw || !core_sanitize_xs_cookie_value(raw, clean, sizeof(clean))) return cookie;
    NSMutableDictionary *props = [[c properties] mutableCopy];
    if (!props) return cookie;
    NSString *cleanStr = [NSString stringWithUTF8String:clean];
    if (!cleanStr) return cookie;
    props[NSHTTPCookieValue] = cleanStr;
    NSHTTPCookie *updated = [NSHTTPCookie cookieWithProperties:props];
    if (!updated) return cookie;
    objc_logf("SANITIZE_XS", clean);
    return updated;
}

static void hook_ns_cookie_setCookie(id self, SEL _cmd, NSHTTPCookie *cookie) {
    NSHTTPCookie *sanitized = maybe_sanitize_xs_cookie(cookie);
    orig_ns_cookie_setCookie(self, _cmd, sanitized);
}

static void hook_wk_cookie_setCookie(id self, SEL _cmd, NSHTTPCookie *cookie, id completionHandler) {
    NSHTTPCookie *sanitized = maybe_sanitize_xs_cookie(cookie);
    orig_wk_cookie_setCookie(self, _cmd, sanitized, completionHandler);
}

static void try_install_wk_cookie_adapter(void) {
    if (atomic_load_explicit(&g_wk_cookie_installed, memory_order_acquire)) return;
    Class wk_store = objc_getClass("WKHTTPCookieStore");
    if (!wk_store) return;
    bool exp = false;
    if (atomic_compare_exchange_strong(&g_wk_cookie_installed, &exp, true)) {
        swizzle_method(wk_store, @selector(setCookie:completionHandler:),
                       (IMP)hook_wk_cookie_setCookie, (IMP *)&orig_wk_cookie_setCookie, false);
        if (g_objc_diag) {
            core_diag_ring_push(g_objc_diag, "wk_cookie_adapter_installed");
        }
    }
}

static id (*orig_diag_alert)(id, SEL, NSString *, NSString *, NSInteger);
static void (*orig_diag_present)(id, SEL, id, BOOL, id);
static void (*orig_diag_set_root)(id, SEL, id);
static void (*orig_diag_appear)(id, SEL, BOOL);
static void (*orig_diag_attest_gen)(id, SEL, id);
static void (*orig_diag_attest_key)(id, SEL, id, id, id);
static id (*orig_diag_cause_init)(id, SEL, id);
static _Atomic bool g_diag_cause_installed = false;
static BOOL (*orig_diag_la_can_eval)(id, SEL, NSInteger, NSError *__autoreleasing *);
static _Atomic bool g_diag_la_installed = false;
static void (*orig_diag_post_notif)(id, SEL, NSNotificationName, id, NSDictionary *);
static id (*orig_diag_nserror_init)(id, SEL, NSErrorDomain, NSInteger, NSDictionary *);
static id (*orig_diag_timer)(id, SEL, NSTimeInterval, BOOL, id);

static uint64_t diag_fnv1a64(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void log_ui_stack_line(const char *tag, const char *detail) {
    char bt[256] = {0};
    NSArray<NSNumber *> *addrs = [NSThread callStackReturnAddresses];
    size_t pos = 0;
    NSUInteger lim = [addrs count] < 7 ? [addrs count] : 7;
    for (NSUInteger i = 1; i < lim && pos + 32 < sizeof(bt); i++) {
        uintptr_t p = (uintptr_t)[addrs[i] unsignedLongLongValue];
        Dl_info di;
        memset(&di, 0, sizeof(di));
        if (dladdr((const void *)p, &di) && di.dli_fname && di.dli_fbase) {
            const char *bn = strrchr(di.dli_fname, '/');
            bn = bn ? bn + 1 : di.dli_fname;
            uintptr_t off = p - (uintptr_t)di.dli_fbase;
            int w = snprintf(bt + pos, sizeof(bt) - pos, "%s%s+0x%lx",
                             pos > 0 ? " < " : "", bn, (unsigned long)off);
            if (w > 0) pos += (size_t)w;
        }
    }
    char full[CORE_DIAG_LINE_MAX];
    snprintf(full, sizeof(full), "%s | bt=[%s]", detail ? detail : "", bt);
    objc_logf(tag, full);
    core_next_flush_diag_now();
}

static id hook_diag_alert(id self, SEL _cmd, NSString *title, NSString *msg, NSInteger style) {
    char buf[256];
    const char *ts = title ? [title UTF8String] : "(nil)";
    const char *ms = msg ? [msg UTF8String] : "(nil)";
    snprintf(buf, sizeof(buf), "style=%ld title=\"%.80s\" msg=\"%.100s\"", (long)style, ts ? ts : "", ms ? ms : "");
    log_ui_stack_line("DIAG_ALERT", buf);
    return orig_diag_alert ? orig_diag_alert(self, _cmd, title, msg, style) : nil;
}

static void hook_diag_present(id self, SEL _cmd, id vc, BOOL anim, id comp) {
    const char *sc = self ? class_getName(object_getClass(self)) : "?";
    const char *vc_cls = vc ? class_getName(object_getClass(vc)) : "(nil)";
    char buf[160];
    snprintf(buf, sizeof(buf), "host=%s vc=%s", sc ? sc : "?", vc_cls ? vc_cls : "?");
    log_ui_stack_line("DIAG_PRESENT", buf);
    if (orig_diag_present) orig_diag_present(self, _cmd, vc, anim, comp);
}

static void collect_view_texts(id view, NSMutableString *out, int depth) {
    if (!view || depth > 5 || [out length] > 180) return;
    SEL textSel = sel_registerName("text");
    if ([view respondsToSelector:textSel]) {
        id txt = ((id (*)(id, SEL))objc_msgSend)(view, textSel);
        if ([txt isKindOfClass:[NSString class]] && [(NSString *)txt length] > 0) {
            if ([out length] > 0) [out appendString:@" | "];
            NSString *s = (NSString *)txt;
            if ([s length] > 60) s = [s substringToIndex:60];
            [out appendString:s];
        }
    }
    id subviews = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("subviews"));
    if ([subviews isKindOfClass:[NSArray class]]) {
        for (id sv in (NSArray *)subviews) {
            collect_view_texts(sv, out, depth + 1);
            if ([out length] > 180) break;
        }
    }
}

static void hook_diag_appear(id self, SEL _cmd, BOOL anim) {
    if (orig_diag_appear) orig_diag_appear(self, _cmd, anim);
    const char *sc = self ? class_getName(object_getClass(self)) : "?";
    NSMutableString *info = [NSMutableString stringWithFormat:@"vc=%s", sc ? sc : "?"];
    id children = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("childViewControllers"));
    if ([children isKindOfClass:[NSArray class]] && [(NSArray *)children count] > 0) {
        id c0 = [(NSArray *)children objectAtIndex:0];
        const char *c0c = c0 ? class_getName(object_getClass(c0)) : "?";
        [info appendFormat:@" child0=%s", c0c ? c0c : "?"];
    }
    id v = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("viewIfLoaded"));
    if (v) {
        NSMutableString *texts = [NSMutableString string];
        collect_view_texts(v, texts, 0);
        if ([texts length] > 0) [info appendFormat:@" texts=[%@]", texts];
    }
    objc_logf("DIAG_APPEAR", [info UTF8String]);
    core_next_flush_diag_now();
}

static void hook_diag_set_root(id self, SEL _cmd, id vc) {
    (void)self;
    const char *vc_cls = vc ? class_getName(object_getClass(vc)) : "(nil)";
    char buf[160];
    snprintf(buf, sizeof(buf), "vc=%s", vc_cls ? vc_cls : "?");
    log_ui_stack_line("DIAG_ROOTVC", buf);
    if (orig_diag_set_root) orig_diag_set_root(self, _cmd, vc);
}

static void hook_diag_attest_gen(id self, SEL _cmd, id handler) {
    log_ui_stack_line("DIAG_ATTEST_GEN", "generateKey");
    if (orig_diag_attest_gen) orig_diag_attest_gen(self, _cmd, handler);
}

static void hook_diag_attest_key(id self, SEL _cmd, id keyId, id hash, id handler) {
    log_ui_stack_line("DIAG_ATTEST_KEY", keyId ? [keyId description].UTF8String : "nil");
    if (orig_diag_attest_key) orig_diag_attest_key(self, _cmd, keyId, hash, handler);
}

static id hook_diag_cause_init(id self, SEL _cmd, id cause) {
    extern void core_diag_dump_swift_errs(void);
    core_diag_dump_swift_errs();
    const char *sc = self ? class_getName(object_getClass(self)) : "?";
    const char *cc = cause ? class_getName(object_getClass(cause)) : "(nil)";
    const char *cd = cause ? [[cause description] UTF8String] : "(nil)";
    char buf[320];
    snprintf(buf, sizeof(buf), "cls=%s ccls=%s cause=%.200s",
             sc ? sc : "?", cc ? cc : "?", cd ? cd : "?");
    log_ui_stack_line("DIAG_CAUSE", buf);
    return orig_diag_cause_init ? orig_diag_cause_init(self, _cmd, cause) : self;
}

static BOOL hook_diag_la_can_eval(id self, SEL _cmd, NSInteger policy, NSError *__autoreleasing *errPtr) {
    NSError *__autoreleasing localErr = nil;
    NSError *__autoreleasing *targetErr = errPtr ? errPtr : &localErr;
    BOOL ok = orig_diag_la_can_eval ? orig_diag_la_can_eval(self, _cmd, policy, targetErr) : NO;
    NSError *e = *targetErr;
    const char *ed = e ? [[e localizedDescription] UTF8String] : "(nil)";
    char buf[256];
    snprintf(buf, sizeof(buf), "policy=%ld ok=%d code=%ld err=%.160s",
             (long)policy, (int)ok, e ? (long)[e code] : 0L, ed ? ed : "?");
    log_ui_stack_line("DIAG_LA_EVAL", buf);
    return ok;
}

static void hook_diag_post_notif(id self, SEL _cmd, NSNotificationName name, id obj, NSDictionary *info) {
    const char *ns = name ? [name UTF8String] : "";
    if (ns && (strstr(ns, "Passcode") || strstr(ns, "passcode") ||
               strstr(ns, "Device") || strstr(ns, "Protect") ||
               strstr(ns, "Memory"))) {
        log_ui_stack_line("DIAG_NOTIF", ns);
        if (strstr(ns, "Memory")) core_next_flush_diag_now();
    }
    if (orig_diag_post_notif) orig_diag_post_notif(self, _cmd, name, obj, info);
}

static id hook_diag_timer(id self, SEL _cmd, NSTimeInterval ti, BOOL rep, id blk) {
    char buf[96];
    snprintf(buf, sizeof(buf), "ti=%.1f rep=%d", ti, (int)rep);
    log_ui_stack_line("DIAG_TIMER", buf);
    return orig_diag_timer ? orig_diag_timer(self, _cmd, ti, rep, blk) : nil;
}

static id hook_diag_nserror_init(id self, SEL _cmd, NSErrorDomain dom, NSInteger code, NSDictionary *info) {
    id res = orig_diag_nserror_init ? orig_diag_nserror_init(self, _cmd, dom, code, info) : self;
    const char *ds = dom ? [dom UTF8String] : "";
    if (ds && (strstr(ds, "Authentication") || strstr(ds, "Identity") ||
               strstr(ds, "Security") || strstr(ds, "Protect") || strstr(ds, "Health"))) {
        char buf[256];
        const char *desc = info && info[NSLocalizedDescriptionKey] ? [[info[NSLocalizedDescriptionKey] description] UTF8String] : "";
        snprintf(buf, sizeof(buf), "dom=%.80s code=%ld desc=%.120s", ds, (long)code, desc ? desc : "");
        log_ui_stack_line("DIAG_NSERR", buf);
    }
    return res;
}

static void try_install_diag_cause(const char *loaded_path) {
    if (access("/tmp/cn_diag_cause", F_OK) != 0) return;
    if (!atomic_load_explicit(&g_diag_la_installed, memory_order_acquire)) {
        Class la = objc_getClass("LAContext");
        if (la) {
            bool lexp = false;
            if (atomic_compare_exchange_strong(&g_diag_la_installed, &lexp, true)) {
                swizzle_method(la, sel_registerName("canEvaluatePolicy:error:"),
                               (IMP)hook_diag_la_can_eval, (IMP *)&orig_diag_la_can_eval, false);
                objc_logf("DIAG_LA_HOOKED", "LAContext");
            }
        }
    }
    if (atomic_load_explicit(&g_diag_cause_installed, memory_order_acquire)) return;
    if (loaded_path && strstr(loaded_path, ".app/") == NULL) return;
    unsigned int ncls = 0;
    Class *cls_list = objc_copyClassList(&ncls);
    if (!cls_list) return;
    SEL sel = sel_registerName("initWithCause:");
    for (unsigned int i = 0; i < ncls; i++) {
        const char *nm = class_getName(cls_list[i]);
        if (!nm) continue;
        uint64_t h = diag_fnv1a64(nm);
        if (h == 0x44fbd9e601e224c4ULL) {
            if (class_getInstanceMethod(cls_list[i], sel)) {
                bool exp = false;
                if (atomic_compare_exchange_strong(&g_diag_cause_installed, &exp, true)) {
                    swizzle_method(cls_list[i], sel,
                                   (IMP)hook_diag_cause_init, (IMP *)&orig_diag_cause_init, false);
                    objc_logf("DIAG_CAUSE_HOOKED", nm);
                }
            }
            break;
        }
    }
    free(cls_list);
}

void core_objc_install_ui_diag(void) {
    Class ac = objc_getClass("UIAlertController");
    if (ac) {
        swizzle_method(ac, @selector(alertControllerWithTitle:message:preferredStyle:),
                       (IMP)hook_diag_alert, (IMP *)&orig_diag_alert, true);
    }
    Class uivc = objc_getClass("UIViewController");
    if (uivc) {
        swizzle_method(uivc, @selector(presentViewController:animated:completion:),
                       (IMP)hook_diag_present, (IMP *)&orig_diag_present, false);
        swizzle_method(uivc, sel_registerName("viewDidAppear:"),
                       (IMP)hook_diag_appear, (IMP *)&orig_diag_appear, false);
    }
    Class uiwin = objc_getClass("UIWindow");
    if (uiwin) {
        swizzle_method(uiwin, @selector(setRootViewController:),
                       (IMP)hook_diag_set_root, (IMP *)&orig_diag_set_root, false);
    }
    Class dca = objc_getClass("DCAppAttestService");
    if (dca) {
        swizzle_method(dca, sel_registerName("generateKeyWithCompletionHandler:"),
                       (IMP)hook_diag_attest_gen, (IMP *)&orig_diag_attest_gen, false);
        swizzle_method(dca, sel_registerName("attestKey:clientDataHash:completionHandler:"),
                       (IMP)hook_diag_attest_key, (IMP *)&orig_diag_attest_key, false);
    }
    Class nsc = objc_getClass("NSNotificationCenter");
    if (nsc) {
        swizzle_method(nsc, @selector(postNotificationName:object:userInfo:),
                       (IMP)hook_diag_post_notif, (IMP *)&orig_diag_post_notif, false);
    }
    Class nse = objc_getClass("NSError");
    if (nse) {
        swizzle_method(nse, @selector(initWithDomain:code:userInfo:),
                       (IMP)hook_diag_nserror_init, (IMP *)&orig_diag_nserror_init, false);
    }
    Class nst = objc_getClass("NSTimer");
    if (nst) {
        swizzle_method(nst, sel_registerName("scheduledTimerWithTimeInterval:repeats:block:"),
                       (IMP)hook_diag_timer, (IMP *)&orig_diag_timer, true);
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (access("/tmp/corenext_diag.enable", F_OK) != 0) return;
        Class uia = objc_getClass("UIApplication");
        id app = uia ? ((id (*)(id, SEL))objc_msgSend)(uia, sel_registerName("sharedApplication")) : nil;
        id scenes = app ? ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("connectedScenes")) : nil;
        NSMutableString *texts = [NSMutableString string];
        if (scenes) {
            for (id sc in scenes) {
                if (![sc respondsToSelector:sel_registerName("windows")]) continue;
                id wins = ((id (*)(id, SEL))objc_msgSend)(sc, sel_registerName("windows"));
                for (id w in wins) {
                    id rvc = ((id (*)(id, SEL))objc_msgSend)(w, sel_registerName("rootViewController"));
                    id rv = rvc ? ((id (*)(id, SEL))objc_msgSend)(rvc, sel_registerName("viewIfLoaded")) : nil;
                    if (rv) collect_view_texts(rv, texts, 0);
                }
            }
        }
        objc_logf("DIAG_UI_5S", [texts length] > 0 ? [texts UTF8String] : "(empty)");
        core_next_flush_diag_now();
    });
    try_install_diag_cause(NULL);
}

void core_objc_try_late_hooks(const char *loaded_path) {
    static _Atomic uint32_t g_late_scanned_cnt = 0;
    if (!loaded_path) {
        uint32_t cnt = _dyld_image_count();
        if (cnt != 0 && cnt == atomic_load_explicit(&g_late_scanned_cnt, memory_order_relaxed) &&
            atomic_load_explicit(&g_uikit_url_installed, memory_order_relaxed) &&
            atomic_load_explicit(&g_wk_cookie_installed, memory_order_relaxed)) {
            return;
        }
        atomic_store_explicit(&g_late_scanned_cnt, cnt, memory_order_relaxed);
    }
    if (!loaded_path ||
        core_path_has_prefix_hash(loaded_path, 0xf363c9175fda1eefULL, 8) ||
        strstr(loaded_path, ".app/") != NULL) {
        try_install_objc_guard_a();
    }
    if (!loaded_path ||
        core_path_has_prefix_hash(loaded_path, 0x357394014eecfd26ULL, 13) ||
        strstr(loaded_path, ".app/") != NULL) {
        try_install_objc_guard_b();
    }
    if (!loaded_path ||
        strstr(loaded_path, "WebKit") != NULL ||
        strstr(loaded_path, ".app/") != NULL) {
        try_install_wk_cookie_adapter();
    }
    if (!atomic_load_explicit(&g_lsw_installed, memory_order_relaxed)) {
        Class lsw = objc_getClass("LSApplicationWorkspace");
        if (lsw) {
            bool lsw_exp = false;
            if (atomic_compare_exchange_strong(&g_lsw_installed, &lsw_exp, true)) {
                swizzle_method(lsw, sel_registerName("isApplicationAvailableToOpenURL:"),
                               (IMP)hook_lsw_can_open_url, (IMP *)&orig_lsw_can_open_url, false);
                swizzle_method(lsw, sel_registerName("isApplicationAvailableToOpenURL:error:"),
                               (IMP)hook_lsw_avail_err, (IMP *)&orig_lsw_avail_err, false);
                swizzle_method(lsw, sel_registerName("isApplicationAvailableToOpenURL:includePrivateURLSchemes:error:"),
                               (IMP)hook_lsw_avail_priv_err, (IMP *)&orig_lsw_avail_priv_err, false);
                swizzle_method(lsw, sel_registerName("isApplicationAvailableToOpenURLCommon:includePrivateURLSchemes:error:"),
                               (IMP)hook_lsw_avail_common_err, (IMP *)&orig_lsw_avail_common_err, false);
                swizzle_method(lsw, sel_registerName("applicationsAvailableForHandlingURLScheme:"),
                               (IMP)hook_lsw_apps_for_scheme, (IMP *)&orig_lsw_apps_for_scheme, false);
                swizzle_method(lsw, sel_registerName("URLOverrideForURL:"),
                               (IMP)hook_lsw_url_override, (IMP *)&orig_lsw_url_override, false);
                if (access("/tmp/cn_trace_api", F_OK) == 0) {
                    unsigned int mc = 0;
                    Method *ms = class_copyMethodList(lsw, &mc);
                    for (unsigned int i = 0; i < mc; i++) {
                        const char *sn = sel_getName(method_getName(ms[i]));
                        if (sn && (strstr(sn, "Available") || strstr(sn, "OpenURL") || strstr(sn, "URLOverride"))) {
                            objc_logf("LSW_METH", sn);
                        }
                    }
                    free(ms);
                }
                if (g_objc_diag) {
                    core_diag_ring_push(g_objc_diag, "lsw_url_installed");
                }
            }
        }
    }
    try_install_diag_cause(loaded_path);
    bool url_done = atomic_load_explicit(&g_uikit_url_installed, memory_order_relaxed);
    bool lsw_done = atomic_load_explicit(&g_lsw_installed, memory_order_relaxed);
    bool guard_done = atomic_load_explicit(&g_delegate_guard_installed, memory_order_relaxed);
    bool ga_done = atomic_load_explicit(&g_objc_guard_a_installed, memory_order_relaxed);
    bool gb_done = atomic_load_explicit(&g_objc_guard_b_installed, memory_order_relaxed);
    bool wk_done = atomic_load_explicit(&g_wk_cookie_installed, memory_order_relaxed);
    if (url_done && lsw_done && guard_done && ga_done && gb_done && wk_done) return;

    Class ui_app = objc_getClass("UIApplication");
    static _Atomic int s_tries = 0;
    int tc = atomic_fetch_add(&s_tries, 1);
    if (!ui_app) {
        if (tc < 4) {
            char msg[64];
            snprintf(msg, sizeof(msg), "no_ui_app try=%d", tc);
            objc_logf("LATE_TRY", msg);
        }
        return;
    }

    bool expected = false;
    if (atomic_compare_exchange_strong(&g_uikit_url_installed, &expected, true)) {
        swizzle_method(ui_app, @selector(canOpenURL:),
                       (IMP)hook_canOpenURL, (IMP *)&orig_canOpenURL, false);
        if (g_objc_diag) {
            core_diag_ring_push(g_objc_diag, "uikit_url_installed");
        }
    }

    if (has_cluster_runtime(loaded_path)) {
        bool guard_exp = false;
        if (atomic_compare_exchange_strong(&g_delegate_guard_installed, &guard_exp, true)) {
            swizzle_method(ui_app, @selector(setDelegate:),
                           (IMP)hook_setDelegate, (IMP *)&orig_setDelegate, false);
            if (g_objc_diag) {
                core_diag_ring_push(g_objc_diag, "delegate_guard_installed");
            }
        }
    }

    static _Atomic bool g_diag_ui_installed = false;
    if (access("/tmp/corenext_diag.enable", F_OK) == 0 &&
        !atomic_load_explicit(&g_diag_ui_installed, memory_order_acquire)) {
        bool uexp = false;
        if (atomic_compare_exchange_strong(&g_diag_ui_installed, &uexp, true)) {
            extern void core_objc_install_ui_diag(void);
            core_objc_install_ui_diag();
        }
    }
}

void core_objc_install(core_diag_ring_t *diag) {
    g_objc_diag = diag;
    swizzle_method([NSFileManager class], @selector(fileExistsAtPath:),
                   (IMP)hook_fileExistsAtPath, (IMP *)&orig_fileExistsAtPath, false);
    swizzle_method([NSFileManager class], @selector(fileExistsAtPath:isDirectory:),
                   (IMP)hook_fileExistsAtPathIsDir, (IMP *)&orig_fileExistsAtPathIsDir, false);
    swizzle_method([NSFileManager class], @selector(isReadableFileAtPath:),
                   (IMP)hook_isReadableFileAtPath, (IMP *)&orig_isReadableFileAtPath, false);
    swizzle_method([NSFileManager class], @selector(isWritableFileAtPath:),
                   (IMP)hook_isWritableFileAtPath, (IMP *)&orig_isWritableFileAtPath, false);
    swizzle_method([NSFileManager class], @selector(isExecutableFileAtPath:),
                   (IMP)hook_isExecutableFileAtPath, (IMP *)&orig_isExecutableFileAtPath, false);
    swizzle_method([NSFileManager class], @selector(isDeletableFileAtPath:),
                   (IMP)hook_isDeletableFileAtPath, (IMP *)&orig_isDeletableFileAtPath, false);
    swizzle_method([NSFileManager class], @selector(attributesOfItemAtPath:error:),
                   (IMP)hook_attributesOfItemAtPath, (IMP *)&orig_attributesOfItemAtPath, false);
    swizzle_method([NSFileManager class], @selector(contentsOfDirectoryAtPath:error:),
                   (IMP)hook_contentsOfDirectoryAtPath, (IMP *)&orig_contentsOfDirectoryAtPath, false);
    swizzle_method([NSFileManager class], @selector(contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:),
                   (IMP)hook_contentsOfDirectoryAtURL, (IMP *)&orig_contentsOfDirectoryAtURL, false);
    swizzle_method([NSFileManager class], @selector(createFileAtPath:contents:attributes:),
                   (IMP)hook_createFileAtPath, (IMP *)&orig_createFileAtPath, false);
    swizzle_method([NSFileManager class], @selector(destinationOfSymbolicLinkAtPath:error:),
                   (IMP)hook_destinationOfSymbolicLinkAtPath, (IMP *)&orig_destinationOfSymbolicLinkAtPath, false);

    swizzle_method([NSURL class], @selector(checkResourceIsReachableAndReturnError:),
                   (IMP)hook_urlCheckReachable, (IMP *)&orig_urlCheckReachable, false);
    swizzle_method([NSURL class], @selector(getResourceValue:forKey:error:),
                   (IMP)hook_urlGetResourceValue, (IMP *)&orig_urlGetResourceValue, false);
    swizzle_method([NSURL class], @selector(URLByResolvingSymlinksInPath),
                   (IMP)hook_urlResolvingSymlinks, (IMP *)&orig_urlResolvingSymlinks, false);
    swizzle_method([NSURL class], @selector(filePathURL),
                   (IMP)hook_urlFilePathURL, (IMP *)&orig_urlFilePathURL, false);
    swizzle_method([NSURL class], @selector(fileReferenceURL),
                   (IMP)hook_urlFileReferenceURL, (IMP *)&orig_urlFileReferenceURL, false);
    swizzle_method([NSString class], @selector(stringByResolvingSymlinksInPath),
                   (IMP)hook_strResolvingSymlinks, (IMP *)&orig_strResolvingSymlinks, false);
    swizzle_method([NSString class], @selector(writeToFile:atomically:encoding:error:),
                   (IMP)hook_strWriteToFile, (IMP *)&orig_strWriteToFile, false);
    swizzle_method([NSData class], @selector(writeToFile:atomically:),
                   (IMP)hook_dataWriteToFileAtom, (IMP *)&orig_dataWriteToFileAtom, false);
    swizzle_method([NSData class], @selector(writeToFile:options:error:),
                   (IMP)hook_dataWriteToFileOpts, (IMP *)&orig_dataWriteToFileOpts, false);
    swizzle_method([NSProcessInfo class], @selector(environment),
                   (IMP)hook_procEnvironment, (IMP *)&orig_procEnvironment, false);

    swizzle_method([NSBundle class], @selector(allBundles),
                   (IMP)hook_allBundles, (IMP *)&orig_allBundles, true);
    swizzle_method([NSBundle class], @selector(allFrameworks),
                   (IMP)hook_allFrameworks, (IMP *)&orig_allFrameworks, true);
    swizzle_method([NSBundle class], @selector(bundleWithPath:),
                   (IMP)hook_bundleWithPath, (IMP *)&orig_bundleWithPath, true);
    swizzle_method([NSBundle class], @selector(bundleWithURL:),
                   (IMP)hook_bundleWithURL, (IMP *)&orig_bundleWithURL, true);
    swizzle_method([NSBundle class], @selector(bundleWithIdentifier:),
                   (IMP)hook_bundleWithIdentifier, (IMP *)&orig_bundleWithIdentifier, true);
    swizzle_method([NSBundle class], @selector(bundleForClass:),
                   (IMP)hook_bundleForClass, (IMP *)&orig_bundleForClass, true);
    swizzle_method([NSBundle class], @selector(objectForInfoDictionaryKey:),
                   (IMP)hook_objectForInfoKey, (IMP *)&orig_objectForInfoKey, false);
    swizzle_method([NSHTTPCookieStorage class], @selector(setCookie:),
                   (IMP)hook_ns_cookie_setCookie, (IMP *)&orig_ns_cookie_setCookie, false);

    core_objc_try_late_hooks(NULL);
    if (g_objc_diag) {
        core_diag_ring_push(g_objc_diag, "objc_stealth_installed");
    }
}
