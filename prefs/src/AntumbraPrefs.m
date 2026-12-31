#import "AntumbraPrefs.h"

#import <QuartzCore/QuartzCore.h>
#include <dispatch/dispatch.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>

#include "../../corenext/src/policy/crash_guard.h"

/*
 * Build NSStrings without __cfstring literals and avoid ObjC blocks so the
 * bundle stays free of missing BIND_AUTH relocations under Procursus clang-16 arm64e.
 */
#define NSSTR(s) [NSString stringWithUTF8String:(s)]

@interface UIImage (AntumbraIcon)
+ (UIImage *)_applicationIconImageForBundleIdentifier:(NSString *)bundleIdentifier
                                               format:(int)format
                                                scale:(CGFloat)scale;
@end

typedef NS_ENUM(NSInteger, AntumbraAppRuleChoice) {
    AntumbraAppRuleInherit = 0,
    AntumbraAppRuleStandard = 1,
    AntumbraAppRuleHardened = 2,
    AntumbraAppRuleOff = 3,
};

typedef NS_ENUM(NSInteger, AntumbraInjectChoice) {
    AntumbraInjectDisabled = 0,
    AntumbraInjectAll = 1,
    AntumbraInjectCustom = 2,
};

typedef struct {
    BOOL initialized;
    BOOL globalEnabled;
    BOOL defaultStandard;
    int64_t resetEpoch;
} antumbra_store_cfg_t;

static antumbra_store_cfg_t g_cfg;
static NSString *g_jb_root = nil;
static NSString *g_ov_path = nil;
static NSString *g_def_path = nil;
static NSString *g_bl_plist_path = nil;
static NSMutableDictionary<NSString *, NSNumber *> *g_app_rules = nil;
static NSMutableDictionary<NSString *, NSNumber *> *g_app_inject_modes = nil;
static NSMutableDictionary<NSString *, NSMutableArray<NSString *> *> *g_app_inject_tweaks = nil;
static NSMutableArray<NSString *> *g_custom_lines = nil;
static NSCache<NSString *, UIImage *> *g_icon_cache = nil;
static NSCache<NSString *, UIImage *> *g_sym_cache = nil;

static const char kRootSpecsKey;
static const char kRootHeroKey;
static const char kRootConfirmResetKey;
static const char kAppStateKey;
static const char kDetailStateKey;
static const char kTweaksStateKey;
static const char kRulesStateKey;
static const char kDefaultModeStateKey;

static NSInteger g_known_apps_count = -1;

/* ---- Helpers ---- */
static CGFloat screen_scale_safe(void) {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            CGFloat s = ((UIWindowScene *)scene).screen.scale;
            if (s >= 1.0) return s;
        }
    }
    return 3.0;
}

static UIImage *render_badge_symbol(const char *symbolName, UIColor *bgColor) {
    if (!symbolName) return nil;
    if (!g_sym_cache) {
        g_sym_cache = [[NSCache alloc] init];
        g_sym_cache.countLimit = 64;
    }
    CGFloat r = 0, g = 0, b = 0, a = 0;
    [bgColor getRed:&r green:&g blue:&b alpha:&a];
    NSString *key = [NSString stringWithFormat:NSSTR("%s_%.2f_%.2f_%.2f"), symbolName, r, g, b];
    UIImage *cached = [g_sym_cache objectForKey:key];
    if (cached) return cached;

    CGFloat ptSize = 29.0;
    CGFloat scale = screen_scale_safe();
    size_t px = (size_t)(ptSize * scale);
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(NULL, px, px, 8, px * 4, cs,
                                             (uint32_t)kCGImageAlphaPremultipliedLast | (uint32_t)kCGBitmapByteOrder32Big);
    CGColorSpaceRelease(cs);
    if (!ctx) return nil;

    CGContextTranslateCTM(ctx, 0.0, (CGFloat)px);
    CGContextScaleCTM(ctx, scale, -scale);
    UIGraphicsPushContext(ctx);

    CGRect box = CGRectMake(0.0, 0.0, ptSize, ptSize);
    UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:box cornerRadius:6.5];
    [bgColor setFill];
    [path fill];

    UIImageSymbolConfiguration *cfg =
        [UIImageSymbolConfiguration configurationWithPointSize:15.5 weight:UIImageSymbolWeightSemibold];
    UIImage *sym = [[UIImage systemImageNamed:NSSTR(symbolName) withConfiguration:cfg]
        imageWithTintColor:[UIColor whiteColor]
             renderingMode:UIImageRenderingModeAlwaysOriginal];
    if (sym) {
        CGSize sz = sym.size;
        CGFloat maxDim = 18.0;
        CGFloat factor = (sz.width > 0 && sz.height > 0)
                             ? MIN(maxDim / sz.width, maxDim / sz.height)
                             : 1.0;
        if (factor > 1.0) factor = 1.0;
        CGFloat dw = sz.width * factor;
        CGFloat dh = sz.height * factor;
        CGRect dst = CGRectMake((ptSize - dw) * 0.5, (ptSize - dh) * 0.5, dw, dh);
        [sym drawInRect:dst];
    }

    UIGraphicsPopContext();
    CGImageRef cgImg = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    if (!cgImg) return nil;

    UIImage *out = [UIImage imageWithCGImage:cgImg scale:scale orientation:UIImageOrientationUp];
    CGImageRelease(cgImg);
    if (out) {
        [g_sym_cache setObject:out forKey:key];
    }
    return out;
}

static UIImage *cached_app_icon(NSString *bundleId) {
    if (!bundleId || bundleId.length == 0) return nil;
    if (!g_icon_cache) {
        g_icon_cache = [[NSCache alloc] init];
        g_icon_cache.countLimit = 256;
    }
    UIImage *img = [g_icon_cache objectForKey:bundleId];
    if (img) return img;
    if ([UIImage respondsToSelector:@selector(_applicationIconImageForBundleIdentifier:format:scale:)]) {
        img = [UIImage _applicationIconImageForBundleIdentifier:bundleId
                                                         format:0
                                                          scale:screen_scale_safe()];
        if (img) {
            [g_icon_cache setObject:img forKey:bundleId];
        }
    }
    return img;
}

static NSString *resolve_jb_root(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:NSSTR("/var/jb/basebin")]) {
        return NSSTR("/var/jb");
    }
    NSArray<NSString *> *preboot = [fm contentsOfDirectoryAtPath:NSSTR("/private/preboot") error:nil];
    for (NSString *uuid in preboot) {
        NSString *uuidDir = [NSSTR("/private/preboot") stringByAppendingPathComponent:uuid];
        NSArray<NSString *> *subs = [fm contentsOfDirectoryAtPath:uuidDir error:nil];
        for (NSString *sub in subs) {
            if ([sub hasPrefix:NSSTR("dopamine-")]) {
                NSString *cand = [[uuidDir stringByAppendingPathComponent:sub]
                    stringByAppendingPathComponent:NSSTR("procursus")];
                if ([fm fileExistsAtPath:[cand stringByAppendingPathComponent:NSSTR("basebin")]]) {
                    return cand;
                }
            }
        }
    }
    return NSSTR("/var/jb");
}

static void store_ensure_init(void) {
    if (g_cfg.initialized) return;
    g_cfg.initialized = YES;
    g_jb_root = resolve_jb_root();
    g_ov_path = [g_jb_root stringByAppendingPathComponent:
        NSSTR("var/mobile/Library/Preferences/me.fedorovskyi.antumbra.targets.txt")];
    g_def_path = [g_jb_root stringByAppendingPathComponent:
        NSSTR("basebin/corenext_targets.txt")];
    g_bl_plist_path = [g_jb_root stringByAppendingPathComponent:
        NSSTR("basebin/config.plist")];
    g_app_rules = [NSMutableDictionary dictionary];
    g_app_inject_modes = [NSMutableDictionary dictionary];
    g_app_inject_tweaks = [NSMutableDictionary dictionary];
    g_custom_lines = [NSMutableArray array];
}

static void store_reload(void) {
    store_ensure_init();
    g_cfg.globalEnabled = YES;
    g_cfg.defaultStandard = NO;
    g_cfg.resetEpoch = 0;
    [g_app_rules removeAllObjects];
    [g_app_inject_modes removeAllObjects];
    [g_app_inject_tweaks removeAllObjects];
    [g_custom_lines removeAllObjects];

    NSString *text = [NSString stringWithContentsOfFile:g_ov_path
                                               encoding:NSUTF8StringEncoding
                                                  error:nil];
    if (!text) return;

    NSArray<NSString *> *lines = [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    for (NSString *raw in lines) {
        NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (line.length == 0 || [line hasPrefix:NSSTR("#")]) continue;

        if ([line isEqualToString:NSSTR("@disabled")]) {
            g_cfg.globalEnabled = NO;
        } else if ([line isEqualToString:NSSTR("@default:standard")]) {
            g_cfg.defaultStandard = YES;
        } else if ([line isEqualToString:NSSTR("@default:hardened")]) {
            g_cfg.defaultStandard = NO;
        } else if ([line hasPrefix:NSSTR("@reset_epoch:")]) {
            g_cfg.resetEpoch = [[line substringFromIndex:13] longLongValue];
        } else if ([line hasPrefix:NSSTR("@standard:")]) {
            NSString *pat = [line substringFromIndex:10];
            if (pat.length > 0) [g_app_rules setObject:[NSNumber numberWithInteger:AntumbraAppRuleStandard] forKey:pat];
        } else if ([line hasPrefix:NSSTR("@hardened:")]) {
            NSString *pat = [line substringFromIndex:10];
            if (pat.length > 0) [g_app_rules setObject:[NSNumber numberWithInteger:AntumbraAppRuleHardened] forKey:pat];
        } else if ([line hasPrefix:NSSTR("@off:")]) {
            NSString *pat = [line substringFromIndex:5];
            if (pat.length > 0) [g_app_rules setObject:[NSNumber numberWithInteger:AntumbraAppRuleOff] forKey:pat];
        } else if ([line hasPrefix:NSSTR("!")]) {
            NSString *pat = [line substringFromIndex:1];
            if (pat.length > 0) [g_app_rules setObject:[NSNumber numberWithInteger:AntumbraAppRuleOff] forKey:pat];
        } else if ([line hasPrefix:NSSTR("@auto:")]) {
            /* Inherit / explicit auto */
        } else if ([line hasPrefix:NSSTR("@inject:all:")]) {
            NSString *pat = [line substringFromIndex:12];
            if (pat.length > 0) {
                [g_app_inject_modes setObject:[NSNumber numberWithInteger:AntumbraInjectAll] forKey:pat];
            }
        } else if ([line hasPrefix:NSSTR("@inject:disabled:")]) {
            NSString *pat = [line substringFromIndex:17];
            if (pat.length > 0) {
                [g_app_inject_modes removeObjectForKey:pat];
            }
        } else if ([line hasPrefix:NSSTR("@inject:custom:")]) {
            NSString *rest = [line substringFromIndex:15];
            NSRange sep = [rest rangeOfString:NSSTR(":")];
            if (sep.location != NSNotFound && sep.location > 0) {
                NSString *pat = [rest substringToIndex:sep.location];
                NSString *csv = [rest substringFromIndex:(sep.location + 1)];
                NSMutableArray<NSString *> *list = [NSMutableArray array];
                for (NSString *rawItem in [csv componentsSeparatedByString:NSSTR(",")]) {
                    NSString *item = [rawItem stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                    if (item.length > 0 && ![list containsObject:item]) {
                        [list addObject:item];
                    }
                }
                if (pat.length > 0 && list.count > 0) {
                    [g_app_inject_modes setObject:[NSNumber numberWithInteger:AntumbraInjectCustom] forKey:pat];
                    [g_app_inject_tweaks setObject:list forKey:pat];
                }
            }
        } else {
            [g_custom_lines addObject:line];
        }
    }
}

static NSString *store_serialize_overrides(void) {
    store_ensure_init();
    NSMutableString *out = [NSMutableString stringWithString:
        NSSTR("# Managed by Antumbra Settings (me.fedorovskyi.antumbra)\n")];
    if (!g_cfg.globalEnabled) {
        [out appendString:NSSTR("@disabled\n")];
    }
    [out appendString:g_cfg.defaultStandard ? NSSTR("@default:standard\n") : NSSTR("@default:hardened\n")];
    if (g_cfg.resetEpoch > 0) {
        [out appendFormat:NSSTR("@reset_epoch:%lld\n"), (long long)g_cfg.resetEpoch];
    }

    NSArray<NSString *> *sortedKeys = [[g_app_rules allKeys] sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
    for (NSString *pat in sortedKeys) {
        AntumbraAppRuleChoice c = (AntumbraAppRuleChoice)[[g_app_rules objectForKey:pat] integerValue];
        switch (c) {
            case AntumbraAppRuleStandard:
                [out appendFormat:NSSTR("@standard:%@\n"), pat];
                break;
            case AntumbraAppRuleHardened:
                [out appendFormat:NSSTR("@hardened:%@\n"), pat];
                break;
            case AntumbraAppRuleOff:
                [out appendFormat:NSSTR("!%@\n"), pat];
                break;
            case AntumbraAppRuleInherit:
            default:
                break;
        }
    }

    NSMutableSet<NSString *> *injKeys = [NSMutableSet set];
    [injKeys addObjectsFromArray:[g_app_inject_modes allKeys]];
    [injKeys addObjectsFromArray:[g_app_inject_tweaks allKeys]];
    NSArray<NSString *> *sortedInjKeys = [[injKeys allObjects] sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
    for (NSString *pat in sortedInjKeys) {
        AntumbraInjectChoice im = (AntumbraInjectChoice)[[g_app_inject_modes objectForKey:pat] integerValue];
        NSArray<NSString *> *tw = [g_app_inject_tweaks objectForKey:pat];
        if (im == AntumbraInjectAll) {
            [out appendFormat:NSSTR("@inject:all:%@\n"), pat];
        } else if (im == AntumbraInjectCustom && tw.count > 0) {
            [out appendFormat:NSSTR("@inject:custom:%@:%@\n"), pat, [tw componentsJoinedByString:NSSTR(",")]];
        }
    }

    for (NSString *custom in g_custom_lines) {
        [out appendFormat:NSSTR("%@\n"), custom];
    }
    return out;
}

static BOOL store_save(void) {
    store_ensure_init();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dir = [g_ov_path stringByDeletingLastPathComponent];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *out = store_serialize_overrides();
    return [out writeToFile:g_ov_path
                 atomically:YES
                   encoding:NSUTF8StringEncoding
                      error:nil];
}

static NSString *read_defaults_text(void) {
    store_ensure_init();
    return [NSString stringWithContentsOfFile:g_def_path
                                     encoding:NSUTF8StringEncoding
                                        error:nil] ?: NSSTR("");
}

static NSString *read_overrides_text(void) {
    store_ensure_init();
    return [NSString stringWithContentsOfFile:g_ov_path
                                     encoding:NSUTF8StringEncoding
                                        error:nil] ?: NSSTR("");
}

static NSSet<NSString *> *read_process_blacklist_bundles(void) {
    store_ensure_init();
    NSDictionary *cfg = [NSDictionary dictionaryWithContentsOfFile:g_bl_plist_path];
    if (![cfg isKindOfClass:[NSDictionary class]]) {
        return [NSSet set];
    }
    id bl = [cfg objectForKey:NSSTR("ProcessBlacklist")];
    if ([bl isKindOfClass:[NSArray class]]) {
        return [NSSet setWithArray:(NSArray *)bl];
    }
    if ([bl isKindOfClass:[NSDictionary class]]) {
        NSMutableSet *s = [NSMutableSet set];
        for (id key in (NSDictionary *)bl) {
            id val = [(NSDictionary *)bl objectForKey:key];
            if ([key isKindOfClass:[NSString class]] && (!val || [val respondsToSelector:@selector(boolValue)] ? [val boolValue] : YES)) {
                [s addObject:key];
            }
        }
        return s;
    }
    return [NSSet set];
}

static pid_t find_process_pid(const char *proc_name) {
    if (!proc_name || proc_name[0] == '\0') return -1;
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || sz == 0) return -1;
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(sz);
    if (!procs) return -1;
    pid_t found = -1;
    if (sysctl(mib, 4, procs, &sz, NULL, 0) == 0) {
        size_t cnt = sz / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < cnt; i++) {
            if (strncmp(procs[i].kp_proc.p_comm, proc_name, MAXCOMLEN) == 0) {
                found = procs[i].kp_proc.p_pid;
                break;
            }
        }
    }
    free(procs);
    return found;
}

static void entry_compute_effective(NSMutableDictionary *entry,
                                    const char *defs_utf8,
                                    const char *ovs_utf8,
                                    NSSet<NSString *> *blacklistSet) {
    NSString *execPath = [entry objectForKey:NSSTR("syntheticExec")];
    if (!execPath || execPath.length == 0) {
        NSString *pat = [entry objectForKey:NSSTR("appPattern")] ?: NSSTR("/");
        execPath = [NSString stringWithFormat:NSSTR("/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000000%@App"), pat];
    }

    core_rule_eval_t evTotal = core_target_rule_eval_layers(defs_utf8, ovs_utf8, execPath.UTF8String);
    core_rule_eval_t evBuiltIn = core_target_rule_eval_layers(defs_utf8, NULL, execPath.UTF8String);

    [entry setObject:[NSNumber numberWithInteger:(NSInteger)evTotal.mode] forKey:NSSTR("effMode")];
    [entry setObject:[NSNumber numberWithInteger:(NSInteger)evBuiltIn.mode] forKey:NSSTR("builtInMode")];

    BOOL hasBuiltinExplicit = (evBuiltIn.mode == CORE_RULE_HARDENED ||
                               evBuiltIn.mode == CORE_RULE_STANDARD ||
                               evBuiltIn.mode == CORE_RULE_OFF);
    [entry setObject:[NSNumber numberWithBool:hasBuiltinExplicit] forKey:NSSTR("hasBuiltInRule")];

    NSString *bid = [entry objectForKey:NSSTR("bundleId")];
    BOOL inBL = (bid && blacklistSet && [blacklistSet containsObject:bid]);
    [entry setObject:[NSNumber numberWithBool:inBL] forKey:NSSTR("inBlacklist")];

    NSString *patKey = [entry objectForKey:NSSTR("appPattern")];
    AntumbraInjectChoice injChoice = AntumbraInjectDisabled;
    if (patKey) {
        NSNumber *im = [g_app_inject_modes objectForKey:patKey];
        if (im) injChoice = (AntumbraInjectChoice)[im integerValue];
    }
    NSArray<NSString *> *selTweaks = patKey ? [g_app_inject_tweaks objectForKey:patKey] : nil;
    [entry setObject:[NSNumber numberWithInteger:injChoice] forKey:NSSTR("injectChoice")];
    [entry setObject:(selTweaks ? [selTweaks copy] : [NSArray array]) forKey:NSSTR("injectTweaks")];
}

static void entry_refresh_guard(NSMutableDictionary *entry) {
    [entry removeObjectForKey:NSSTR("hasGuard")];
    [entry removeObjectForKey:NSSTR("tier")];
    [entry removeObjectForKey:NSSTR("strikes")];
    [entry removeObjectForKey:NSSTR("blocked")];
    [entry removeObjectForKey:NSSTR("tweaksBlocked")];
    [entry removeObjectForKey:NSSTR("healthy")];
    [entry removeObjectForKey:NSSTR("reason")];
    [entry removeObjectForKey:NSSTR("lastPid")];

    NSString *dc = [entry objectForKey:NSSTR("dataContainer")];
    if (dc.length > 0) {
        char gpath[1024];
        if (core_guard_build_path(dc.UTF8String, gpath, sizeof(gpath))) {
            core_guard_state_t st;
            if (core_guard_load_file(gpath, &st)) {
                [entry setObject:[NSNumber numberWithBool:YES] forKey:NSSTR("hasGuard")];
                [entry setObject:[NSNumber numberWithInteger:(NSInteger)st.tier] forKey:NSSTR("tier")];
                [entry setObject:[NSNumber numberWithUnsignedInt:st.strikes] forKey:NSSTR("strikes")];
                [entry setObject:[NSNumber numberWithBool:(st.blocked != 0)] forKey:NSSTR("blocked")];
                [entry setObject:[NSNumber numberWithBool:(st.tweaks_blocked != 0)] forKey:NSSTR("tweaksBlocked")];
                [entry setObject:[NSNumber numberWithBool:(st.healthy != 0)] forKey:NSSTR("healthy")];
                [entry setObject:NSSTR(st.reason) forKey:NSSTR("reason")];
                [entry setObject:[NSNumber numberWithInt:st.last_pid] forKey:NSSTR("lastPid")];
            }
        }
    }
}

static NSInteger compare_app_entries(id a, id b, void *ctx) {
    (void)ctx;
    return [[a objectForKey:NSSTR("displayName")] localizedCaseInsensitiveCompare:[b objectForKey:NSSTR("displayName")]];
}

static NSArray<NSMutableDictionary *> *store_load_installed_apps_with_rules(NSDictionary<NSString *, NSNumber *> *rulesSnapshot,
                                                                            NSString *defsText,
                                                                            NSString *ovsText,
                                                                            NSSet<NSString *> *blSet) {
    Class wsCls = objc_lookUpClass("LSApplicationWorkspace");
    if (!wsCls) return [NSArray array];
    id ws = ((id (*)(id, SEL))objc_msgSend)(wsCls, @selector(defaultWorkspace));
    if (!ws) return [NSArray array];

    NSArray *rawApps = ((id (*)(id, SEL))objc_msgSend)(ws, @selector(allInstalledApplications));
    NSMutableArray<NSMutableDictionary *> *list = [NSMutableArray array];
    NSMutableSet<NSString *> *seenBids = [NSMutableSet set];

    const char *defsUtf8 = defsText.length > 0 ? defsText.UTF8String : NULL;
    const char *ovsUtf8 = ovsText.length > 0 ? ovsText.UTF8String : NULL;

    for (id proxy in rawApps) {
        NSString *appType = [proxy respondsToSelector:@selector(applicationType)]
                                ? ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(applicationType))
                                : nil;
        if (appType && ![appType isEqualToString:NSSTR("User")]) continue;

        NSString *bid = ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(applicationIdentifier));
        NSURL *burl = ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(bundleURL));
        if (!bid || bid.length == 0 || !burl.path || burl.path.length == 0) continue;
        if ([seenBids containsObject:bid]) continue;

        NSString *bundleName = burl.lastPathComponent;
        if (!bundleName || ![bundleName hasSuffix:NSSTR(".app")]) continue;
        [seenBids addObject:bid];

        NSString *name = [proxy respondsToSelector:@selector(localizedName)]
                             ? ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(localizedName))
                             : nil;
        if (!name || name.length == 0) name = bid;

        NSURL *durl = [proxy respondsToSelector:@selector(dataContainerURL)]
                          ? ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(dataContainerURL))
                          : nil;

        NSMutableDictionary *entry = [NSMutableDictionary dictionary];
        [entry setObject:bid forKey:NSSTR("bundleId")];
        [entry setObject:name forKey:NSSTR("displayName")];
        NSString *pat = [NSString stringWithFormat:NSSTR("/%@/"), bundleName];
        [entry setObject:pat forKey:NSSTR("appPattern")];
        NSString *stem = [bundleName substringToIndex:bundleName.length - 4];
        NSString *synExec = [burl.path stringByAppendingPathComponent:stem];
        [entry setObject:synExec forKey:NSSTR("syntheticExec")];
        if (durl.path) {
            [entry setObject:durl.path forKey:NSSTR("dataContainer")];
        }

        NSNumber *saved = [rulesSnapshot objectForKey:pat];
        AntumbraAppRuleChoice rc = saved ? (AntumbraAppRuleChoice)[saved integerValue] : AntumbraAppRuleInherit;
        [entry setObject:[NSNumber numberWithInteger:rc] forKey:NSSTR("ruleChoice")];

        entry_refresh_guard(entry);
        entry_compute_effective(entry, defsUtf8, ovsUtf8, blSet);
        [list addObject:entry];
    }

    [list sortUsingFunction:compare_app_entries context:NULL];
    return list;
}

static NSArray<NSMutableDictionary *> *store_load_installed_apps(void) {
    store_reload();
    NSDictionary *rulesCopy = [g_app_rules copy];
    NSString *defs = read_defaults_text();
    NSString *ovs = store_serialize_overrides();
    NSSet *bl = read_process_blacklist_bundles();
    return store_load_installed_apps_with_rules(rulesCopy, defs, ovs, bl);
}

static void store_refresh_entries_rules(NSArray<NSMutableDictionary *> *entries) {
    if (!entries) return;
    store_reload();
    NSString *defs = read_defaults_text();
    NSString *ovs = store_serialize_overrides();
    NSSet *bl = read_process_blacklist_bundles();
    const char *defsUtf8 = defs.length > 0 ? defs.UTF8String : NULL;
    const char *ovsUtf8 = ovs.length > 0 ? ovs.UTF8String : NULL;
    for (NSMutableDictionary *e in entries) {
        NSString *pat = [e objectForKey:NSSTR("appPattern")];
        NSNumber *saved = pat ? [g_app_rules objectForKey:pat] : nil;
        AntumbraAppRuleChoice rc = saved ? (AntumbraAppRuleChoice)[saved integerValue] : AntumbraAppRuleInherit;
        [e setObject:[NSNumber numberWithInteger:rc] forKey:NSSTR("ruleChoice")];
        entry_compute_effective(e, defsUtf8, ovsUtf8, bl);
    }
}

static void store_reset_guard_for_entry(NSDictionary *entry) {
    if (!entry) return;
    NSString *dc = [entry objectForKey:NSSTR("dataContainer")];
    if (dc.length > 0) {
        char gpath[1024];
        if (core_guard_build_path(dc.UTF8String, gpath, sizeof(gpath))) {
            [[NSFileManager defaultManager] removeItemAtPath:NSSTR(gpath) error:nil];
        }
    }
    g_cfg.resetEpoch = (int64_t)time(NULL);
    store_save();
}

static void store_reset_all_guards(NSArray<NSMutableDictionary *> *knownApps) {
    NSArray<NSMutableDictionary *> *apps = knownApps ?: store_load_installed_apps();
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSDictionary *e in apps) {
        NSString *dc = [e objectForKey:NSSTR("dataContainer")];
        if (dc.length > 0) {
            char gpath[1024];
            if (core_guard_build_path(dc.UTF8String, gpath, sizeof(gpath))) {
                [fm removeItemAtPath:NSSTR(gpath) error:nil];
            }
        }
    }
    g_cfg.resetEpoch = (int64_t)time(NULL);
    store_save();
}

static BOOL entry_has_guard_alert(NSDictionary *entry) {
    if (![[entry objectForKey:NSSTR("hasGuard")] boolValue]) return NO;
    if ([[entry objectForKey:NSSTR("blocked")] boolValue]) return YES;
    if ([[entry objectForKey:NSSTR("tweaksBlocked")] boolValue]) return YES;
    core_guard_tier_t tier = (core_guard_tier_t)[[entry objectForKey:NSSTR("tier")] integerValue];
    if (tier != CORE_GUARD_TIER_HARDENED) return YES;
    return [[entry objectForKey:NSSTR("strikes")] unsignedIntValue] > 0;
}

static BOOL entry_is_custom_or_builtin(NSDictionary *entry) {
    AntumbraAppRuleChoice rc = (AntumbraAppRuleChoice)[[entry objectForKey:NSSTR("ruleChoice")] integerValue];
    if (rc != AntumbraAppRuleInherit) return YES;
    AntumbraInjectChoice ic = (AntumbraInjectChoice)[[entry objectForKey:NSSTR("injectChoice")] integerValue];
    if (ic != AntumbraInjectDisabled) return YES;
    if ([[entry objectForKey:NSSTR("tweaksBlocked")] boolValue]) return YES;
    if ([[entry objectForKey:NSSTR("hasBuiltInRule")] boolValue]) return YES;
    if ([[entry objectForKey:NSSTR("inBlacklist")] boolValue]) return YES;
    return NO;
}

static NSString *describe_effective_mode(NSDictionary *entry) {
    store_ensure_init();
    if (!g_cfg.globalEnabled) {
        return NSSTR("Paused (Global Off)");
    }
    if ([[entry objectForKey:NSSTR("blocked")] boolValue]) {
        return NSSTR("Blocked (Guard)");
    }
    AntumbraAppRuleChoice rc = (AntumbraAppRuleChoice)[[entry objectForKey:NSSTR("ruleChoice")] integerValue];
    core_rule_mode_t eff = (core_rule_mode_t)[[entry objectForKey:NSSTR("effMode")] integerValue];
    BOOL hasBuiltin = [[entry objectForKey:NSSTR("hasBuiltInRule")] boolValue];

    if (rc == AntumbraAppRuleHardened) return NSSTR("Hardened (User Override)");
    if (rc == AntumbraAppRuleStandard) return NSSTR("Standard (User Override)");
    if (rc == AntumbraAppRuleOff)      return NSSTR("Off (User Override)");

    if (hasBuiltin) {
        if (eff == CORE_RULE_HARDENED) return NSSTR("Hardened (Built-in)");
        if (eff == CORE_RULE_STANDARD) return NSSTR("Standard (Built-in)");
        if (eff == CORE_RULE_OFF)      return NSSTR("Off (Built-in)");
    }

    if ([[entry objectForKey:NSSTR("hasGuard")] boolValue]) {
        core_guard_tier_t tier = (core_guard_tier_t)[[entry objectForKey:NSSTR("tier")] integerValue];
        if (tier == CORE_GUARD_TIER_STANDARD) {
            return NSSTR("Standard (Guard Fallback)");
        }
    }

    if (eff == CORE_RULE_STANDARD || g_cfg.defaultStandard) {
        return NSSTR("Standard (Default)");
    }
    return NSSTR("Hardened (Auto Default)");
}

static void pill_style_for_entry(NSDictionary *entry, NSString **outText, UIColor **outFg, UIColor **outBg) {
    store_ensure_init();
    if (!g_cfg.globalEnabled) {
        *outText = NSSTR("Paused");
        *outFg = [UIColor systemOrangeColor];
        *outBg = [[UIColor systemOrangeColor] colorWithAlphaComponent:0.14];
        return;
    }
    if ([[entry objectForKey:NSSTR("blocked")] boolValue]) {
        *outText = NSSTR("Blocked");
        *outFg = [UIColor systemRedColor];
        *outBg = [[UIColor systemRedColor] colorWithAlphaComponent:0.16];
        return;
    }

    AntumbraAppRuleChoice rc = (AntumbraAppRuleChoice)[[entry objectForKey:NSSTR("ruleChoice")] integerValue];
    core_rule_mode_t eff = (core_rule_mode_t)[[entry objectForKey:NSSTR("effMode")] integerValue];
    BOOL hasBuiltin = [[entry objectForKey:NSSTR("hasBuiltInRule")] boolValue];

    if (rc == AntumbraAppRuleHardened) {
        *outText = NSSTR("Hardened");
        *outFg = [UIColor systemIndigoColor];
        *outBg = [[UIColor systemIndigoColor] colorWithAlphaComponent:0.16];
        return;
    }
    if (rc == AntumbraAppRuleStandard) {
        *outText = NSSTR("Standard");
        *outFg = [UIColor systemBlueColor];
        *outBg = [[UIColor systemBlueColor] colorWithAlphaComponent:0.16];
        return;
    }
    if (rc == AntumbraAppRuleOff) {
        *outText = NSSTR("Off");
        *outFg = [UIColor secondaryLabelColor];
        *outBg = [UIColor secondarySystemFillColor];
        return;
    }

    if (hasBuiltin) {
        if (eff == CORE_RULE_HARDENED) {
            *outText = NSSTR("Built-in · Hard");
            *outFg = [UIColor systemIndigoColor];
            *outBg = [[UIColor systemIndigoColor] colorWithAlphaComponent:0.12];
            return;
        }
        if (eff == CORE_RULE_STANDARD) {
            *outText = NSSTR("Built-in · Std");
            *outFg = [UIColor systemBlueColor];
            *outBg = [[UIColor systemBlueColor] colorWithAlphaComponent:0.12];
            return;
        }
        if (eff == CORE_RULE_OFF) {
            *outText = NSSTR("Built-in · Off");
            *outFg = [UIColor secondaryLabelColor];
            *outBg = [UIColor secondarySystemFillColor];
            return;
        }
    }

    if ([[entry objectForKey:NSSTR("hasGuard")] boolValue]) {
        core_guard_tier_t tier = (core_guard_tier_t)[[entry objectForKey:NSSTR("tier")] integerValue];
        if (tier == CORE_GUARD_TIER_STANDARD) {
            *outText = NSSTR("Guard · Std");
            *outFg = [UIColor systemOrangeColor];
            *outBg = [[UIColor systemOrangeColor] colorWithAlphaComponent:0.16];
            return;
        }
        unsigned strikes = [[entry objectForKey:NSSTR("strikes")] unsignedIntValue];
        if (strikes > 0) {
            *outText = [NSString stringWithFormat:NSSTR("Strikes: %u"), strikes];
            *outFg = [UIColor systemOrangeColor];
            *outBg = [[UIColor systemOrangeColor] colorWithAlphaComponent:0.16];
            return;
        }
    }

    if (eff == CORE_RULE_STANDARD || g_cfg.defaultStandard) {
        *outText = NSSTR("Auto · Std");
        *outFg = [UIColor systemTealColor];
        *outBg = [[UIColor systemTealColor] colorWithAlphaComponent:0.13];
    } else {
        *outText = NSSTR("Auto · Hard");
        *outFg = [UIColor systemGreenColor];
        *outBg = [[UIColor systemGreenColor] colorWithAlphaComponent:0.13];
    }
}

static NSString *read_sysctl_str(const char *name) {
    size_t sz = 0;
    if (sysctlbyname(name, NULL, &sz, NULL, 0) != 0 || sz == 0 || sz > 256) return NSSTR("?");
    char buf[257];
    memset(buf, 0, sizeof(buf));
    if (sysctlbyname(name, buf, &sz, NULL, 0) != 0) return NSSTR("?");
    return NSSTR(buf);
}

static NSString *store_build_diag_report(NSArray<NSMutableDictionary *> *apps) {
    store_ensure_init();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableString *rep = [NSMutableString string];
    [rep appendString:NSSTR("=== Antumbra Diagnostic Report ===\n")];
    [rep appendFormat:NSSTR("Device: %@ | iOS %@\n"),
                      read_sysctl_str("hw.machine"),
                      [[UIDevice currentDevice] systemVersion]];
    [rep appendFormat:NSSTR("JBRoot: %@\n"), g_jb_root];

    NSString *corePath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/CoreNext.dylib")];
    NSString *shimPath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/systemhook.dylib")];
    NSString *origPath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/systemhook.dylib.orig")];
    NSString *latedPath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/antumbra-lated")];
    NSDictionary *coreAttr = [fm attributesOfItemAtPath:corePath error:nil];
    NSDictionary *shimAttr = [fm attributesOfItemAtPath:shimPath error:nil];
    [rep appendFormat:NSSTR("CoreNext.dylib: %@ (%@ bytes)\n"),
                      [fm fileExistsAtPath:corePath] ? NSSTR("present") : NSSTR("MISSING"),
                      [coreAttr objectForKey:NSFileSize] ?: [NSNumber numberWithInt:0]];
    [rep appendFormat:NSSTR("systemhook.dylib: %@ (%@ bytes) | orig=%@\n"),
                      [fm fileExistsAtPath:shimPath] ? NSSTR("present") : NSSTR("MISSING"),
                      [shimAttr objectForKey:NSFileSize] ?: [NSNumber numberWithInt:0],
                      [fm fileExistsAtPath:origPath] ? NSSTR("yes") : NSSTR("no")];
    pid_t lpid = find_process_pid("antumbra-lated");
    [rep appendFormat:NSSTR("antumbra-lated: %@ (pid=%d)\n"),
                      [fm fileExistsAtPath:latedPath] ? NSSTR("present") : NSSTR("MISSING"),
                      (int)lpid];

    NSString *defText = [NSString stringWithContentsOfFile:g_def_path encoding:NSUTF8StringEncoding error:nil];
    [rep appendFormat:NSSTR("\n-- Built-in Targets (%@) --\n%@\n"),
                      g_def_path,
                      defText ?: NSSTR("(none)")];

    NSString *ovText = [NSString stringWithContentsOfFile:g_ov_path encoding:NSUTF8StringEncoding error:nil];
    [rep appendFormat:NSSTR("-- User Overrides (%@) --\n%@\n"),
                      g_ov_path,
                      ovText ?: NSSTR("(none)")];

    [rep appendString:NSSTR("-- Guard / Flagged Apps --\n")];
    int interesting = 0;
    for (NSDictionary *e in apps) {
        BOOL hasGuard = [[e objectForKey:NSSTR("hasGuard")] boolValue];
        AntumbraAppRuleChoice rc = (AntumbraAppRuleChoice)[[e objectForKey:NSSTR("ruleChoice")] integerValue];
        BOOL hasBuiltin = [[e objectForKey:NSSTR("hasBuiltInRule")] boolValue];
        if (!hasGuard && rc == AntumbraAppRuleInherit && !hasBuiltin) continue;
        if (hasGuard) {
            core_guard_tier_t tier = (core_guard_tier_t)[[e objectForKey:NSSTR("tier")] integerValue];
            unsigned strikes = [[e objectForKey:NSSTR("strikes")] unsignedIntValue];
            BOOL blocked = [[e objectForKey:NSSTR("blocked")] boolValue];
            BOOL healthy = [[e objectForKey:NSSTR("healthy")] boolValue];
            NSString *reason = [e objectForKey:NSSTR("reason")];
            BOOL flagged = blocked || strikes > 0 || tier != CORE_GUARD_TIER_HARDENED || rc != AntumbraAppRuleInherit || hasBuiltin;
            if (!flagged) continue;
            interesting++;
            [rep appendFormat:NSSTR("%@ (%@) eff=%@ tier=%s strikes=%u blocked=%d healthy=%d reason=%@\n"),
                              [e objectForKey:NSSTR("displayName")],
                              [e objectForKey:NSSTR("bundleId")],
                              describe_effective_mode(e), core_guard_tier_name(tier), strikes,
                              (int)blocked, (int)healthy,
                              reason.length > 0 ? reason : NSSTR("-")];
        } else {
            interesting++;
            [rep appendFormat:NSSTR("%@ (%@) eff=%@ (no guard file)\n"),
                              [e objectForKey:NSSTR("displayName")],
                              [e objectForKey:NSSTR("bundleId")],
                              describe_effective_mode(e)];
        }
    }
    if (interesting == 0) {
        [rep appendString:NSSTR("(none)\n")];
    }
    return rep;
}

static void root_present_sheet_vc(id self, id childVC, BOOL allowMedium) {
    if (!childVC) return;
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:(UIViewController *)childVC];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    if ([nav respondsToSelector:@selector(sheetPresentationController)]) {
        UISheetPresentationController *sheet = nav.sheetPresentationController;
        if (sheet) {
            if (allowMedium) {
                sheet.detents = [NSArray arrayWithObjects:
                    [UISheetPresentationControllerDetent mediumDetent],
                    [UISheetPresentationControllerDetent largeDetent],
                    nil];
            } else {
                sheet.detents = [NSArray arrayWithObjects:
                    [UISheetPresentationControllerDetent largeDetent],
                    nil];
            }
            sheet.prefersGrabberVisible = YES;
        }
    }
    [(UIViewController *)self presentViewController:nav animated:YES completion:nil];
}

static void show_simple_alert(id vc, NSString *title, NSString *msg) {
    UIAlertController *ok = [UIAlertController alertControllerWithTitle:title
                                                                message:msg
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ok addAction:[UIAlertAction actionWithTitle:NSSTR("OK") style:UIAlertActionStyleDefault handler:nil]];
    [(UIViewController *)vc presentViewController:ok animated:YES completion:nil];
}

/* ============================================================================
 * 0.5 AntumbraAppTweaksController (Per-App Selective .dylib Picker)
 * ============================================================================ */

static NSMutableDictionary *tweaks_state(id self) {
    NSMutableDictionary *d = objc_getAssociatedObject(self, &kTweaksStateKey);
    if (!d) {
        d = [NSMutableDictionary dictionary];
        objc_setAssociatedObject(self, &kTweaksStateKey, d, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return d;
}

static NSInteger compare_tweak_items(id a, id b, void *ctx) {
    (void)ctx;
    return [[a objectForKey:NSSTR("name")] localizedCaseInsensitiveCompare:[b objectForKey:NSSTR("name")]];
}

static BOOL array_contains_ci(NSArray *arr, NSString *target) {
    if (![arr isKindOfClass:[NSArray class]] || target.length == 0) return NO;
    for (id item in arr) {
        if ([item isKindOfClass:[NSString class]] &&
            [(NSString *)item caseInsensitiveCompare:target] == NSOrderedSame) {
            return YES;
        }
    }
    return NO;
}

static void tweaks_scan_installed(id self) {
    store_ensure_init();
    NSMutableDictionary *st = tweaks_state(self);
    NSDictionary *entry = [st objectForKey:NSSTR("entry")];
    NSString *bid = [entry objectForKey:NSSTR("bundleId")] ?: NSSTR("");
    NSString *pat = [entry objectForKey:NSSTR("appPattern")] ?: NSSTR("");
    NSString *execStem = [[pat stringByReplacingOccurrencesOfString:NSSTR("/") withString:NSSTR("")]
                              stringByReplacingOccurrencesOfString:NSSTR(".app") withString:NSSTR("")];

    NSString *dir = [g_jb_root stringByAppendingPathComponent:NSSTR("usr/lib/TweakInject")];
    NSArray<NSString *> *files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil];

    NSMutableArray<NSDictionary *> *matching = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *others = [NSMutableArray array];

    for (NSString *fname in files) {
        if (![fname hasSuffix:NSSTR(".dylib")] || [fname hasPrefix:NSSTR(".")]) continue;
        NSString *stem = [fname substringToIndex:(fname.length - 6)];
        NSString *plistPath = [dir stringByAppendingPathComponent:[stem stringByAppendingString:NSSTR(".plist")]];
        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
        NSDictionary *filter = ([plist isKindOfClass:[NSDictionary class]] &&
                                [[plist objectForKey:NSSTR("Filter")] isKindOfClass:[NSDictionary class]])
                                   ? [plist objectForKey:NSSTR("Filter")]
                                   : nil;

        BOOL isMatch = NO;
        NSString *filterDesc = NSSTR("No Filter plist (force-load if selected)");
        if (filter) {
            NSArray *bundles = [filter objectForKey:NSSTR("Bundles")];
            NSArray *execs = [filter objectForKey:NSSTR("Executables")];
            BOOL hitApp = (bid.length > 0 && array_contains_ci(bundles, bid)) ||
                          (execStem.length > 0 && array_contains_ci(execs, execStem));
            BOOL hitGlobal = array_contains_ci(bundles, NSSTR("com.apple.UIKit")) ||
                             array_contains_ci(bundles, NSSTR("com.apple.Foundation")) ||
                             array_contains_ci(bundles, NSSTR("com.apple.Security")) ||
                             array_contains_ci(bundles, NSSTR("com.apple.CoreFoundation"));
            isMatch = (hitApp || hitGlobal);
            if (hitApp) {
                filterDesc = NSSTR("Targets this app explicitly");
            } else if (hitGlobal) {
                filterDesc = NSSTR("UIKit / System library scope");
            } else if ([bundles isKindOfClass:[NSArray class]] && bundles.count > 0) {
                filterDesc = [NSString stringWithFormat:NSSTR("Filtered (%lu bundles)"),
                                                        (unsigned long)bundles.count];
            } else if ([execs isKindOfClass:[NSArray class]] && execs.count > 0) {
                filterDesc = [NSString stringWithFormat:NSSTR("Filtered (%lu executables)"),
                                                        (unsigned long)execs.count];
            } else {
                filterDesc = NSSTR("Custom class/filter rule");
            }
        }

        NSMutableDictionary *item = [NSMutableDictionary dictionary];
        [item setObject:fname forKey:NSSTR("file")];
        [item setObject:stem forKey:NSSTR("name")];
        [item setObject:filterDesc forKey:NSSTR("desc")];
        [item setObject:[NSNumber numberWithBool:isMatch] forKey:NSSTR("isMatch")];
        if (isMatch) {
            [matching addObject:item];
        } else {
            [others addObject:item];
        }
    }

    [matching sortUsingFunction:compare_tweak_items context:NULL];
    [others sortUsingFunction:compare_tweak_items context:NULL];
    [st setObject:matching forKey:NSSTR("matching")];
    [st setObject:others forKey:NSSTR("others")];
}

static void tweaks_sync_entry_and_save(id self) {
    NSMutableDictionary *st = tweaks_state(self);
    NSMutableDictionary *entry = [st objectForKey:NSSTR("entry")];
    NSString *pat = [entry objectForKey:NSSTR("appPattern")];
    if (!entry || pat.length == 0) return;

    NSMutableArray<NSString *> *sel = [st objectForKey:NSSTR("selected")];
    [sel sortUsingSelector:@selector(localizedCaseInsensitiveCompare:)];

    store_ensure_init();
    if (sel.count > 0) {
        [g_app_inject_tweaks setObject:[sel mutableCopy] forKey:pat];
        [g_app_inject_modes setObject:[NSNumber numberWithInteger:AntumbraInjectCustom] forKey:pat];
        [entry setObject:[NSNumber numberWithInteger:AntumbraInjectCustom] forKey:NSSTR("injectChoice")];
        [entry setObject:[sel copy] forKey:NSSTR("injectTweaks")];
    } else {
        [g_app_inject_tweaks removeObjectForKey:pat];
        AntumbraInjectChoice cur = (AntumbraInjectChoice)[[g_app_inject_modes objectForKey:pat] integerValue];
        if (cur == AntumbraInjectCustom) {
            [g_app_inject_modes removeObjectForKey:pat];
            [entry setObject:[NSNumber numberWithInteger:AntumbraInjectDisabled] forKey:NSSTR("injectChoice")];
        }
        [entry setObject:[NSArray array] forKey:NSSTR("injectTweaks")];
    }
    store_save();
    [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("AntumbraRulesDidChange") object:nil];
}

static void tweaks_dismiss_sheet(id self, SEL _cmd) {
    (void)_cmd;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

static void tweaks_clear_all(id self, SEL _cmd) {
    (void)_cmd;
    NSMutableDictionary *st = tweaks_state(self);
    NSMutableArray *sel = [st objectForKey:NSSTR("selected")];
    [sel removeAllObjects];
    tweaks_sync_entry_and_save(self);
    UITableView *tv = [st objectForKey:NSSTR("tableView")];
    [tv reloadData];
}

static void tweaks_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    NSMutableDictionary *st = tweaks_state(self);
    NSDictionary *entry = [st objectForKey:NSSTR("entry")];
    NSString *pat = [entry objectForKey:NSSTR("appPattern")];
    store_ensure_init();
    NSArray *existing = pat ? [g_app_inject_tweaks objectForKey:pat] : nil;
    NSMutableArray *sel = existing ? [existing mutableCopy] : [NSMutableArray array];
    [st setObject:sel forKey:NSSTR("selected")];

    @try {
        tweaks_scan_installed(self);
    } @catch (NSException *ex) {
        [st setObject:[NSArray array] forKey:NSSTR("matching")];
        [st setObject:[NSArray array] forKey:NSSTR("others")];
        [st setObject:(ex.reason ?: NSSTR("Scan error")) forKey:NSSTR("scanError")];
    }

    vc.title = NSSTR("Select Tweaks");
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    vc.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:NSSTR("Clear")
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(clearTweaks)];
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:self
                             action:@selector(dismissSheet)];

    UITableView *tv = [[UITableView alloc] initWithFrame:vc.view.bounds style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.delegate = (id<UITableViewDelegate>)self;
    tv.dataSource = (id<UITableViewDataSource>)self;
    tv.estimatedRowHeight = 52.0;
    tv.rowHeight = UITableViewAutomaticDimension;
    [vc.view addSubview:tv];

    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [tv.topAnchor constraintEqualToAnchor:vc.view.topAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],
        nil]];

    [st setObject:tv forKey:NSSTR("tableView")];
}

static NSInteger tweaks_num_sections(id self, SEL _cmd, id tableView) {
    (void)_cmd; (void)tableView;
    NSMutableDictionary *st = tweaks_state(self);
    NSArray *m = [st objectForKey:NSSTR("matching")];
    NSArray *o = [st objectForKey:NSSTR("others")];
    if (m.count == 0 && o.count == 0) return 1;
    return 2;
}

static NSInteger tweaks_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView;
    NSMutableDictionary *st = tweaks_state(self);
    NSArray *m = [st objectForKey:NSSTR("matching")];
    NSArray *o = [st objectForKey:NSSTR("others")];
    if (m.count == 0 && o.count == 0) return 1;
    if (section == 0) return m.count > 0 ? (NSInteger)m.count : 1;
    return o.count > 0 ? (NSInteger)o.count : 1;
}

static id tweaks_title_header(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView;
    NSMutableDictionary *st = tweaks_state(self);
    NSArray *m = [st objectForKey:NSSTR("matching")];
    NSArray *o = [st objectForKey:NSSTR("others")];
    if (m.count == 0 && o.count == 0) return NSSTR("TweakInject");
    return (section == 0) ? NSSTR("Matching App / UIKit") : NSSTR("Other Installed Tweaks");
}

static id tweaks_title_footer(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView;
    NSMutableDictionary *st = tweaks_state(self);
    NSArray *m = [st objectForKey:NSSTR("matching")];
    NSArray *o = [st objectForKey:NSSTR("others")];
    if ((m.count == 0 && o.count == 0) || section == 1) {
        return NSSTR("Only checked .dylib files are loaded and hidden inside CoreNext on next launch.");
    }
    return nil;
}

static id tweaks_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:NSSTR("AntumbraTweakPickCell")];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                      reuseIdentifier:NSSTR("AntumbraTweakPickCell")];
    }
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    cell.textLabel.textColor = [UIColor labelColor];
    cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
    cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
    cell.detailTextLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular];

    NSMutableDictionary *st = tweaks_state(self);
    NSArray *m = [st objectForKey:NSSTR("matching")];
    NSArray *o = [st objectForKey:NSSTR("others")];
    NSArray *sel = [st objectForKey:NSSTR("selected")];

    if (m.count == 0 && o.count == 0) {
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.textLabel.text = NSSTR("No Tweaks Found");
        cell.textLabel.textColor = [UIColor secondaryLabelColor];
        cell.detailTextLabel.text = NSSTR("No .dylib files found in usr/lib/TweakInject");
        return cell;
    }

    NSArray *src = (indexPath.section == 0) ? m : o;
    if (src.count == 0) {
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.textLabel.text = (indexPath.section == 0) ? NSSTR("None matching this bundle") : NSSTR("None");
        cell.textLabel.textColor = [UIColor secondaryLabelColor];
        cell.detailTextLabel.text = nil;
        return cell;
    }

    NSDictionary *item = [src objectAtIndex:(NSUInteger)indexPath.row];
    NSString *fname = [item objectForKey:NSSTR("file")];
    cell.textLabel.text = [item objectForKey:NSSTR("name")] ?: fname;
    cell.detailTextLabel.text = [item objectForKey:NSSTR("desc")] ?: fname;
    if (fname && [sel containsObject:fname]) {
        cell.accessoryType = UITableViewCellAccessoryCheckmark;
    }
    return cell;
}

static void tweaks_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSMutableDictionary *st = tweaks_state(self);
    NSArray *m = [st objectForKey:NSSTR("matching")];
    NSArray *o = [st objectForKey:NSSTR("others")];
    NSMutableArray *sel = [st objectForKey:NSSTR("selected")];

    NSArray *src = (indexPath.section == 0) ? m : o;
    if (!src || indexPath.row < 0 || (NSUInteger)indexPath.row >= src.count) return;

    NSDictionary *item = [src objectAtIndex:(NSUInteger)indexPath.row];
    NSString *fname = [item objectForKey:NSSTR("file")];
    if (!fname) return;

    if ([sel containsObject:fname]) {
        [sel removeObject:fname];
    } else {
        [sel addObject:fname];
    }
    tweaks_sync_entry_and_save(self);
    [tableView reloadData];
}

/* ============================================================================
 * 1. AntumbraAppDetailController (UIViewController + UITableView)
 * ============================================================================ */

static NSMutableDictionary *detail_state(id self) {
    NSMutableDictionary *d = objc_getAssociatedObject(self, &kDetailStateKey);
    if (!d) {
        d = [NSMutableDictionary dictionary];
        objc_setAssociatedObject(self, &kDetailStateKey, d, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return d;
}

static void detail_update_header(id self) {
    NSMutableDictionary *st = detail_state(self);
    NSMutableDictionary *entry = [st objectForKey:NSSTR("entry")];
    UITableView *tv = [st objectForKey:NSSTR("tableView")];
    if (!entry || !tv) return;

    UIImageView *iv = [st objectForKey:NSSTR("hdrIcon")];
    UILabel *titleLbl = [st objectForKey:NSSTR("hdrTitle")];
    UILabel *bidLbl = [st objectForKey:NSSTR("hdrBid")];
    UILabel *pillLbl = [st objectForKey:NSSTR("hdrPill")];

    NSString *bid = [entry objectForKey:NSSTR("bundleId")] ?: NSSTR("?");
    NSString *name = [entry objectForKey:NSSTR("displayName")] ?: bid;
    if (iv) iv.image = cached_app_icon(bid);
    if (titleLbl) titleLbl.text = name;
    if (bidLbl) bidLbl.text = bid;

    if (pillLbl) {
        NSString *pTxt = nil;
        UIColor *fg = nil, *bg = nil;
        pill_style_for_entry(entry, &pTxt, &fg, &bg);
        pillLbl.text = [NSString stringWithFormat:NSSTR("  Effective: %@  "), describe_effective_mode(entry)];
        pillLbl.textColor = fg;
        pillLbl.backgroundColor = bg;
    }
}

static void detail_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    NSMutableDictionary *st = detail_state(self);
    NSMutableDictionary *entry = [st objectForKey:NSSTR("entry")];
    vc.title = [entry objectForKey:NSSTR("displayName")] ?: NSSTR("Application");
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:self
                             action:@selector(dismissDetail)];

    UITableView *tv = [[UITableView alloc] initWithFrame:vc.view.bounds style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.delegate = (id<UITableViewDelegate>)self;
    tv.dataSource = (id<UITableViewDataSource>)self;
    tv.estimatedRowHeight = 56.0;
    tv.rowHeight = UITableViewAutomaticDimension;
    [vc.view addSubview:tv];

    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [tv.topAnchor constraintEqualToAnchor:vc.view.topAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],
        nil]];

    /* App hero header inside tableHeaderView */
    UIView *hdr = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, vc.view.bounds.size.width > 0 ? vc.view.bounds.size.width : 375.0, 168.0)];
    hdr.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    hdr.backgroundColor = [UIColor clearColor];

    UIImageView *iv = [[UIImageView alloc] init];
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    iv.contentMode = UIViewContentModeScaleAspectFill;
    iv.layer.cornerRadius = 15.0;
    iv.layer.cornerCurve = kCACornerCurveContinuous;
    iv.layer.masksToBounds = YES;
    iv.layer.borderWidth = 0.5;
    iv.layer.borderColor = [[UIColor separatorColor] CGColor];
    [hdr addSubview:iv];

    UILabel *titleLbl = [[UILabel alloc] init];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.font = [UIFont systemFontOfSize:20.0 weight:UIFontWeightBold];
    titleLbl.textColor = [UIColor labelColor];
    titleLbl.textAlignment = NSTextAlignmentCenter;
    titleLbl.lineBreakMode = NSLineBreakByTruncatingTail;
    [hdr addSubview:titleLbl];

    UILabel *bidLbl = [[UILabel alloc] init];
    bidLbl.translatesAutoresizingMaskIntoConstraints = NO;
    bidLbl.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightRegular];
    bidLbl.textColor = [UIColor secondaryLabelColor];
    bidLbl.textAlignment = NSTextAlignmentCenter;
    bidLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [hdr addSubview:bidLbl];

    UILabel *pillLbl = [[UILabel alloc] init];
    pillLbl.translatesAutoresizingMaskIntoConstraints = NO;
    pillLbl.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightSemibold];
    pillLbl.textAlignment = NSTextAlignmentCenter;
    pillLbl.layer.cornerRadius = 12.0;
    pillLbl.layer.cornerCurve = kCACornerCurveContinuous;
    pillLbl.layer.masksToBounds = YES;
    [hdr addSubview:pillLbl];

    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [iv.topAnchor constraintEqualToAnchor:hdr.topAnchor constant:16.0],
        [iv.centerXAnchor constraintEqualToAnchor:hdr.centerXAnchor],
        [iv.widthAnchor constraintEqualToConstant:64.0],
        [iv.heightAnchor constraintEqualToConstant:64.0],
        [titleLbl.topAnchor constraintEqualToAnchor:iv.bottomAnchor constant:10.0],
        [titleLbl.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor constant:24.0],
        [titleLbl.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor constant:-24.0],
        [bidLbl.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:3.0],
        [bidLbl.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor constant:24.0],
        [bidLbl.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor constant:-24.0],
        [pillLbl.topAnchor constraintEqualToAnchor:bidLbl.bottomAnchor constant:10.0],
        [pillLbl.centerXAnchor constraintEqualToAnchor:hdr.centerXAnchor],
        [pillLbl.heightAnchor constraintEqualToConstant:24.0],
        nil]];

    tv.tableHeaderView = hdr;
    [st setObject:tv forKey:NSSTR("tableView")];
    [st setObject:iv forKey:NSSTR("hdrIcon")];
    [st setObject:titleLbl forKey:NSSTR("hdrTitle")];
    [st setObject:bidLbl forKey:NSSTR("hdrBid")];
    [st setObject:pillLbl forKey:NSSTR("hdrPill")];
    detail_update_header(self);

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onRulesChanged:)
                                                 name:NSSTR("AntumbraRulesDidChange")
                                               object:nil];
}

static void detail_reload_from_store(id self) {
    NSMutableDictionary *st = detail_state(self);
    NSMutableDictionary *entry = [st objectForKey:NSSTR("entry")];
    if (entry) {
        store_reload();
        NSString *defs = read_defaults_text();
        NSString *ovs = store_serialize_overrides();
        NSSet *bl = read_process_blacklist_bundles();
        entry_compute_effective(entry,
                                defs.length > 0 ? defs.UTF8String : NULL,
                                ovs.length > 0 ? ovs.UTF8String : NULL,
                                bl);
        entry_refresh_guard(entry);
        detail_update_header(self);
        UITableView *tv = [st objectForKey:NSSTR("tableView")];
        [tv reloadData];
    }
}

static void detail_on_rules_changed(id self, SEL _cmd, id note) {
    (void)_cmd; (void)note;
    detail_reload_from_store(self);
}

static void detail_view_will_appear(id self, SEL _cmd, BOOL animated) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);
    detail_reload_from_store(self);
}

static NSInteger detail_num_sections(id self, SEL _cmd, id tableView) {
    (void)self; (void)_cmd; (void)tableView;
    return 4;
}

static NSInteger detail_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView;
    if (section == 0) return 4;
    if (section == 1) return 4;
    if (section == 2) return 2;
    return 4;
}

static id detail_title_header(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView;
    if (section == 0) return NSSTR("Stealth Profile");
    if (section == 1) return NSSTR("Tweak Injection");
    if (section == 2) return NSSTR("Crash-Loop Guard");
    return NSSTR("Effective Config & Info");
}

static id detail_title_footer(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView;
    NSDictionary *entry = [detail_state(self) objectForKey:NSSTR("entry")];
    if (section == 0) {
        return NSSTR("Changes take effect on next app launch.");
    }
    if (section == 1) {
        if ([[entry objectForKey:NSSTR("inBlacklist")] boolValue]) {
            return NSSTR("This app is in Dopamine ProcessBlacklist. antumbra-lated handles late CoreNext and configured tweak injection.");
        }
        return NSSTR("Loaded tweaks are hidden from dyld/NSBundle queries. If crashes occur twice, Crash Guard auto-disables tweaks first while keeping CoreNext active. Note: __TEXT hooks may still fail on anti-tamper Hardened targets.");
    }
    if (section == 3) {
        if ([[entry objectForKey:NSSTR("inBlacklist")] boolValue]) {
            return NSSTR("This app is in Dopamine ProcessBlacklist. antumbra-lated handles late CoreNext + tweak injection.");
        }
        return NSSTR("Tap Pattern or Bundle ID to copy to clipboard.");
    }
    return nil;
}

static id detail_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    NSString *cid = (indexPath.section == 3) ? NSSTR("AntumbraDetailKVCell") : NSSTR("AntumbraDetailCell");
    UITableViewCellStyle style = (indexPath.section == 3) ? UITableViewCellStyleValue1 : UITableViewCellStyleSubtitle;
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:style reuseIdentifier:cid];
    }

    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    cell.textLabel.textColor = [UIColor labelColor];
    cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightRegular];
    cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
    cell.detailTextLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightRegular];
    cell.detailTextLabel.numberOfLines = 0;
    cell.imageView.image = nil;

    NSMutableDictionary *entry = [detail_state(self) objectForKey:NSSTR("entry")];
    if (!entry) return cell;

    if (indexPath.section == 0) {
        static const char *const kTitles[4] = {
            "Auto",
            "Hardened (Full Engine)",
            "Standard (Safe Mode)",
            "Off (Disable CoreNext)",
        };
        static const char *const kSubtitles[4] = {
            "Follows global default or built-in rule with Guard fallback",
            "Inline SVC, DSC slots, HW-BP scrubbing and SDK adapters",
            "Runtime hooks only; no __TEXT patching or HW-BP",
            "Bypass skipped; stock TweakLoader behavior",
        };
        static const AntumbraAppRuleChoice kRowMap[4] = {
            AntumbraAppRuleInherit,
            AntumbraAppRuleHardened,
            AntumbraAppRuleStandard,
            AntumbraAppRuleOff,
        };
        static const char *const kSyms[4] = {
            "sparkles",
            "shield.lefthalf.filled",
            "shield",
            "nosign",
        };
        NSInteger r = indexPath.row;
        if (r < 0 || r >= 4) return cell;
        AntumbraAppRuleChoice cur = (AntumbraAppRuleChoice)[[entry objectForKey:NSSTR("ruleChoice")] integerValue];
        cell.textLabel.text = NSSTR(kTitles[r]);
        cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];

        if (r == 0 && [[entry objectForKey:NSSTR("hasBuiltInRule")] boolValue]) {
            core_rule_mode_t bi = (core_rule_mode_t)[[entry objectForKey:NSSTR("builtInMode")] integerValue];
            cell.detailTextLabel.text = [NSString stringWithFormat:NSSTR("Inherits built-in rule (%s)"),
                                                                   core_rule_mode_name(bi)];
        } else {
            cell.detailTextLabel.text = NSSTR(kSubtitles[r]);
        }

        UIColor *symColor = (r == 1) ? [UIColor systemIndigoColor]
                          : (r == 2) ? [UIColor systemBlueColor]
                          : (r == 3) ? [UIColor systemGrayColor]
                                     : [UIColor systemGreenColor];
        cell.imageView.image = render_badge_symbol(kSyms[r], symColor);
        if (cur == kRowMap[r]) {
            cell.accessoryType = UITableViewCellAccessoryCheckmark;
        }
        return cell;
    }

    if (indexPath.section == 1) {
        AntumbraInjectChoice ic = (AntumbraInjectChoice)[[entry objectForKey:NSSTR("injectChoice")] integerValue];
        NSArray *selTw = [entry objectForKey:NSSTR("injectTweaks")];
        BOOL twBlocked = [[entry objectForKey:NSSTR("tweaksBlocked")] boolValue];

        if (indexPath.row == 0) {
            cell.textLabel.text = NSSTR("Disabled (Default)");
            cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
            cell.detailTextLabel.text = NSSTR("Blocks all tweak injections while CoreNext is active");
            cell.imageView.image = render_badge_symbol("nosign", [UIColor systemGrayColor]);
            if (ic == AntumbraInjectDisabled) cell.accessoryType = UITableViewCellAccessoryCheckmark;
        } else if (indexPath.row == 1) {
            cell.textLabel.text = NSSTR("Allow All (TweakLoader)");
            cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
            cell.detailTextLabel.text = twBlocked
                ? NSSTR("Auto-disabled by Crash Guard after repeated crashes")
                : NSSTR("Loads TweakInject tweaks with hidden dyld/FS stealth");
            cell.imageView.image = render_badge_symbol("shippingbox.fill", [UIColor systemOrangeColor]);
            if (ic == AntumbraInjectAll) cell.accessoryType = UITableViewCellAccessoryCheckmark;
        } else if (indexPath.row == 2) {
            cell.textLabel.text = NSSTR("Custom (Selected Tweaks)");
            cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
            if (selTw.count > 0) {
                cell.detailTextLabel.text = [NSString stringWithFormat:NSSTR("%lu selected: %@"),
                                                                       (unsigned long)selTw.count,
                                                                       [selTw componentsJoinedByString:NSSTR(", ")]];
            } else {
                cell.detailTextLabel.text = NSSTR("Load only chosen .dylib tweaks from TweakInject");
            }
            cell.imageView.image = render_badge_symbol("slider.horizontal.3", [UIColor systemPurpleColor]);
            if (ic == AntumbraInjectCustom) cell.accessoryType = UITableViewCellAccessoryCheckmark;
        } else {
            cell.textLabel.text = NSSTR("Select Tweaks...");
            cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightRegular];
            cell.textLabel.textColor = [UIColor systemBlueColor];
            cell.detailTextLabel.text = [NSString stringWithFormat:NSSTR("%lu .dylib selected"),
                                                                   (unsigned long)selTw.count];
            cell.imageView.image = render_badge_symbol("checklist", [UIColor systemBlueColor]);
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        }
        return cell;
    }

    if (indexPath.section == 2) {
        if (indexPath.row == 0) {
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            if ([[entry objectForKey:NSSTR("hasGuard")] boolValue]) {
                core_guard_tier_t tier = (core_guard_tier_t)[[entry objectForKey:NSSTR("tier")] integerValue];
                unsigned strikes = [[entry objectForKey:NSSTR("strikes")] unsignedIntValue];
                BOOL blocked = [[entry objectForKey:NSSTR("blocked")] boolValue];
                BOOL twBlocked = [[entry objectForKey:NSSTR("tweaksBlocked")] boolValue];
                NSString *reason = [entry objectForKey:NSSTR("reason")];
                int lastPid = [[entry objectForKey:NSSTR("lastPid")] intValue];
                cell.textLabel.text = [NSString stringWithFormat:NSSTR("Tier: %s  ·  Strikes: %u%@%@"),
                                                                 core_guard_tier_name(tier), strikes,
                                                                 blocked ? NSSTR("  ·  BLOCKED") : NSSTR(""),
                                                                 (!blocked && twBlocked) ? NSSTR("  ·  TWEAKS OFF") : NSSTR("")];
                if (blocked) {
                    cell.textLabel.textColor = [UIColor systemRedColor];
                } else if (twBlocked || tier == CORE_GUARD_TIER_STANDARD || strikes > 0) {
                    cell.textLabel.textColor = [UIColor systemOrangeColor];
                }
                cell.detailTextLabel.text = [NSString stringWithFormat:NSSTR("Reason: %@  ·  Last PID: %d"),
                                                                       reason.length > 0 ? reason : NSSTR("healthy"),
                                                                       lastPid];
                UIColor *gc = blocked ? [UIColor systemRedColor]
                            : (twBlocked || tier == CORE_GUARD_TIER_STANDARD || strikes > 0) ? [UIColor systemOrangeColor]
                                                                                             : [UIColor systemGreenColor];
                cell.imageView.image = render_badge_symbol((blocked || twBlocked) ? "exclamationmark.triangle.fill" : "checkmark.shield.fill", gc);
            } else {
                cell.textLabel.text = NSSTR("Healthy (No Crash Strikes)");
                cell.detailTextLabel.text = NSSTR("No guard state recorded yet");
                cell.imageView.image = render_badge_symbol("checkmark.shield.fill", [UIColor systemGreenColor]);
            }
        } else {
            cell.textLabel.text = NSSTR("Reset Guard for This App");
            cell.textLabel.textColor = [UIColor systemRedColor];
            cell.detailTextLabel.text = NSSTR("Clears crash strikes, tweak blocks and bumps reset epoch");
            cell.imageView.image = render_badge_symbol("arrow.counterclockwise", [UIColor systemRedColor]);
        }
        return cell;
    }

    /* Section 3: Effective Config & Info */
    if (indexPath.row == 0) {
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.textLabel.text = NSSTR("Effective Mode");
        cell.detailTextLabel.text = describe_effective_mode(entry);
    } else if (indexPath.row == 1) {
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.textLabel.text = NSSTR("Injection Path");
        BOOL inBL = [[entry objectForKey:NSSTR("inBlacklist")] boolValue];
        cell.detailTextLabel.text = inBL ? NSSTR("Late (antumbra-lated)") : NSSTR("Early (systemhook)");
    } else if (indexPath.row == 2) {
        cell.textLabel.text = NSSTR("Target Pattern");
        cell.detailTextLabel.text = [entry objectForKey:NSSTR("appPattern")] ?: NSSTR("-");
        cell.detailTextLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    } else {
        cell.textLabel.text = NSSTR("Bundle ID");
        cell.detailTextLabel.text = [entry objectForKey:NSSTR("bundleId")] ?: NSSTR("-");
        cell.detailTextLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    }
    return cell;
}

static void detail_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSMutableDictionary *st = detail_state(self);
    NSMutableDictionary *entry = [st objectForKey:NSSTR("entry")];
    NSString *pat = [entry objectForKey:NSSTR("appPattern")];
    if (!entry || !pat) return;

    if (indexPath.section == 0) {
        static const AntumbraAppRuleChoice kRowMap[4] = {
            AntumbraAppRuleInherit,
            AntumbraAppRuleHardened,
            AntumbraAppRuleStandard,
            AntumbraAppRuleOff,
        };
        if (indexPath.row < 0 || indexPath.row >= 4) return;
        AntumbraAppRuleChoice c = kRowMap[indexPath.row];
        store_ensure_init();
        if (c == AntumbraAppRuleInherit) {
            [g_app_rules removeObjectForKey:pat];
        } else {
            [g_app_rules setObject:[NSNumber numberWithInteger:c] forKey:pat];
        }
        [entry setObject:[NSNumber numberWithInteger:c] forKey:NSSTR("ruleChoice")];
        store_save();

        NSString *defs = read_defaults_text();
        NSString *ovs = store_serialize_overrides();
        NSSet *bl = read_process_blacklist_bundles();
        entry_compute_effective(entry,
                                defs.length > 0 ? defs.UTF8String : NULL,
                                ovs.length > 0 ? ovs.UTF8String : NULL,
                                bl);

        detail_update_header(self);
        [tableView reloadData];
        [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("AntumbraRulesDidChange") object:nil];
        return;
    }

    if (indexPath.section == 1) {
        if (indexPath.row == 3) {
            Class twCls = objc_lookUpClass("AntumbraAppTweaksController");
            if (twCls) {
                id twVC = [[twCls alloc] init];
                [tweaks_state(twVC) setObject:entry forKey:NSSTR("entry")];
                root_present_sheet_vc(self, twVC, NO);
            }
            return;
        }

        store_ensure_init();
        if (indexPath.row == 0) {
            [g_app_inject_modes removeObjectForKey:pat];
            [entry setObject:[NSNumber numberWithInteger:AntumbraInjectDisabled] forKey:NSSTR("injectChoice")];
        } else if (indexPath.row == 1) {
            [g_app_inject_modes setObject:[NSNumber numberWithInteger:AntumbraInjectAll] forKey:pat];
            [entry setObject:[NSNumber numberWithInteger:AntumbraInjectAll] forKey:NSSTR("injectChoice")];
        } else if (indexPath.row == 2) {
            NSArray *selTw = [g_app_inject_tweaks objectForKey:pat];
            if (!selTw || selTw.count == 0) {
                Class twCls = objc_lookUpClass("AntumbraAppTweaksController");
                if (twCls) {
                    id twVC = [[twCls alloc] init];
                    [tweaks_state(twVC) setObject:entry forKey:NSSTR("entry")];
                    root_present_sheet_vc(self, twVC, NO);
                }
                return;
            }
            [g_app_inject_modes setObject:[NSNumber numberWithInteger:AntumbraInjectCustom] forKey:pat];
            [entry setObject:[NSNumber numberWithInteger:AntumbraInjectCustom] forKey:NSSTR("injectChoice")];
        }
        store_save();
        detail_update_header(self);
        [tableView reloadData];
        [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("AntumbraRulesDidChange") object:nil];
        return;
    }

    if (indexPath.section == 2 && indexPath.row == 1) {
        store_reset_guard_for_entry(entry);
        entry_refresh_guard(entry);
        detail_update_header(self);
        [tableView reloadData];
        [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("AntumbraRulesDidChange") object:nil];
        show_simple_alert(self, NSSTR("Antumbra"), NSSTR("Crash-Loop Guard reset for this application."));
        return;
    }

    if (indexPath.section == 3 && (indexPath.row == 2 || indexPath.row == 3)) {
        NSString *val = (indexPath.row == 2)
                            ? [entry objectForKey:NSSTR("appPattern")]
                            : [entry objectForKey:NSSTR("bundleId")];
        if (val.length > 0) {
            [UIPasteboard generalPasteboard].string = val;
            show_simple_alert(self, NSSTR("Copied"), val);
        }
    }
}

static void detail_dismiss(id self, SEL _cmd) {
    (void)_cmd;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

/* ============================================================================
 * 2. AntumbraAppListController (PSViewController + pinned SearchBar + Table)
 * ============================================================================ */

static NSMutableDictionary *app_state(id self) {
    NSMutableDictionary *d = objc_getAssociatedObject(self, &kAppStateKey);
    if (!d) {
        d = [NSMutableDictionary dictionary];
        objc_setAssociatedObject(self, &kAppStateKey, d, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return d;
}

static void app_apply_filter(id self) {
    NSMutableDictionary *st = app_state(self);
    NSArray *allApps = [st objectForKey:NSSTR("allApps")] ?: [NSArray array];
    UISearchBar *sb = [st objectForKey:NSSTR("searchBar")];
    UISegmentedControl *seg = [st objectForKey:NSSTR("filterSeg")];
    UITableView *tv = [st objectForKey:NSSTR("tableView")];
    UILabel *emptyLbl = [st objectForKey:NSSTR("emptyLabel")];

    NSString *q = sb.text ?: NSSTR("");
    NSInteger mode = seg ? seg.selectedSegmentIndex : 0; /* 0=All, 1=Custom, 2=Guard */

    NSUInteger customCnt = 0;
    NSUInteger guardCnt = 0;
    NSMutableArray *res = [NSMutableArray array];

    for (NSDictionary *e in allApps) {
        BOOL isCustom = entry_is_custom_or_builtin(e);
        BOOL isGuard = entry_has_guard_alert(e);
        if (isCustom) customCnt++;
        if (isGuard) guardCnt++;

        if (mode == 1 && !isCustom) continue;
        if (mode == 2 && !isGuard) continue;

        if (q.length > 0) {
            NSString *dn = [e objectForKey:NSSTR("displayName")];
            NSString *bi = [e objectForKey:NSSTR("bundleId")];
            if (![dn localizedCaseInsensitiveContainsString:q] &&
                ![bi localizedCaseInsensitiveContainsString:q]) {
                continue;
            }
        }
        [res addObject:e];
    }

    if (seg) {
        [seg setTitle:[NSString stringWithFormat:NSSTR("All (%lu)"), (unsigned long)allApps.count] forSegmentAtIndex:0];
        [seg setTitle:[NSString stringWithFormat:NSSTR("Rules (%lu)"), (unsigned long)customCnt] forSegmentAtIndex:1];
        [seg setTitle:[NSString stringWithFormat:NSSTR("Guard (%lu)"), (unsigned long)guardCnt] forSegmentAtIndex:2];
    }

    [st setObject:res forKey:NSSTR("filteredApps")];
    if (emptyLbl) {
        BOOL loading = [[st objectForKey:NSSTR("isLoading")] boolValue];
        emptyLbl.hidden = (res.count > 0 || loading);
        if (loading) {
            emptyLbl.text = NSSTR("");
        } else if (q.length > 0) {
            emptyLbl.text = NSSTR("No matching applications");
        } else if (mode == 2) {
            emptyLbl.text = NSSTR("No Crash-Loop Guard alerts");
        } else if (mode == 1) {
            emptyLbl.text = NSSTR("No custom or built-in rules");
        } else {
            emptyLbl.text = NSSTR("No user applications found");
        }
    }
    [tv reloadData];
}

typedef struct {
    void *vcRef;
    void *rulesCopyRef;
    void *defsRef;
    void *ovsRef;
    void *blRef;
} app_load_ctx_t;

typedef struct {
    void *vcRef;
    void *appsRef;
} app_done_ctx_t;

static void app_bg_finish_on_main(void *raw) {
    app_done_ctx_t *done = (app_done_ctx_t *)raw;
    if (!done) return;
    id self = (__bridge_transfer id)done->vcRef;
    NSArray *apps = (__bridge_transfer NSArray *)done->appsRef;
    free(done);
    if (!self) return;

    NSMutableDictionary *st = app_state(self);
    [st setObject:[NSNumber numberWithBool:NO] forKey:NSSTR("isLoading")];
    UIActivityIndicatorView *spin = [st objectForKey:NSSTR("spinner")];
    [spin stopAnimating];
    UIRefreshControl *rc = [st objectForKey:NSSTR("refreshCtrl")];
    if (rc.isRefreshing) [rc endRefreshing];

    if (apps) {
        g_known_apps_count = (NSInteger)apps.count;
        [st setObject:apps forKey:NSSTR("allApps")];
    }
    app_apply_filter(self);
}

static void app_bg_worker(void *raw) {
    app_load_ctx_t *ctx = (app_load_ctx_t *)raw;
    if (!ctx) return;
    NSDictionary *rulesCopy = (__bridge_transfer NSDictionary *)ctx->rulesCopyRef;
    NSString *defs = (__bridge_transfer NSString *)ctx->defsRef;
    NSString *ovs = (__bridge_transfer NSString *)ctx->ovsRef;
    NSSet *bl = (__bridge_transfer NSSet *)ctx->blRef;
    void *vcRef = ctx->vcRef;
    free(ctx);

    NSArray *apps = store_load_installed_apps_with_rules(rulesCopy, defs, ovs, bl);
    app_done_ctx_t *done = (app_done_ctx_t *)malloc(sizeof(app_done_ctx_t));
    if (!done) {
        id dropped = (__bridge_transfer id)vcRef;
        (void)dropped;
        return;
    }
    done->vcRef = vcRef;
    done->appsRef = (void *)CFBridgingRetain(apps);
    dispatch_async_f(dispatch_get_main_queue(), done, app_bg_finish_on_main);
}

static void app_start_async_reload(id self) {
    NSMutableDictionary *st = app_state(self);
    if ([[st objectForKey:NSSTR("isLoading")] boolValue]) return;
    [st setObject:[NSNumber numberWithBool:YES] forKey:NSSTR("isLoading")];

    NSArray *existing = [st objectForKey:NSSTR("allApps")];
    if (!existing || existing.count == 0) {
        UIActivityIndicatorView *spin = [st objectForKey:NSSTR("spinner")];
        [spin startAnimating];
    }

    store_reload();
    app_load_ctx_t *ctx = (app_load_ctx_t *)malloc(sizeof(app_load_ctx_t));
    if (!ctx) {
        [st setObject:[NSNumber numberWithBool:NO] forKey:NSSTR("isLoading")];
        return;
    }
    ctx->vcRef = (void *)CFBridgingRetain(self);
    ctx->rulesCopyRef = (void *)CFBridgingRetain([g_app_rules copy]);
    ctx->defsRef = (void *)CFBridgingRetain(read_defaults_text());
    ctx->ovsRef = (void *)CFBridgingRetain(store_serialize_overrides());
    ctx->blRef = (void *)CFBridgingRetain(read_process_blacklist_bundles());
    dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ctx, app_bg_worker);
}

static void app_dismiss_sheet(id self, SEL _cmd) {
    (void)_cmd;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

static void app_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    vc.title = NSSTR("Applications");
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:self
                             action:@selector(dismissSheet)];

    /* Pinned search + filter header inside view (no UISearchController modal overlays) */
    UIView *topPanel = [[UIView alloc] init];
    topPanel.translatesAutoresizingMaskIntoConstraints = NO;
    topPanel.backgroundColor = [UIColor systemGroupedBackgroundColor];
    [vc.view addSubview:topPanel];

    UISearchBar *sb = [[UISearchBar alloc] init];
    sb.translatesAutoresizingMaskIntoConstraints = NO;
    sb.searchBarStyle = UISearchBarStyleMinimal;
    sb.placeholder = NSSTR("Search name or bundle ID");
    sb.autocapitalizationType = UITextAutocapitalizationTypeNone;
    sb.autocorrectionType = UITextAutocorrectionTypeNo;
    sb.returnKeyType = UIReturnKeyDone;
    sb.delegate = (id<UISearchBarDelegate>)self;
    [topPanel addSubview:sb];

    UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:
        [NSArray arrayWithObjects:NSSTR("All"), NSSTR("Rules"), NSSTR("Guard"), nil]];
    seg.translatesAutoresizingMaskIntoConstraints = NO;
    seg.selectedSegmentIndex = 0;
    [seg addTarget:self action:@selector(filterSegmentChanged:) forControlEvents:UIControlEventValueChanged];
    [topPanel addSubview:seg];

    UITableView *tv = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.delegate = (id<UITableViewDelegate>)self;
    tv.dataSource = (id<UITableViewDataSource>)self;
    tv.rowHeight = 62.0;
    tv.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [vc.view addSubview:tv];

    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    [rc addTarget:self action:@selector(refreshApps) forControlEvents:UIControlEventValueChanged];
    tv.refreshControl = rc;

    UIActivityIndicatorView *spin = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    spin.translatesAutoresizingMaskIntoConstraints = NO;
    spin.hidesWhenStopped = YES;
    [vc.view addSubview:spin];

    UILabel *emptyLbl = [[UILabel alloc] init];
    emptyLbl.translatesAutoresizingMaskIntoConstraints = NO;
    emptyLbl.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightMedium];
    emptyLbl.textColor = [UIColor secondaryLabelColor];
    emptyLbl.textAlignment = NSTextAlignmentCenter;
    emptyLbl.hidden = YES;
    [vc.view addSubview:emptyLbl];

    UILayoutGuide *safe = vc.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [topPanel.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [topPanel.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [topPanel.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],

        [sb.topAnchor constraintEqualToAnchor:topPanel.topAnchor constant:2.0],
        [sb.leadingAnchor constraintEqualToAnchor:topPanel.leadingAnchor constant:8.0],
        [sb.trailingAnchor constraintEqualToAnchor:topPanel.trailingAnchor constant:-8.0],
        [sb.heightAnchor constraintEqualToConstant:44.0],

        [seg.topAnchor constraintEqualToAnchor:sb.bottomAnchor constant:4.0],
        [seg.leadingAnchor constraintEqualToAnchor:topPanel.leadingAnchor constant:16.0],
        [seg.trailingAnchor constraintEqualToAnchor:topPanel.trailingAnchor constant:-16.0],
        [seg.heightAnchor constraintEqualToConstant:32.0],
        [seg.bottomAnchor constraintEqualToAnchor:topPanel.bottomAnchor constant:-8.0],

        [tv.topAnchor constraintEqualToAnchor:topPanel.bottomAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],

        [spin.centerXAnchor constraintEqualToAnchor:tv.centerXAnchor],
        [spin.centerYAnchor constraintEqualToAnchor:tv.centerYAnchor],
        [emptyLbl.centerXAnchor constraintEqualToAnchor:tv.centerXAnchor],
        [emptyLbl.centerYAnchor constraintEqualToAnchor:tv.centerYAnchor],
        nil]];

    NSMutableDictionary *st = app_state(self);
    [st setObject:sb forKey:NSSTR("searchBar")];
    [st setObject:seg forKey:NSSTR("filterSeg")];
    [st setObject:tv forKey:NSSTR("tableView")];
    [st setObject:rc forKey:NSSTR("refreshCtrl")];
    [st setObject:spin forKey:NSSTR("spinner")];
    [st setObject:emptyLbl forKey:NSSTR("emptyLabel")];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onRulesChanged:)
                                                 name:NSSTR("AntumbraRulesDidChange")
                                               object:nil];

    app_start_async_reload(self);
}

static void app_on_rules_changed(id self, SEL _cmd, id note) {
    (void)_cmd; (void)note;
    NSMutableDictionary *st = app_state(self);
    NSArray *allApps = [st objectForKey:NSSTR("allApps")];
    if (allApps && allApps.count > 0) {
        store_refresh_entries_rules(allApps);
        app_apply_filter(self);
    }
}

static void app_view_will_appear(id self, SEL _cmd, BOOL animated) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);

    NSMutableDictionary *st = app_state(self);
    NSArray *allApps = [st objectForKey:NSSTR("allApps")];
    if (allApps && allApps.count > 0) {
        store_refresh_entries_rules(allApps);
        app_apply_filter(self);
    }
}

static void app_view_will_disappear(id self, SEL _cmd, BOOL animated) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);
    UISearchBar *sb = [app_state(self) objectForKey:NSSTR("searchBar")];
    [sb resignFirstResponder];
}

static void app_search_text_changed(id self, SEL _cmd, id searchBar, NSString *text) {
    (void)_cmd; (void)searchBar; (void)text;
    app_apply_filter(self);
}

static void app_search_clicked(id self, SEL _cmd, UISearchBar *searchBar) {
    (void)self; (void)_cmd;
    [searchBar resignFirstResponder];
}

static void app_filter_changed(id self, SEL _cmd, id sender) {
    (void)_cmd; (void)sender;
    app_apply_filter(self);
}

static void app_refresh_action(id self, SEL _cmd) {
    (void)_cmd;
    app_start_async_reload(self);
}

static NSInteger app_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView; (void)section;
    NSArray *f = [app_state(self) objectForKey:NSSTR("filteredApps")];
    return f ? (NSInteger)f.count : 0;
}

static id app_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    NSString *cellId = NSSTR("AntumbraAppRowCell");
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cellId];
    UIImageView *iv = nil;
    UILabel *titleLbl = nil;
    UILabel *subLbl = nil;
    UILabel *pillLbl = nil;

    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:cellId];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;

        iv = [[UIImageView alloc] init];
        iv.translatesAutoresizingMaskIntoConstraints = NO;
        iv.tag = 101;
        iv.contentMode = UIViewContentModeScaleAspectFill;
        iv.layer.cornerRadius = 8.0;
        iv.layer.cornerCurve = kCACornerCurveContinuous;
        iv.layer.masksToBounds = YES;
        iv.layer.borderWidth = 0.5;
        iv.layer.borderColor = [[UIColor separatorColor] CGColor];
        [cell.contentView addSubview:iv];

        titleLbl = [[UILabel alloc] init];
        titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
        titleLbl.tag = 102;
        titleLbl.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightSemibold];
        titleLbl.textColor = [UIColor labelColor];
        titleLbl.lineBreakMode = NSLineBreakByTruncatingTail;
        [cell.contentView addSubview:titleLbl];

        subLbl = [[UILabel alloc] init];
        subLbl.translatesAutoresizingMaskIntoConstraints = NO;
        subLbl.tag = 103;
        subLbl.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightRegular];
        subLbl.textColor = [UIColor secondaryLabelColor];
        subLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
        [cell.contentView addSubview:subLbl];

        pillLbl = [[UILabel alloc] init];
        pillLbl.translatesAutoresizingMaskIntoConstraints = NO;
        pillLbl.tag = 104;
        pillLbl.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
        pillLbl.textAlignment = NSTextAlignmentCenter;
        pillLbl.layer.cornerRadius = 6.0;
        pillLbl.layer.cornerCurve = kCACornerCurveContinuous;
        pillLbl.layer.masksToBounds = YES;
        [pillLbl setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [pillLbl setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [cell.contentView addSubview:pillLbl];

        [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
            [iv.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:14.0],
            [iv.centerYAnchor constraintEqualToAnchor:cell.contentView.centerYAnchor],
            [iv.widthAnchor constraintEqualToConstant:34.0],
            [iv.heightAnchor constraintEqualToConstant:34.0],

            [pillLbl.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-6.0],
            [pillLbl.centerYAnchor constraintEqualToAnchor:cell.contentView.centerYAnchor],
            [pillLbl.heightAnchor constraintEqualToConstant:22.0],

            [titleLbl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:12.0],
            [titleLbl.trailingAnchor constraintLessThanOrEqualToAnchor:pillLbl.leadingAnchor constant:-8.0],
            [titleLbl.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:11.0],

            [subLbl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:12.0],
            [subLbl.trailingAnchor constraintLessThanOrEqualToAnchor:pillLbl.leadingAnchor constant:-8.0],
            [subLbl.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:2.0],
            nil]];
    } else {
        iv = (UIImageView *)[cell.contentView viewWithTag:101];
        titleLbl = (UILabel *)[cell.contentView viewWithTag:102];
        subLbl = (UILabel *)[cell.contentView viewWithTag:103];
        pillLbl = (UILabel *)[cell.contentView viewWithTag:104];
    }

    NSArray *f = [app_state(self) objectForKey:NSSTR("filteredApps")];
    if (!f || indexPath.row < 0 || (NSUInteger)indexPath.row >= f.count) {
        return cell;
    }

    NSDictionary *e = [f objectAtIndex:(NSUInteger)indexPath.row];
    NSString *bid = [e objectForKey:NSSTR("bundleId")] ?: NSSTR("");
    titleLbl.text = [e objectForKey:NSSTR("displayName")] ?: bid;

    AntumbraInjectChoice ic = (AntumbraInjectChoice)[[e objectForKey:NSSTR("injectChoice")] integerValue];
    BOOL twBlocked = [[e objectForKey:NSSTR("tweaksBlocked")] boolValue];
    NSArray *selTw = [e objectForKey:NSSTR("injectTweaks")];
    if (twBlocked && ic != AntumbraInjectDisabled) {
        subLbl.text = [NSString stringWithFormat:NSSTR("%@  ·  Tweaks Blocked"), bid];
    } else if (ic == AntumbraInjectAll) {
        subLbl.text = [NSString stringWithFormat:NSSTR("%@  ·  Tweaks: All"), bid];
    } else if (ic == AntumbraInjectCustom && selTw.count > 0) {
        subLbl.text = [NSString stringWithFormat:NSSTR("%@  ·  Tweaks: %lu"), bid, (unsigned long)selTw.count];
    } else {
        subLbl.text = bid;
    }
    iv.image = cached_app_icon(bid);

    NSString *pTxt = nil;
    UIColor *fg = nil, *bg = nil;
    pill_style_for_entry(e, &pTxt, &fg, &bg);
    pillLbl.text = [NSString stringWithFormat:NSSTR("  %@  "), pTxt];
    pillLbl.textColor = fg;
    pillLbl.backgroundColor = bg;
    return cell;
}

static void app_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    UISearchBar *sb = [app_state(self) objectForKey:NSSTR("searchBar")];
    [sb resignFirstResponder];

    NSArray *f = [app_state(self) objectForKey:NSSTR("filteredApps")];
    if (!f || indexPath.row < 0 || (NSUInteger)indexPath.row >= f.count) return;

    NSMutableDictionary *entry = [f objectAtIndex:(NSUInteger)indexPath.row];
    Class detCls = objc_lookUpClass("AntumbraAppDetailController");
    if (!detCls) return;
    id det = [[detCls alloc] init];
    [detail_state(det) setObject:entry forKey:NSSTR("entry")];
    root_present_sheet_vc(self, det, NO);
}

/* ============================================================================
 * 3. AntumbraDefaultModeController (PSViewController)
 * ============================================================================ */

static void defmode_dismiss_sheet(id self, SEL _cmd) {
    (void)_cmd;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

static void defmode_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    vc.title = NSSTR("Default Mode");
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:self
                             action:@selector(dismissSheet)];

    UITableView *tv = [[UITableView alloc] initWithFrame:vc.view.bounds style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.delegate = (id<UITableViewDelegate>)self;
    tv.dataSource = (id<UITableViewDataSource>)self;
    tv.estimatedRowHeight = 64.0;
    tv.rowHeight = UITableViewAutomaticDimension;
    [vc.view addSubview:tv];

    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [tv.topAnchor constraintEqualToAnchor:vc.view.topAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],
        nil]];

    objc_setAssociatedObject(self, &kDefaultModeStateKey, tv, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static NSInteger defmode_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView; (void)section;
    return 2;
}

static id defmode_title_header(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView; (void)section;
    return NSSTR("Default Stealth Mode");
}

static id defmode_title_footer(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView; (void)section;
    return NSSTR("Applies to all user apps without an explicit override or built-in rule.");
}

static id defmode_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)self; (void)_cmd;
    NSString *cid = NSSTR("AntumbraDefModeCell");
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
    }
    store_reload();
    cell.detailTextLabel.numberOfLines = 0;
    cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
    cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightSemibold];

    if (indexPath.row == 0) {
        cell.textLabel.text = NSSTR("Hardened (Auto)");
        cell.detailTextLabel.text = NSSTR("Full stealth engine (SVC, DSC slots, HW-BP, adapters). Auto-downgrades to Standard on 2 early startup crashes.");
        cell.imageView.image = render_badge_symbol("shield.lefthalf.filled", [UIColor systemIndigoColor]);
        cell.accessoryType = (!g_cfg.defaultStandard) ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
    } else {
        cell.textLabel.text = NSSTR("Standard (Safe)");
        cell.detailTextLabel.text = NSSTR("Hooks only without __TEXT patching, DSC slots, or HW-BP. Maximum stability.");
        cell.imageView.image = render_badge_symbol("shield", [UIColor systemBlueColor]);
        cell.accessoryType = g_cfg.defaultStandard ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
    }
    return cell;
}

static void defmode_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)self; (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    store_reload();
    g_cfg.defaultStandard = (indexPath.row == 1);
    store_save();
    [tableView reloadData];
    [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("AntumbraRulesDidChange") object:nil];
}

/* ============================================================================
 * 4. AntumbraRulesController (PSViewController)
 * ============================================================================ */

static NSMutableDictionary *rules_state(id self) {
    NSMutableDictionary *d = objc_getAssociatedObject(self, &kRulesStateKey);
    if (!d) {
        d = [NSMutableDictionary dictionary];
        objc_setAssociatedObject(self, &kRulesStateKey, d, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return d;
}

static NSArray<NSString *> *parse_rule_lines(NSString *text, BOOL skipGlobalDirectives) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    NSArray<NSString *> *lines = [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    for (NSString *raw in lines) {
        NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (line.length == 0 || [line hasPrefix:NSSTR("#")]) continue;
        if (skipGlobalDirectives) {
            if ([line isEqualToString:NSSTR("@disabled")] ||
                [line isEqualToString:NSSTR("@default:hardened")] ||
                [line isEqualToString:NSSTR("@default:standard")] ||
                [line hasPrefix:NSSTR("@reset_epoch:")]) {
                continue;
            }
        }
        [out addObject:line];
    }
    return out;
}

static void rules_reload_data(id self) {
    store_reload();
    NSMutableDictionary *st = rules_state(self);
    NSString *ovText = read_overrides_text();
    NSString *defText = read_defaults_text();
    [st setObject:parse_rule_lines(ovText, YES) forKey:NSSTR("userLines")];
    [st setObject:parse_rule_lines(defText, NO) forKey:NSSTR("defLines")];
    [st setObject:[NSNumber numberWithBool:NO] forKey:NSSTR("confirmClear")];
    UITableView *tv = [st objectForKey:NSSTR("tableView")];
    [tv reloadData];
}

static void rules_dismiss_sheet(id self, SEL _cmd) {
    (void)_cmd;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

static void rules_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, [UIViewController class] };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    vc.title = NSSTR("Rules & Overrides");
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:self
                             action:@selector(dismissSheet)];

    UITableView *tv = [[UITableView alloc] initWithFrame:vc.view.bounds style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.delegate = (id<UITableViewDelegate>)self;
    tv.dataSource = (id<UITableViewDataSource>)self;
    tv.estimatedRowHeight = 46.0;
    tv.rowHeight = UITableViewAutomaticDimension;
    [vc.view addSubview:tv];

    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [tv.topAnchor constraintEqualToAnchor:vc.view.topAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],
        nil]];

    [rules_state(self) setObject:tv forKey:NSSTR("tableView")];
    rules_reload_data(self);
}

static void rules_clear_confirm_timeout(id self, SEL _cmd) {
    (void)_cmd;
    NSMutableDictionary *st = rules_state(self);
    [st setObject:[NSNumber numberWithBool:NO] forKey:NSSTR("confirmClear")];
    UITableView *tv = [st objectForKey:NSSTR("tableView")];
    [tv reloadData];
}

static NSInteger rules_num_sections(id self, SEL _cmd, id tableView) {
    (void)self; (void)_cmd; (void)tableView;
    return 3;
}

static NSInteger rules_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView;
    NSMutableDictionary *st = rules_state(self);
    if (section == 0) {
        NSArray *u = [st objectForKey:NSSTR("userLines")];
        return u.count > 0 ? (NSInteger)u.count : 1;
    }
    if (section == 1) {
        NSArray *d = [st objectForKey:NSSTR("defLines")];
        return d.count > 0 ? (NSInteger)d.count : 1;
    }
    return 2;
}

static id rules_title_header(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView;
    if (section == 0) return NSSTR("User App Overrides");
    if (section == 1) return NSSTR("Built-in System Rules");
    return NSSTR("Actions");
}

static id rules_title_footer(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView;
    if (section == 0) return NSSTR("Saved in me.fedorovskyi.antumbra.targets.txt");
    if (section == 1) return NSSTR("Read-only baseline rules from /var/jb/basebin/corenext_targets.txt");
    return nil;
}

static id rules_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    NSString *cid = NSSTR("AntumbraRulesCell");
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:cid];
    }
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.font = [UIFont monospacedSystemFontOfSize:13.0 weight:UIFontWeightRegular];
    cell.textLabel.textColor = [UIColor labelColor];
    cell.textLabel.numberOfLines = 0;

    NSMutableDictionary *st = rules_state(self);
    if (indexPath.section == 0) {
        NSArray *u = [st objectForKey:NSSTR("userLines")];
        if (!u || u.count == 0) {
            cell.textLabel.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightRegular];
            cell.textLabel.textColor = [UIColor secondaryLabelColor];
            cell.textLabel.text = NSSTR("No user per-app overrides");
        } else if (indexPath.row >= 0 && (NSUInteger)indexPath.row < u.count) {
            cell.textLabel.text = [u objectAtIndex:(NSUInteger)indexPath.row];
        }
        return cell;
    }

    if (indexPath.section == 1) {
        NSArray *d = [st objectForKey:NSSTR("defLines")];
        if (!d || d.count == 0) {
            cell.textLabel.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightRegular];
            cell.textLabel.textColor = [UIColor secondaryLabelColor];
            cell.textLabel.text = NSSTR("corenext_targets.txt not found");
        } else if (indexPath.row >= 0 && (NSUInteger)indexPath.row < d.count) {
            cell.textLabel.text = [d objectAtIndex:(NSUInteger)indexPath.row];
        }
        return cell;
    }

    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    cell.textLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
    if (indexPath.row == 0) {
        cell.textLabel.text = NSSTR("Copy Combined Rules to Clipboard");
        cell.textLabel.textColor = [UIColor systemBlueColor];
    } else {
        BOOL confirm = [[st objectForKey:NSSTR("confirmClear")] boolValue];
        cell.textLabel.text = confirm ? NSSTR("Tap Again to Confirm Clear Overrides")
                                      : NSSTR("Clear All User App Overrides");
        cell.textLabel.textColor = [UIColor systemRedColor];
    }
    return cell;
}

static void rules_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section != 2) return;

    NSMutableDictionary *st = rules_state(self);
    if (indexPath.row == 0) {
        NSString *combined = [NSString stringWithFormat:NSSTR("-- Built-in --\n%@\n-- User --\n%@"),
                                                        read_defaults_text(),
                                                        read_overrides_text()];
        [UIPasteboard generalPasteboard].string = combined;
        show_simple_alert(self, NSSTR("Copied"), NSSTR("Built-in and user rules copied to clipboard."));
        return;
    }

    BOOL confirm = [[st objectForKey:NSSTR("confirmClear")] boolValue];
    if (!confirm) {
        [st setObject:[NSNumber numberWithBool:YES] forKey:NSSTR("confirmClear")];
        [tableView reloadData];
        [NSObject cancelPreviousPerformRequestsWithTarget:self
                                                 selector:@selector(clearConfirmTimeout)
                                                   object:nil];
        [self performSelector:@selector(clearConfirmTimeout) withObject:nil afterDelay:4.0];
    } else {
        [NSObject cancelPreviousPerformRequestsWithTarget:self
                                                 selector:@selector(clearConfirmTimeout)
                                                   object:nil];
        store_reload();
        [g_app_rules removeAllObjects];
        [g_app_inject_modes removeAllObjects];
        [g_app_inject_tweaks removeAllObjects];
        [g_custom_lines removeAllObjects];
        store_save();
        rules_reload_data(self);
        [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("AntumbraRulesDidChange") object:nil];
        show_simple_alert(self, NSSTR("Antumbra"), NSSTR("All user per-app overrides cleared."));
    }
}

/* ============================================================================
 * 5. AntumbraRootListController (PSListController + Hero Banner)
 * ============================================================================ */

static NSBundle *antumbra_prefs_bundle(void) {
    NSBundle *b = [NSBundle bundleWithIdentifier:NSSTR("me.fedorovskyi.antumbra.prefs")];
    if (b) return b;
    store_ensure_init();
    NSString *p = [g_jb_root stringByAppendingPathComponent:NSSTR("Library/PreferenceBundles/AntumbraPrefs.bundle")];
    return [NSBundle bundleWithPath:p];
}

static NSString *root_bundle_version(void) {
    NSBundle *b = antumbra_prefs_bundle();
    NSString *v = [b objectForInfoDictionaryKey:NSSTR("CFBundleShortVersionString")];
    return (v && v.length > 0) ? v : NSSTR("5.1.25");
}

static UIView *root_build_or_update_hero(id self) {
    store_reload();
    NSMutableDictionary *heroRefs = objc_getAssociatedObject(self, &kRootHeroKey);
    UIView *container = [heroRefs objectForKey:NSSTR("container")];
    if (!container) {
        container = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, 375.0, 124.0)];
        container.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        container.backgroundColor = [UIColor clearColor];

        UIView *card = [[UIView alloc] init];
        card.translatesAutoresizingMaskIntoConstraints = NO;
        card.backgroundColor = [UIColor secondarySystemGroupedBackgroundColor];
        card.layer.cornerRadius = 16.0;
        card.layer.cornerCurve = kCACornerCurveContinuous;
        [container addSubview:card];

        UIImageView *iv = [[UIImageView alloc] init];
        iv.translatesAutoresizingMaskIntoConstraints = NO;
        iv.contentMode = UIViewContentModeScaleAspectFill;
        iv.layer.cornerRadius = 13.0;
        iv.layer.cornerCurve = kCACornerCurveContinuous;
        iv.layer.masksToBounds = YES;
        iv.layer.borderWidth = 0.5;
        iv.layer.borderColor = [[UIColor separatorColor] CGColor];
        NSBundle *bndl = antumbra_prefs_bundle();
        NSString *iconPath = [[bndl bundlePath] stringByAppendingPathComponent:NSSTR("icon@3x.png")];
        if (![[NSFileManager defaultManager] fileExistsAtPath:iconPath]) {
            iconPath = [bndl pathForResource:NSSTR("icon") ofType:NSSTR("png")];
        }
        if (iconPath) {
            iv.image = [UIImage imageWithContentsOfFile:iconPath];
        }
        [card addSubview:iv];

        UILabel *titleLbl = [[UILabel alloc] init];
        titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
        titleLbl.text = NSSTR("Antumbra");
        titleLbl.font = [UIFont systemFontOfSize:21.0 weight:UIFontWeightBold];
        titleLbl.textColor = [UIColor labelColor];
        [card addSubview:titleLbl];

        UILabel *verLbl = [[UILabel alloc] init];
        verLbl.translatesAutoresizingMaskIntoConstraints = NO;
        verLbl.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
        verLbl.textColor = [UIColor systemIndigoColor];
        verLbl.backgroundColor = [[UIColor systemIndigoColor] colorWithAlphaComponent:0.15];
        verLbl.layer.cornerRadius = 6.0;
        verLbl.layer.cornerCurve = kCACornerCurveContinuous;
        verLbl.layer.masksToBounds = YES;
        verLbl.text = [NSString stringWithFormat:NSSTR("  v%@  "), root_bundle_version()];
        [card addSubview:verLbl];

        UIView *dot = [[UIView alloc] init];
        dot.translatesAutoresizingMaskIntoConstraints = NO;
        dot.layer.cornerRadius = 4.0;
        [card addSubview:dot];

        UILabel *statusLbl = [[UILabel alloc] init];
        statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
        statusLbl.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightSemibold];
        statusLbl.lineBreakMode = NSLineBreakByTruncatingTail;
        [card addSubview:statusLbl];

        UILabel *summaryLbl = [[UILabel alloc] init];
        summaryLbl.translatesAutoresizingMaskIntoConstraints = NO;
        summaryLbl.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightRegular];
        summaryLbl.textColor = [UIColor secondaryLabelColor];
        summaryLbl.lineBreakMode = NSLineBreakByTruncatingTail;
        summaryLbl.adjustsFontSizeToFitWidth = YES;
        summaryLbl.minimumScaleFactor = 0.85;
        [card addSubview:summaryLbl];

        [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
            [card.topAnchor constraintEqualToAnchor:container.topAnchor constant:12.0],
            [card.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:16.0],
            [card.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-16.0],
            [card.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-4.0],

            [iv.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16.0],
            [iv.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
            [iv.widthAnchor constraintEqualToConstant:56.0],
            [iv.heightAnchor constraintEqualToConstant:56.0],

            [titleLbl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:14.0],
            [titleLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:16.0],

            [verLbl.leadingAnchor constraintEqualToAnchor:titleLbl.trailingAnchor constant:8.0],
            [verLbl.centerYAnchor constraintEqualToAnchor:titleLbl.centerYAnchor],
            [verLbl.heightAnchor constraintEqualToConstant:20.0],

            [dot.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:14.0],
            [dot.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:9.0],
            [dot.widthAnchor constraintEqualToConstant:8.0],
            [dot.heightAnchor constraintEqualToConstant:8.0],

            [statusLbl.leadingAnchor constraintEqualToAnchor:dot.trailingAnchor constant:6.0],
            [statusLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],
            [statusLbl.centerYAnchor constraintEqualToAnchor:dot.centerYAnchor],

            [summaryLbl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:14.0],
            [summaryLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],
            [summaryLbl.topAnchor constraintEqualToAnchor:dot.bottomAnchor constant:8.0],
            nil]];

        heroRefs = [NSMutableDictionary dictionary];
        [heroRefs setObject:container forKey:NSSTR("container")];
        [heroRefs setObject:dot forKey:NSSTR("dot")];
        [heroRefs setObject:statusLbl forKey:NSSTR("statusLbl")];
        [heroRefs setObject:summaryLbl forKey:NSSTR("summaryLbl")];
        objc_setAssociatedObject(self, &kRootHeroKey, heroRefs, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *corePath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/CoreNext.dylib")];
    NSString *safePath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/.safe_mode")];
    BOOL hasCore = [fm fileExistsAtPath:corePath];
    BOOL safeMode = [fm fileExistsAtPath:safePath];

    UIView *dot = [heroRefs objectForKey:NSSTR("dot")];
    UILabel *statusLbl = [heroRefs objectForKey:NSSTR("statusLbl")];
    UILabel *summaryLbl = [heroRefs objectForKey:NSSTR("summaryLbl")];

    if (safeMode) {
        dot.backgroundColor = [UIColor systemRedColor];
        statusLbl.textColor = [UIColor systemRedColor];
        statusLbl.text = NSSTR("Jailbreak Safe Mode Active");
    } else if (!hasCore) {
        dot.backgroundColor = [UIColor systemRedColor];
        statusLbl.textColor = [UIColor systemRedColor];
        statusLbl.text = NSSTR("CoreNext.dylib Missing");
    } else if (!g_cfg.globalEnabled) {
        dot.backgroundColor = [UIColor systemOrangeColor];
        statusLbl.textColor = [UIColor systemOrangeColor];
        statusLbl.text = NSSTR("Bypass Paused");
    } else {
        dot.backgroundColor = [UIColor systemGreenColor];
        statusLbl.textColor = [UIColor systemGreenColor];
        statusLbl.text = NSSTR("CoreNext Active · Stealth Ready");
    }

    NSUInteger overrideCnt = g_app_rules.count;
    NSArray *defLines = parse_rule_lines(read_defaults_text(), NO);
    NSString *modeWord = g_cfg.defaultStandard ? NSSTR("Standard") : NSSTR("Hardened");
    if (g_known_apps_count >= 0) {
        summaryLbl.text = [NSString stringWithFormat:NSSTR("Default: %@ · %lu rules · %lu custom · %ld apps"),
                                                     modeWord,
                                                     (unsigned long)defLines.count,
                                                     (unsigned long)overrideCnt,
                                                     (long)g_known_apps_count];
    } else {
        summaryLbl.text = [NSString stringWithFormat:NSSTR("Default: %@ · %lu rules · %lu custom"),
                                                     modeWord,
                                                     (unsigned long)defLines.count,
                                                     (unsigned long)overrideCnt];
    }

    return container;
}

static id root_specifiers(id self, SEL _cmd) {
    (void)_cmd;
    NSArray *cached = objc_getAssociatedObject(self, &kRootSpecsKey);
    if (cached) return cached;

    store_reload();
    Class psSpec = objc_lookUpClass("PSSpecifier");
    if (!psSpec) return [NSArray array];

    NSMutableArray *specs = [NSMutableArray array];

    /* Group 1: Protection */
    id protGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Protection"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        protGrp, @selector(setProperty:forKey:),
        NSSTR("Hardened auto-falls back to Standard on 2 startup crashes. Standard avoids __TEXT and HW-BP hooks."),
        NSSTR("footerText"));
    [specs addObject:protGrp];

    id enabled = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Enable Antumbra Bypass"), self,
        @selector(setGlobalEnabled:specifier:), @selector(readGlobalEnabled:),
        Nil, 6 /* PSSwitchCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        enabled, @selector(setProperty:forKey:),
        render_badge_symbol("shield.lefthalf.filled", [UIColor systemGreenColor]),
        NSSTR("iconImage"));
    [specs addObject:enabled];

    id defLink = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Default Stealth Mode"), self, NULL, @selector(readDefaultModeLabel:),
        Nil, 2 /* PSLinkListCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        defLink, @selector(setProperty:forKey:),
        NSSTR("AntumbraDefaultModeController"), NSSTR("antumbraRoute"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        defLink, @selector(setProperty:forKey:),
        render_badge_symbol("slider.horizontal.3", [UIColor systemBlueColor]),
        NSSTR("iconImage"));
    [specs addObject:defLink];

    /* Group 2: Applications & Rules */
    id appsGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Applications & Rules"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        appsGrp, @selector(setProperty:forKey:),
        NSSTR("Configure per-app Stealth modes, inspect built-in rules, or clear Crash-Loop Guard blocks."),
        NSSTR("footerText"));
    [specs addObject:appsGrp];

    id appsLink = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Applications"), self, NULL, @selector(readAppsSummary:),
        Nil, 2 /* PSLinkListCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        appsLink, @selector(setProperty:forKey:),
        NSSTR("AntumbraAppListController"), NSSTR("antumbraRoute"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        appsLink, @selector(setProperty:forKey:),
        render_badge_symbol("square.grid.2x2.fill", [UIColor systemIndigoColor]),
        NSSTR("iconImage"));
    [specs addObject:appsLink];

    id rulesLink = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Rules & Overrides"), self, NULL, @selector(readRulesSummary:),
        Nil, 2 /* PSLinkListCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        rulesLink, @selector(setProperty:forKey:),
        NSSTR("AntumbraRulesController"), NSSTR("antumbraRoute"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        rulesLink, @selector(setProperty:forKey:),
        render_badge_symbol("list.bullet.rectangle.fill", [UIColor systemPurpleColor]),
        NSSTR("iconImage"));
    [specs addObject:rulesLink];

    /* Group 3: System Status */
    id sysGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("System Status"));
    [specs addObject:sysGrp];

    id coreStat = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("CoreNext Engine"), self, NULL, @selector(readCoreStatus:),
        Nil, 4 /* PSTitleValueCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        coreStat, @selector(setProperty:forKey:),
        render_badge_symbol("cpu.fill", [UIColor systemTealColor]),
        NSSTR("iconImage"));
    [specs addObject:coreStat];

    id latedStat = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Late-Inject Daemon"), self, NULL, @selector(readLatedStatus:),
        Nil, 4 /* PSTitleValueCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        latedStat, @selector(setProperty:forKey:),
        render_badge_symbol("bolt.fill", [UIColor systemOrangeColor]),
        NSSTR("iconImage"));
    [specs addObject:latedStat];

    /* Group 4: Diagnostics & Recovery */
    id diagGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Diagnostics & Recovery"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        diagGrp, @selector(setProperty:forKey:),
        NSSTR("Diagnostic logging creates trace files in /tmp/corenext_diag_*.log."),
        NSSTR("footerText"));
    [specs addObject:diagGrp];

    id diagSw = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Diagnostic Logging"), self,
        @selector(setDiagEnabled:specifier:), @selector(readDiagEnabled:),
        Nil, 6 /* PSSwitchCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        diagSw, @selector(setProperty:forKey:),
        render_badge_symbol("doc.text.magnifyingglass", [UIColor systemGreenColor]),
        NSSTR("iconImage"));
    [specs addObject:diagSw];

    id expBtn = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Export Diagnostic Report"), self, NULL, NULL, Nil, 13 /* PSButtonCell */, Nil);
    ((void (*)(id, SEL, SEL))objc_msgSend)(expBtn, @selector(setButtonAction:), @selector(exportDiagReport));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        expBtn, @selector(setProperty:forKey:),
        render_badge_symbol("square.and.arrow.up", [UIColor systemBlueColor]),
        NSSTR("iconImage"));
    [specs addObject:expBtn];

    BOOL confirmReset = [objc_getAssociatedObject(self, &kRootConfirmResetKey) boolValue];
    id resetBtn = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        confirmReset ? NSSTR("Tap Again to Confirm Reset Guards") : NSSTR("Reset All Crash-Loop Guards"),
        self, NULL, NULL, Nil, 13 /* PSButtonCell */, Nil);
    ((void (*)(id, SEL, SEL))objc_msgSend)(resetBtn, @selector(setButtonAction:), @selector(resetAllGuards));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        resetBtn, @selector(setProperty:forKey:),
        render_badge_symbol("arrow.counterclockwise", [UIColor systemRedColor]),
        NSSTR("iconImage"));
    [specs addObject:resetBtn];

    objc_setAssociatedObject(self, &kRootSpecsKey, specs, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if ([self respondsToSelector:@selector(setSpecifiers:)]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setSpecifiers:), specs);
    }
    return specs;
}

static void root_reload_specifiers(id self, SEL _cmd) {
    objc_setAssociatedObject(self, &kRootSpecsKey, nil, OBJC_ASSOCIATION_ASSIGN);
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);
}

static void root_refresh_dynamic_ui(id self) {
    if (!((UIViewController *)self).isViewLoaded) return;
    if ([self respondsToSelector:@selector(table)]) {
        UITableView *tbl = ((id (*)(id, SEL))objc_msgSend)(self, @selector(table));
        if ([tbl isKindOfClass:[UITableView class]]) {
            tbl.tableHeaderView = root_build_or_update_hero(self);
        }
    }
    NSArray *specs = objc_getAssociatedObject(self, &kRootSpecsKey);
    if (specs && [self respondsToSelector:@selector(reloadSpecifier:animated:)]) {
        for (id sp in specs) {
            if ([sp respondsToSelector:@selector(propertyForKey:)] &&
                ((id (*)(id, SEL, id))objc_msgSend)(sp, @selector(propertyForKey:), NSSTR("antumbraRoute"))) {
                ((void (*)(id, SEL, id, BOOL))objc_msgSend)(self, @selector(reloadSpecifier:animated:), sp, NO);
            }
        }
    }
}

static void root_on_rules_changed(id self, SEL _cmd, id note) {
    (void)_cmd; (void)note;
    root_refresh_dynamic_ui(self);
}

static void root_view_did_load(id self, SEL _cmd) {
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    root_refresh_dynamic_ui(self);
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onRulesChanged:)
                                                 name:NSSTR("AntumbraRulesDidChange")
                                               object:nil];
}

static void root_view_will_appear(id self, SEL _cmd, BOOL animated) {
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);

    root_refresh_dynamic_ui(self);
}

static void root_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    if ([self respondsToSelector:@selector(specifierAtIndexPath:)]) {
        id spec = ((id (*)(id, SEL, id))objc_msgSend)(self, @selector(specifierAtIndexPath:), indexPath);
        NSString *route = (spec && [spec respondsToSelector:@selector(propertyForKey:)])
                              ? ((id (*)(id, SEL, id))objc_msgSend)(spec, @selector(propertyForKey:), NSSTR("antumbraRoute"))
                              : nil;
        if (route.length > 0) {
            [tableView deselectRowAtIndexPath:indexPath animated:YES];
            Class dstCls = objc_lookUpClass(route.UTF8String);
            if (dstCls) {
                id dst = [[dstCls alloc] init];
                BOOL allowMed = [route isEqualToString:NSSTR("AntumbraDefaultModeController")];
                root_present_sheet_vc(self, dst, allowMed);
            }
            return;
        }
    }
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL, id, id))objc_msgSendSuper)(&sup, _cmd, tableView, indexPath);
}

static id root_read_global(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    return [NSNumber numberWithBool:g_cfg.globalEnabled];
}

static void root_set_global(id self, SEL _cmd, id value, id spec) {
    (void)_cmd; (void)spec;
    store_ensure_init();
    g_cfg.globalEnabled = [value boolValue];
    store_save();
    root_build_or_update_hero(self);
}

static id root_read_default_label(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    return g_cfg.defaultStandard ? NSSTR("Standard") : NSSTR("Hardened");
}

static id root_read_apps_summary(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    if (g_known_apps_count >= 0) {
        return [NSString stringWithFormat:NSSTR("%ld apps"), (long)g_known_apps_count];
    }
    return NSSTR("Configure");
}

static id root_read_rules_summary(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    return [NSString stringWithFormat:NSSTR("%lu custom"), (unsigned long)g_app_rules.count];
}

static id root_read_core_status(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    NSString *corePath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/CoreNext.dylib")];
    return [[NSFileManager defaultManager] fileExistsAtPath:corePath] ? NSSTR("Active") : NSSTR("Missing");
}

static id root_read_lated_status(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    NSString *binPath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/antumbra-lated")];
    if (![[NSFileManager defaultManager] fileExistsAtPath:binPath]) {
        return NSSTR("Missing");
    }
    pid_t pid = find_process_pid("antumbra-lated");
    if (pid > 0) {
        return [NSString stringWithFormat:NSSTR("Running (%d)"), (int)pid];
    }
    NSString *plistPath = [g_jb_root stringByAppendingPathComponent:NSSTR("Library/LaunchDaemons/com.antumbra.lated.plist")];
    return [[NSFileManager defaultManager] fileExistsAtPath:plistPath] ? NSSTR("Configured") : NSSTR("Not Loaded");
}

static id root_read_diag(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    BOOL on = [[NSFileManager defaultManager] fileExistsAtPath:NSSTR("/tmp/corenext_diag.enable")];
    return [NSNumber numberWithBool:on];
}

static void root_set_diag(id self, SEL _cmd, id value, id spec) {
    (void)self; (void)_cmd; (void)spec;
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([value boolValue]) {
        [NSSTR("1\n") writeToFile:NSSTR("/tmp/corenext_diag.enable")
                       atomically:YES
                         encoding:NSUTF8StringEncoding
                            error:nil];
    } else {
        [fm removeItemAtPath:NSSTR("/tmp/corenext_diag.enable") error:nil];
    }
}

static void root_reset_confirm_timeout(id self, SEL _cmd) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kRootConfirmResetKey, [NSNumber numberWithBool:NO], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if ([self respondsToSelector:@selector(reloadSpecifiers)]) {
        ((void (*)(id, SEL))objc_msgSend)(self, @selector(reloadSpecifiers));
    }
}

static void root_reset_all(id self, SEL _cmd) {
    (void)_cmd;
    BOOL confirmed = [objc_getAssociatedObject(self, &kRootConfirmResetKey) boolValue];
    if (!confirmed) {
        objc_setAssociatedObject(self, &kRootConfirmResetKey, [NSNumber numberWithBool:YES], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if ([self respondsToSelector:@selector(reloadSpecifiers)]) {
            ((void (*)(id, SEL))objc_msgSend)(self, @selector(reloadSpecifiers));
        }
        [NSObject cancelPreviousPerformRequestsWithTarget:self
                                                 selector:@selector(resetConfirmTimeout)
                                                   object:nil];
        [self performSelector:@selector(resetConfirmTimeout) withObject:nil afterDelay:4.0];
        return;
    }

    [NSObject cancelPreviousPerformRequestsWithTarget:self
                                             selector:@selector(resetConfirmTimeout)
                                               object:nil];
    objc_setAssociatedObject(self, &kRootConfirmResetKey, [NSNumber numberWithBool:NO], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    store_reset_all_guards(nil);
    if ([self respondsToSelector:@selector(reloadSpecifiers)]) {
        ((void (*)(id, SEL))objc_msgSend)(self, @selector(reloadSpecifiers));
    }
    show_simple_alert(self, NSSTR("Antumbra"), NSSTR("Crash-Loop Guard state reset for all applications."));
}

static void root_export_diag(id self, SEL _cmd) {
    (void)_cmd;
    NSArray<NSMutableDictionary *> *apps = store_load_installed_apps();
    g_known_apps_count = (NSInteger)apps.count;
    NSString *report = store_build_diag_report(apps);
    [UIPasteboard generalPasteboard].string = report;
    UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:[NSArray arrayWithObject:report]
                                                                     applicationActivities:nil];
    UIPopoverPresentationController *pop = av.popoverPresentationController;
    if (pop) {
        UIView *v = ((UIViewController *)self).view;
        CGRect r = v.bounds;
        pop.sourceView = v;
        pop.sourceRect = CGRectMake(r.origin.x + r.size.width * 0.5,
                                    r.origin.y + r.size.height * 0.5, 1, 1);
    }
    [(UIViewController *)self presentViewController:av animated:YES completion:nil];
}

/* ============================================================================
 * Runtime Class Registration (Constructor)
 * ============================================================================ */

__attribute__((constructor))
static void antumbra_prefs_register_classes(void) {
    Class uiVC = [UIViewController class];
    Class psList = objc_lookUpClass("PSListController");

    if (uiVC && !objc_lookUpClass("AntumbraAppTweaksController")) {
        Class twCls = objc_allocateClassPair(uiVC, "AntumbraAppTweaksController", 0);
        if (twCls) {
            class_addMethod(twCls, @selector(viewDidLoad), (IMP)tweaks_view_did_load, "v@:");
            class_addMethod(twCls, @selector(dismissSheet), (IMP)tweaks_dismiss_sheet, "v@:");
            class_addMethod(twCls, @selector(clearTweaks), (IMP)tweaks_clear_all, "v@:");
            class_addMethod(twCls, @selector(numberOfSectionsInTableView:), (IMP)tweaks_num_sections, "q@:@");
            class_addMethod(twCls, @selector(tableView:numberOfRowsInSection:), (IMP)tweaks_num_rows, "q@:@q");
            class_addMethod(twCls, @selector(tableView:titleForHeaderInSection:), (IMP)tweaks_title_header, "@@:@q");
            class_addMethod(twCls, @selector(tableView:titleForFooterInSection:), (IMP)tweaks_title_footer, "@@:@q");
            class_addMethod(twCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)tweaks_cell_for_row, "@@:@@");
            class_addMethod(twCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)tweaks_did_select_row, "v@:@@");
            objc_registerClassPair(twCls);
        }
    }

    if (uiVC && !objc_lookUpClass("AntumbraAppDetailController")) {
        Class detCls = objc_allocateClassPair(uiVC, "AntumbraAppDetailController", 0);
        if (detCls) {
            class_addMethod(detCls, @selector(viewDidLoad), (IMP)detail_view_did_load, "v@:");
            class_addMethod(detCls, @selector(viewWillAppear:), (IMP)detail_view_will_appear, "v@:B");
            class_addMethod(detCls, @selector(onRulesChanged:), (IMP)detail_on_rules_changed, "v@:@");
            class_addMethod(detCls, @selector(dismissDetail), (IMP)detail_dismiss, "v@:");
            class_addMethod(detCls, @selector(numberOfSectionsInTableView:), (IMP)detail_num_sections, "q@:@");
            class_addMethod(detCls, @selector(tableView:numberOfRowsInSection:), (IMP)detail_num_rows, "q@:@q");
            class_addMethod(detCls, @selector(tableView:titleForHeaderInSection:), (IMP)detail_title_header, "@@:@q");
            class_addMethod(detCls, @selector(tableView:titleForFooterInSection:), (IMP)detail_title_footer, "@@:@q");
            class_addMethod(detCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)detail_cell_for_row, "@@:@@");
            class_addMethod(detCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)detail_did_select_row, "v@:@@");
            objc_registerClassPair(detCls);
        }
    }

    if (uiVC && !objc_lookUpClass("AntumbraAppListController")) {
        Class appCls = objc_allocateClassPair(uiVC, "AntumbraAppListController", 0);
        if (appCls) {
            class_addMethod(appCls, @selector(viewDidLoad), (IMP)app_view_did_load, "v@:");
            class_addMethod(appCls, @selector(dismissSheet), (IMP)app_dismiss_sheet, "v@:");
            class_addMethod(appCls, @selector(viewWillAppear:), (IMP)app_view_will_appear, "v@:B");
            class_addMethod(appCls, @selector(viewWillDisappear:), (IMP)app_view_will_disappear, "v@:B");
            class_addMethod(appCls, @selector(searchBar:textDidChange:), (IMP)app_search_text_changed, "v@:@@");
            class_addMethod(appCls, @selector(searchBarSearchButtonClicked:), (IMP)app_search_clicked, "v@:@");
            class_addMethod(appCls, @selector(filterSegmentChanged:), (IMP)app_filter_changed, "v@:@");
            class_addMethod(appCls, @selector(onRulesChanged:), (IMP)app_on_rules_changed, "v@:@");
            class_addMethod(appCls, @selector(refreshApps), (IMP)app_refresh_action, "v@:");
            class_addMethod(appCls, @selector(tableView:numberOfRowsInSection:), (IMP)app_num_rows, "q@:@q");
            class_addMethod(appCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)app_cell_for_row, "@@:@@");
            class_addMethod(appCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)app_did_select_row, "v@:@@");
            objc_registerClassPair(appCls);
        }
    }

    if (uiVC && !objc_lookUpClass("AntumbraDefaultModeController")) {
        Class dmCls = objc_allocateClassPair(uiVC, "AntumbraDefaultModeController", 0);
        if (dmCls) {
            class_addMethod(dmCls, @selector(viewDidLoad), (IMP)defmode_view_did_load, "v@:");
            class_addMethod(dmCls, @selector(dismissSheet), (IMP)defmode_dismiss_sheet, "v@:");
            class_addMethod(dmCls, @selector(tableView:numberOfRowsInSection:), (IMP)defmode_num_rows, "q@:@q");
            class_addMethod(dmCls, @selector(tableView:titleForHeaderInSection:), (IMP)defmode_title_header, "@@:@q");
            class_addMethod(dmCls, @selector(tableView:titleForFooterInSection:), (IMP)defmode_title_footer, "@@:@q");
            class_addMethod(dmCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)defmode_cell_for_row, "@@:@@");
            class_addMethod(dmCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)defmode_did_select_row, "v@:@@");
            objc_registerClassPair(dmCls);
        }
    }

    if (uiVC && !objc_lookUpClass("AntumbraRulesController")) {
        Class ruCls = objc_allocateClassPair(uiVC, "AntumbraRulesController", 0);
        if (ruCls) {
            class_addMethod(ruCls, @selector(viewDidLoad), (IMP)rules_view_did_load, "v@:");
            class_addMethod(ruCls, @selector(dismissSheet), (IMP)rules_dismiss_sheet, "v@:");
            class_addMethod(ruCls, @selector(clearConfirmTimeout), (IMP)rules_clear_confirm_timeout, "v@:");
            class_addMethod(ruCls, @selector(numberOfSectionsInTableView:), (IMP)rules_num_sections, "q@:@");
            class_addMethod(ruCls, @selector(tableView:numberOfRowsInSection:), (IMP)rules_num_rows, "q@:@q");
            class_addMethod(ruCls, @selector(tableView:titleForHeaderInSection:), (IMP)rules_title_header, "@@:@q");
            class_addMethod(ruCls, @selector(tableView:titleForFooterInSection:), (IMP)rules_title_footer, "@@:@q");
            class_addMethod(ruCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)rules_cell_for_row, "@@:@@");
            class_addMethod(ruCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)rules_did_select_row, "v@:@@");
            objc_registerClassPair(ruCls);
        }
    }

    if (psList && !objc_lookUpClass("AntumbraRootListController")) {
        Class rootCls = objc_allocateClassPair(psList, "AntumbraRootListController", 0);
        if (rootCls) {
            class_addMethod(rootCls, @selector(specifiers), (IMP)root_specifiers, "@@:");
            class_addMethod(rootCls, @selector(reloadSpecifiers), (IMP)root_reload_specifiers, "v@:");
            class_addMethod(rootCls, @selector(viewDidLoad), (IMP)root_view_did_load, "v@:");
            class_addMethod(rootCls, @selector(viewWillAppear:), (IMP)root_view_will_appear, "v@:B");
            class_addMethod(rootCls, @selector(onRulesChanged:), (IMP)root_on_rules_changed, "v@:@");
            class_addMethod(rootCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)root_did_select_row, "v@:@@");
            class_addMethod(rootCls, @selector(readGlobalEnabled:), (IMP)root_read_global, "@@:@");
            class_addMethod(rootCls, @selector(setGlobalEnabled:specifier:), (IMP)root_set_global, "v@:@@");
            class_addMethod(rootCls, @selector(readDefaultModeLabel:), (IMP)root_read_default_label, "@@:@");
            class_addMethod(rootCls, @selector(readAppsSummary:), (IMP)root_read_apps_summary, "@@:@");
            class_addMethod(rootCls, @selector(readRulesSummary:), (IMP)root_read_rules_summary, "@@:@");
            class_addMethod(rootCls, @selector(readCoreStatus:), (IMP)root_read_core_status, "@@:@");
            class_addMethod(rootCls, @selector(readLatedStatus:), (IMP)root_read_lated_status, "@@:@");
            class_addMethod(rootCls, @selector(readDiagEnabled:), (IMP)root_read_diag, "@@:@");
            class_addMethod(rootCls, @selector(setDiagEnabled:specifier:), (IMP)root_set_diag, "v@:@@");
            class_addMethod(rootCls, @selector(resetConfirmTimeout), (IMP)root_reset_confirm_timeout, "v@:");
            class_addMethod(rootCls, @selector(resetAllGuards), (IMP)root_reset_all, "v@:");
            class_addMethod(rootCls, @selector(exportDiagReport), (IMP)root_export_diag, "v@:");
            objc_registerClassPair(rootCls);
        }
    }
}
