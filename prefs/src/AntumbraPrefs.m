#import "AntumbraPrefs.h"

#include <objc/message.h>
#include <objc/runtime.h>
#include <sys/sysctl.h>
#include <time.h>

#include "../../corenext/src/policy/crash_guard.h"

/* Build NSStrings without __cfstring literals (safe on Procursus clang-16 arm64e). */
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

typedef struct {
    BOOL initialized;
    BOOL globalEnabled;
    BOOL defaultStandard;
    int64_t resetEpoch;
} antumbra_store_cfg_t;

static antumbra_store_cfg_t g_cfg;
static NSString *g_jb_root = nil;
static NSString *g_ov_path = nil;
static NSMutableDictionary<NSString *, NSNumber *> *g_app_rules = nil;
static NSMutableArray<NSString *> *g_custom_lines = nil;

static const char kRootSpecsKey;
static const char kAppStateKey;
static const char kDetailStateKey;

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
    g_app_rules = [NSMutableDictionary dictionary];
    g_custom_lines = [NSMutableArray array];
}

static void store_reload(void) {
    store_ensure_init();
    g_cfg.globalEnabled = YES;
    g_cfg.defaultStandard = NO;
    g_cfg.resetEpoch = 0;
    [g_app_rules removeAllObjects];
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
        } else {
            [g_custom_lines addObject:line];
        }
    }
}

static BOOL store_save(void) {
    store_ensure_init();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dir = [g_ov_path stringByDeletingLastPathComponent];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];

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

    for (NSString *custom in g_custom_lines) {
        [out appendFormat:NSSTR("%@\n"), custom];
    }

    return [out writeToFile:g_ov_path
                 atomically:YES
                   encoding:NSUTF8StringEncoding
                      error:nil];
}

static NSInteger compare_app_entries(id a, id b, void *ctx) {
    (void)ctx;
    return [[a objectForKey:NSSTR("displayName")] localizedCaseInsensitiveCompare:[b objectForKey:NSSTR("displayName")]];
}

static NSArray<NSMutableDictionary *> *store_load_installed_apps(void) {
    store_reload();
    Class wsCls = objc_lookUpClass("LSApplicationWorkspace");
    if (!wsCls) return [NSArray array];
    id ws = ((id (*)(id, SEL))objc_msgSend)(wsCls, @selector(defaultWorkspace));
    if (!ws) return [NSArray array];

    NSArray *rawApps = ((id (*)(id, SEL))objc_msgSend)(ws, @selector(allInstalledApplications));
    NSMutableArray<NSMutableDictionary *> *list = [NSMutableArray array];

    for (id proxy in rawApps) {
        NSString *appType = [proxy respondsToSelector:@selector(applicationType)]
                                ? ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(applicationType))
                                : nil;
        if (appType && ![appType isEqualToString:NSSTR("User")]) continue;

        NSString *bid = ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(applicationIdentifier));
        NSURL *burl = ((id (*)(id, SEL))objc_msgSend)(proxy, @selector(bundleURL));
        if (!bid || bid.length == 0 || !burl.path || burl.path.length == 0) continue;

        NSString *bundleName = burl.lastPathComponent;
        if (!bundleName || ![bundleName hasSuffix:NSSTR(".app")]) continue;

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
        if (durl.path) {
            [entry setObject:durl.path forKey:NSSTR("dataContainer")];
        }

        NSNumber *saved = [g_app_rules objectForKey:pat];
        AntumbraAppRuleChoice rc = saved ? (AntumbraAppRuleChoice)[saved integerValue] : AntumbraAppRuleInherit;
        [entry setObject:[NSNumber numberWithInteger:rc] forKey:NSSTR("ruleChoice")];

        if (durl.path.length > 0) {
            char gpath[1024];
            if (core_guard_build_path(durl.path.UTF8String, gpath, sizeof(gpath))) {
                core_guard_state_t st;
                if (core_guard_load_file(gpath, &st)) {
                    [entry setObject:[NSNumber numberWithBool:YES] forKey:NSSTR("hasGuard")];
                    [entry setObject:[NSNumber numberWithInteger:(NSInteger)st.tier] forKey:NSSTR("tier")];
                    [entry setObject:[NSNumber numberWithUnsignedInt:st.strikes] forKey:NSSTR("strikes")];
                    [entry setObject:[NSNumber numberWithBool:(st.blocked != 0)] forKey:NSSTR("blocked")];
                    [entry setObject:[NSNumber numberWithBool:(st.healthy != 0)] forKey:NSSTR("healthy")];
                    [entry setObject:NSSTR(st.reason) forKey:NSSTR("reason")];
                }
            }
        }
        [list addObject:entry];
    }

    [list sortUsingFunction:compare_app_entries context:NULL];
    return list;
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

static void store_reset_all_guards(void) {
    NSArray<NSMutableDictionary *> *apps = store_load_installed_apps();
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
    NSString *defPath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/corenext_targets.txt")];
    NSDictionary *coreAttr = [fm attributesOfItemAtPath:corePath error:nil];
    NSDictionary *shimAttr = [fm attributesOfItemAtPath:shimPath error:nil];
    [rep appendFormat:NSSTR("CoreNext.dylib: %@ (%@ bytes)\n"),
                      [fm fileExistsAtPath:corePath] ? NSSTR("present") : NSSTR("MISSING"),
                      [coreAttr objectForKey:NSFileSize] ?: [NSNumber numberWithInt:0]];
    [rep appendFormat:NSSTR("systemhook.dylib: %@ (%@ bytes) | orig=%@\n"),
                      [fm fileExistsAtPath:shimPath] ? NSSTR("present") : NSSTR("MISSING"),
                      [shimAttr objectForKey:NSFileSize] ?: [NSNumber numberWithInt:0],
                      [fm fileExistsAtPath:origPath] ? NSSTR("yes") : NSSTR("no")];
    [rep appendFormat:NSSTR("Default targets: %@\n"),
                      [fm fileExistsAtPath:defPath] ? NSSTR("present") : NSSTR("MISSING")];

    NSString *ovText = [NSString stringWithContentsOfFile:g_ov_path encoding:NSUTF8StringEncoding error:nil];
    [rep appendFormat:NSSTR("\n-- User Overrides (%@) --\n%@\n"),
                      g_ov_path,
                      ovText ?: NSSTR("(none)")];

    [rep appendString:NSSTR("-- Guard / Downgraded / Blocked Apps --\n")];
    int interesting = 0;
    for (NSDictionary *e in apps) {
        BOOL hasGuard = [[e objectForKey:NSSTR("hasGuard")] boolValue];
        AntumbraAppRuleChoice rc = (AntumbraAppRuleChoice)[[e objectForKey:NSSTR("ruleChoice")] integerValue];
        if (!hasGuard && rc == AntumbraAppRuleInherit) continue;
        if (hasGuard) {
            core_guard_tier_t tier = (core_guard_tier_t)[[e objectForKey:NSSTR("tier")] integerValue];
            unsigned strikes = [[e objectForKey:NSSTR("strikes")] unsignedIntValue];
            BOOL blocked = [[e objectForKey:NSSTR("blocked")] boolValue];
            BOOL healthy = [[e objectForKey:NSSTR("healthy")] boolValue];
            NSString *reason = [e objectForKey:NSSTR("reason")];
            BOOL flagged = blocked || strikes > 0 || tier != CORE_GUARD_TIER_HARDENED || rc != AntumbraAppRuleInherit;
            if (!flagged) continue;
            interesting++;
            [rep appendFormat:NSSTR("%@ (%@) rule=%ld tier=%s strikes=%u blocked=%d healthy=%d reason=%@\n"),
                              [e objectForKey:NSSTR("displayName")],
                              [e objectForKey:NSSTR("bundleId")],
                              (long)rc, core_guard_tier_name(tier), strikes,
                              (int)blocked, (int)healthy,
                              reason.length > 0 ? reason : NSSTR("-")];
        } else {
            interesting++;
            [rep appendFormat:NSSTR("%@ (%@) rule=%ld (no guard file)\n"),
                              [e objectForKey:NSSTR("displayName")],
                              [e objectForKey:NSSTR("bundleId")],
                              (long)rc];
        }
    }
    if (interesting == 0) {
        [rep appendString:NSSTR("(none)\n")];
    }
    return rep;
}

/* ---- Dynamic AntumbraAppListController methods ---- */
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
    UISearchController *sc = [st objectForKey:NSSTR("searchController")];
    NSString *q = sc.searchBar.text;
    NSArray *filtered = allApps;
    if (q && q.length > 0) {
        NSMutableArray *res = [NSMutableArray array];
        for (NSDictionary *e in allApps) {
            NSString *dn = [e objectForKey:NSSTR("displayName")];
            NSString *bi = [e objectForKey:NSSTR("bundleId")];
            if ([dn localizedCaseInsensitiveContainsString:q] ||
                [bi localizedCaseInsensitiveContainsString:q]) {
                [res addObject:e];
            }
        }
        filtered = res;
    }
    [st setObject:filtered forKey:NSSTR("filteredApps")];
    [((UITableViewController *)self).tableView reloadData];
}

static void app_reload_apps(id self) {
    NSMutableDictionary *st = app_state(self);
    [st setObject:store_load_installed_apps() forKey:NSSTR("allApps")];
    app_apply_filter(self);
}

static void app_view_did_load(id self, SEL _cmd) {
    Class tblCls = objc_lookUpClass("UITableViewController");
    struct objc_super sup = { self, tblCls };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UITableViewController *vc = (UITableViewController *)self;
    vc.title = NSSTR("Applications");

    UISearchController *sc = [[UISearchController alloc] initWithSearchResultsController:nil];
    sc.searchResultsUpdater = (id<UISearchResultsUpdating>)self;
    sc.obscuresBackgroundDuringPresentation = NO;
    sc.searchBar.placeholder = NSSTR("Search app or bundle ID");
    vc.navigationItem.searchController = sc;
    vc.definesPresentationContext = YES;

    [app_state(self) setObject:sc forKey:NSSTR("searchController")];
    app_reload_apps(self);
}

static void app_update_search(id self, SEL _cmd, id searchController) {
    (void)_cmd;
    (void)searchController;
    app_apply_filter(self);
}

static NSInteger app_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)_cmd; (void)tableView; (void)section;
    NSArray *f = [app_state(self) objectForKey:NSSTR("filteredApps")];
    return (NSInteger)f.count;
}

static NSString *badge_for_entry(NSDictionary *entry) {
    AntumbraAppRuleChoice rc = (AntumbraAppRuleChoice)[[entry objectForKey:NSSTR("ruleChoice")] integerValue];
    switch (rc) {
        case AntumbraAppRuleStandard: return NSSTR("Standard (Pinned)");
        case AntumbraAppRuleHardened: return NSSTR("Hardened (Pinned)");
        case AntumbraAppRuleOff:      return NSSTR("Off");
        case AntumbraAppRuleInherit:
        default:
            break;
    }
    if ([[entry objectForKey:NSSTR("hasGuard")] boolValue]) {
        if ([[entry objectForKey:NSSTR("blocked")] boolValue]) {
            return NSSTR("Auto-Disabled (Guard)");
        }
        core_guard_tier_t tier = (core_guard_tier_t)[[entry objectForKey:NSSTR("tier")] integerValue];
        if (tier == CORE_GUARD_TIER_STANDARD) {
            return NSSTR("Auto -> Standard (Guard)");
        }
        unsigned strikes = [[entry objectForKey:NSSTR("strikes")] unsignedIntValue];
        if (strikes > 0) {
            return [NSString stringWithFormat:NSSTR("Auto (Strikes: %u)"), strikes];
        }
    }
    store_ensure_init();
    return g_cfg.defaultStandard ? NSSTR("Auto (Standard)") : NSSTR("Auto (Hardened)");
}

static id app_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    NSString *cellId = NSSTR("AntumbraAppCell");
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cellId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cellId];
    }

    NSArray *f = [app_state(self) objectForKey:NSSTR("filteredApps")];
    NSDictionary *e = [f objectAtIndex:(NSUInteger)indexPath.row];
    NSString *bid = [e objectForKey:NSSTR("bundleId")];
    cell.textLabel.text = [e objectForKey:NSSTR("displayName")];
    cell.detailTextLabel.text = [NSString stringWithFormat:NSSTR("%@  ·  %@"), badge_for_entry(e), bid];
    BOOL blocked = [[e objectForKey:NSSTR("blocked")] boolValue];
    cell.detailTextLabel.textColor = blocked ? [UIColor systemRedColor] : [UIColor secondaryLabelColor];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;

    if ([UIImage respondsToSelector:@selector(_applicationIconImageForBundleIdentifier:format:scale:)]) {
        cell.imageView.image = [UIImage _applicationIconImageForBundleIdentifier:bid
                                                                          format:0
                                                                           scale:[UIScreen mainScreen].scale];
    }
    return cell;
}

/* ---- Dynamic AntumbraAppDetailController (zero ObjC blocks) ---- */
static NSMutableDictionary *detail_state(id self) {
    NSMutableDictionary *d = objc_getAssociatedObject(self, &kDetailStateKey);
    if (!d) {
        d = [NSMutableDictionary dictionary];
        objc_setAssociatedObject(self, &kDetailStateKey, d, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return d;
}

static void detail_view_did_load(id self, SEL _cmd) {
    Class tblCls = objc_lookUpClass("UITableViewController");
    struct objc_super sup = { self, tblCls };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    NSDictionary *entry = [detail_state(self) objectForKey:NSSTR("entry")];
    ((UIViewController *)self).title = [entry objectForKey:NSSTR("displayName")] ?: NSSTR("App");
}

static NSInteger detail_num_sections(id self, SEL _cmd, id tableView) {
    (void)self; (void)_cmd; (void)tableView;
    return 2;
}

static NSInteger detail_num_rows(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView;
    return (section == 0) ? 4 : 2;
}

static id detail_title_header(id self, SEL _cmd, id tableView, NSInteger section) {
    (void)self; (void)_cmd; (void)tableView;
    return (section == 0) ? NSSTR("Stealth Profile") : NSSTR("Crash-Loop Guard");
}

static id detail_cell_for_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    NSString *cid = NSSTR("AntumbraDetailCell");
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
    }
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.textLabel.textColor = [UIColor labelColor];
    cell.detailTextLabel.text = nil;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;

    NSMutableDictionary *entry = [detail_state(self) objectForKey:NSSTR("entry")];
    if (indexPath.section == 0) {
        static const char *const kTitles[4] = {
            "Auto (Default + Guard)",
            "Standard Stealth (Safe / No __TEXT)",
            "Hardened Stealth (Full Engine)",
            "Off (Exclude from CoreNext)",
        };
        AntumbraAppRuleChoice cur = (AntumbraAppRuleChoice)[[entry objectForKey:NSSTR("ruleChoice")] integerValue];
        cell.textLabel.text = NSSTR(kTitles[indexPath.row]);
        if ((NSInteger)cur == indexPath.row) {
            cell.accessoryType = UITableViewCellAccessoryCheckmark;
        }
    } else if (indexPath.row == 0) {
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        NSString *bid = [entry objectForKey:NSSTR("bundleId")] ?: NSSTR("?");
        if ([[entry objectForKey:NSSTR("hasGuard")] boolValue]) {
            core_guard_tier_t tier = (core_guard_tier_t)[[entry objectForKey:NSSTR("tier")] integerValue];
            unsigned strikes = [[entry objectForKey:NSSTR("strikes")] unsignedIntValue];
            BOOL blocked = [[entry objectForKey:NSSTR("blocked")] boolValue];
            NSString *reason = [entry objectForKey:NSSTR("reason")];
            cell.textLabel.text = [NSString stringWithFormat:NSSTR("Tier: %s  ·  Strikes: %u%@"),
                                                             core_guard_tier_name(tier), strikes,
                                                             blocked ? NSSTR(" (BLOCKED)") : NSSTR("")];
            cell.detailTextLabel.text = reason.length > 0 ? [NSString stringWithFormat:NSSTR("%@  ·  %@"), bid, reason] : bid;
        } else {
            cell.textLabel.text = NSSTR("Status: Healthy / No Strikes");
            cell.detailTextLabel.text = bid;
        }
    } else {
        cell.textLabel.text = NSSTR("Reset Crash-Loop Guard");
        cell.textLabel.textColor = [UIColor systemBlueColor];
    }
    return cell;
}

static void detail_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSMutableDictionary *entry = [detail_state(self) objectForKey:NSSTR("entry")];
    NSString *pat = [entry objectForKey:NSSTR("appPattern")];
    if (!entry || !pat) return;

    if (indexPath.section == 0) {
        AntumbraAppRuleChoice c = (AntumbraAppRuleChoice)indexPath.row;
        if (c == AntumbraAppRuleInherit) {
            [g_app_rules removeObjectForKey:pat];
        } else {
            [g_app_rules setObject:[NSNumber numberWithInteger:c] forKey:pat];
        }
        [entry setObject:[NSNumber numberWithInteger:c] forKey:NSSTR("ruleChoice")];
        store_save();
        [tableView reloadData];
    } else if (indexPath.row == 1) {
        store_reset_guard_for_entry(entry);
        [entry removeObjectForKey:NSSTR("hasGuard")];
        [entry removeObjectForKey:NSSTR("blocked")];
        [entry removeObjectForKey:NSSTR("strikes")];
        [entry removeObjectForKey:NSSTR("reason")];
        [tableView reloadData];
        UIAlertController *ok = [UIAlertController alertControllerWithTitle:NSSTR("Antumbra")
                                                                    message:NSSTR("Crash-Loop Guard reset for this app.")
                                                             preferredStyle:UIAlertControllerStyleAlert];
        [ok addAction:[UIAlertAction actionWithTitle:NSSTR("OK") style:UIAlertActionStyleDefault handler:nil]];
        [(UIViewController *)self presentViewController:ok animated:YES completion:nil];
    }
}

static void app_did_select_row(id self, SEL _cmd, UITableView *tableView, NSIndexPath *indexPath) {
    (void)_cmd;
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSArray *f = [app_state(self) objectForKey:NSSTR("filteredApps")];
    NSMutableDictionary *entry = [f objectAtIndex:(NSUInteger)indexPath.row];
    Class detCls = objc_lookUpClass("AntumbraAppDetailController");
    if (!detCls) return;
    UITableViewController *det = [(UITableViewController *)[detCls alloc] initWithStyle:UITableViewStyleInsetGrouped];
    [detail_state(det) setObject:entry forKey:NSSTR("entry")];
    if (((UIViewController *)self).navigationController) {
        [((UIViewController *)self).navigationController pushViewController:det animated:YES];
    } else {
        [(UIViewController *)self presentViewController:det animated:YES completion:nil];
    }
}

static void app_view_will_appear(id self, SEL _cmd, BOOL animated) {
    Class tblCls = objc_lookUpClass("UITableViewController");
    struct objc_super sup = { self, tblCls };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);
    app_reload_apps(self);
}

/* ---- Dynamic AntumbraRootListController methods ---- */
static id root_specifiers(id self, SEL _cmd) {
    (void)_cmd;
    NSArray *cached = objc_getAssociatedObject(self, &kRootSpecsKey);
    if (cached) return cached;

    store_reload();
    Class psSpec = objc_lookUpClass("PSSpecifier");
    if (!psSpec) return [NSArray array];

    NSMutableArray *specs = [NSMutableArray array];
    id hdr = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Antumbra 5.1"));
    NSString *corePath = [g_jb_root stringByAppendingPathComponent:NSSTR("basebin/CoreNext.dylib")];
    BOOL shimReady = [[NSFileManager defaultManager] fileExistsAtPath:corePath];
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        hdr, @selector(setProperty:forKey:),
        [NSString stringWithFormat:NSSTR("CoreNext Stealth-Shim: %@ (%@)"),
                                   shimReady ? NSSTR("Active") : NSSTR("CoreNext missing"),
                                   g_jb_root],
        NSSTR("footerText"));
    [specs addObject:hdr];

    id enabled = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Enable Antumbra Bypass"), self,
        @selector(setGlobalEnabled:specifier:), @selector(readGlobalEnabled:),
        Nil, 6 /* PSSwitchCell */, Nil);
    [specs addObject:enabled];

    id tierGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Default Stealth Profile"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        tierGrp, @selector(setProperty:forKey:),
        NSSTR("Hardened covers SVC/DSC/HW-BP apps and auto-downgrades to Standard on 2 startup crashes. Standard avoids __TEXT patches for maximum stability."),
        NSSTR("footerText"));
    [specs addObject:tierGrp];

    id tierSeg = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Default Mode"), self,
        @selector(setDefaultTier:specifier:), @selector(readDefaultTier:),
        Nil, 9 /* PSSegmentCell */, Nil);
    NSArray *segVals = [NSArray arrayWithObjects:[NSNumber numberWithInt:0], [NSNumber numberWithInt:1], nil];
    NSArray *segTitles = [NSArray arrayWithObjects:NSSTR("Hardened (Auto)"), NSSTR("Standard (Safe)"), nil];
    ((void (*)(id, SEL, id, id))objc_msgSend)(tierSeg, @selector(setValues:titles:), segVals, segTitles);
    [specs addObject:tierSeg];

    id appsGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Per-App Rules"));
    [specs addObject:appsGrp];

    id appsBtn = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Applications"), self, NULL, NULL, Nil, 13 /* PSButtonCell */, Nil);
    ((void (*)(id, SEL, SEL))objc_msgSend)(appsBtn, @selector(setButtonAction:), @selector(openApplications));
    [specs addObject:appsBtn];

    id toolsGrp = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, @selector(groupSpecifierWithName:), NSSTR("Guard & Diagnostics"));
    [specs addObject:toolsGrp];

    id diagSw = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Diagnostic Logging (/tmp)"), self,
        @selector(setDiagEnabled:specifier:), @selector(readDiagEnabled:),
        Nil, 6 /* PSSwitchCell */, Nil);
    [specs addObject:diagSw];

    id resetBtn = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Reset All Crash-Loop Guards"), self, NULL, NULL, Nil, 13 /* PSButtonCell */, Nil);
    ((void (*)(id, SEL, SEL))objc_msgSend)(resetBtn, @selector(setButtonAction:), @selector(resetAllGuards));
    [specs addObject:resetBtn];

    id expBtn = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, @selector(preferenceSpecifierNamed:target:set:get:detail:cell:edit:),
        NSSTR("Export Diagnostic Report"), self, NULL, NULL, Nil, 13 /* PSButtonCell */, Nil);
    ((void (*)(id, SEL, SEL))objc_msgSend)(expBtn, @selector(setButtonAction:), @selector(exportDiagReport));
    [specs addObject:expBtn];

    objc_setAssociatedObject(self, &kRootSpecsKey, specs, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if ([self respondsToSelector:@selector(setSpecifiers:)]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setSpecifiers:), specs);
    }
    return specs;
}

static id root_read_global(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    return [NSNumber numberWithBool:g_cfg.globalEnabled];
}

static void root_set_global(id self, SEL _cmd, id value, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    g_cfg.globalEnabled = [value boolValue];
    store_save();
}

static id root_read_tier(id self, SEL _cmd, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    return [NSNumber numberWithInt:(g_cfg.defaultStandard ? 1 : 0)];
}

static void root_set_tier(id self, SEL _cmd, id value, id spec) {
    (void)self; (void)_cmd; (void)spec;
    store_ensure_init();
    g_cfg.defaultStandard = ([value integerValue] == 1);
    store_save();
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

static void root_open_apps(id self, SEL _cmd) {
    (void)_cmd;
    Class appCls = objc_lookUpClass("AntumbraAppListController");
    if (!appCls) return;
    UITableViewController *vc = [(UITableViewController *)[appCls alloc] initWithStyle:UITableViewStyleInsetGrouped];
    if ([self respondsToSelector:@selector(showController:animate:)]) {
        ((void (*)(id, SEL, id, BOOL))objc_msgSend)(self, @selector(showController:animate:), vc, YES);
    } else if (((UIViewController *)self).navigationController) {
        [((UIViewController *)self).navigationController pushViewController:vc animated:YES];
    }
}

static void root_reset_all(id self, SEL _cmd) {
    (void)_cmd;
    store_reset_all_guards();
    UIAlertController *ok = [UIAlertController alertControllerWithTitle:NSSTR("Antumbra")
                                                                message:NSSTR("Crash-Loop Guard state reset for all apps.")
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ok addAction:[UIAlertAction actionWithTitle:NSSTR("OK") style:UIAlertActionStyleDefault handler:nil]];
    [(UIViewController *)self presentViewController:ok animated:YES completion:nil];
}

static void root_export_diag(id self, SEL _cmd) {
    (void)_cmd;
    NSArray<NSMutableDictionary *> *apps = store_load_installed_apps();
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

__attribute__((constructor))
static void antumbra_prefs_register_classes(void) {
    Class psList = objc_lookUpClass("PSListController");
    if (psList && !objc_lookUpClass("AntumbraRootListController")) {
        Class rootCls = objc_allocateClassPair(psList, "AntumbraRootListController", 0);
        if (rootCls) {
            class_addMethod(rootCls, @selector(specifiers), (IMP)root_specifiers, "@@:");
            class_addMethod(rootCls, @selector(readGlobalEnabled:), (IMP)root_read_global, "@@:@");
            class_addMethod(rootCls, @selector(setGlobalEnabled:specifier:), (IMP)root_set_global, "v@:@@");
            class_addMethod(rootCls, @selector(readDefaultTier:), (IMP)root_read_tier, "@@:@");
            class_addMethod(rootCls, @selector(setDefaultTier:specifier:), (IMP)root_set_tier, "v@:@@");
            class_addMethod(rootCls, @selector(readDiagEnabled:), (IMP)root_read_diag, "@@:@");
            class_addMethod(rootCls, @selector(setDiagEnabled:specifier:), (IMP)root_set_diag, "v@:@@");
            class_addMethod(rootCls, @selector(openApplications), (IMP)root_open_apps, "v@:");
            class_addMethod(rootCls, @selector(resetAllGuards), (IMP)root_reset_all, "v@:");
            class_addMethod(rootCls, @selector(exportDiagReport), (IMP)root_export_diag, "v@:");
            objc_registerClassPair(rootCls);
        }
    }

    Class tblCls = objc_lookUpClass("UITableViewController");
    if (tblCls && !objc_lookUpClass("AntumbraAppDetailController")) {
        Class detCls = objc_allocateClassPair(tblCls, "AntumbraAppDetailController", 0);
        if (detCls) {
            class_addMethod(detCls, @selector(viewDidLoad), (IMP)detail_view_did_load, "v@:");
            class_addMethod(detCls, @selector(numberOfSectionsInTableView:), (IMP)detail_num_sections, "q@:@");
            class_addMethod(detCls, @selector(tableView:numberOfRowsInSection:), (IMP)detail_num_rows, "q@:@q");
            class_addMethod(detCls, @selector(tableView:titleForHeaderInSection:), (IMP)detail_title_header, "@@:@q");
            class_addMethod(detCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)detail_cell_for_row, "@@:@@");
            class_addMethod(detCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)detail_did_select_row, "v@:@@");
            objc_registerClassPair(detCls);
        }
    }
    if (tblCls && !objc_lookUpClass("AntumbraAppListController")) {
        Class appCls = objc_allocateClassPair(tblCls, "AntumbraAppListController", 0);
        if (appCls) {
            class_addMethod(appCls, @selector(viewDidLoad), (IMP)app_view_did_load, "v@:");
            class_addMethod(appCls, @selector(viewWillAppear:), (IMP)app_view_will_appear, "v@:B");
            class_addMethod(appCls, @selector(updateSearchResultsForSearchController:), (IMP)app_update_search, "v@:@");
            class_addMethod(appCls, @selector(tableView:numberOfRowsInSection:), (IMP)app_num_rows, "q@:@q");
            class_addMethod(appCls, @selector(tableView:cellForRowAtIndexPath:), (IMP)app_cell_for_row, "@@:@@");
            class_addMethod(appCls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)app_did_select_row, "v@:@@");
            objc_registerClassPair(appCls);
        }
    }
}
