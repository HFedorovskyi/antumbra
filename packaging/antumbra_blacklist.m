#import <Foundation/Foundation.h>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Avoid __cfstring literals for Procursus clang-16 arm64e compatibility. */
#define NSSTR(s) [NSString stringWithUTF8String:(s)]

static NSString *resolve_basebin_dir(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *defPath = NSSTR("/var/jb/basebin");
    BOOL isDir = NO;
    if ([fm fileExistsAtPath:defPath isDirectory:&isDir] && isDir) {
        return defPath;
    }
    NSString *preboot = NSSTR("/private/preboot");
    NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:preboot error:nil];
    for (NSString *uuid in uuids) {
        NSString *uDir = [preboot stringByAppendingPathComponent:uuid];
        NSArray<NSString *> *subs = [fm contentsOfDirectoryAtPath:uDir error:nil];
        for (NSString *sub in subs) {
            if ([sub hasPrefix:NSSTR("dopamine-")]) {
                NSString *cand = [[uDir stringByAppendingPathComponent:sub]
                    stringByAppendingPathComponent:NSSTR("procursus/basebin")];
                if ([fm fileExistsAtPath:cand isDirectory:&isDir] && isDir) {
                    return cand;
                }
            }
        }
    }
    return defPath;
}

static uint64_t fnv1a64_utf8(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!s) return h;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint64_t)*p;
        h *= 0x100000001b3ULL;
    }
    return h;
}

static bool bundle_id_in_default_sync_set(NSString *bid) {
    if (!bid || bid.length == 0) return false;
    static const uint64_t kDefaultBundleHashes[] = {
        0x1e05dee22b1ce145ULL,
        0xa91c4a67bad733c0ULL,
        0x0690c831ae9da93eULL,
        0x5b2861adcffc1969ULL,
        0xc5ad726bb5e6a1f2ULL,
    };
    uint64_t h = fnv1a64_utf8([bid UTF8String]);
    for (size_t i = 0; i < sizeof(kDefaultBundleHashes) / sizeof(kDefaultBundleHashes[0]); i++) {
        if (h == kDefaultBundleHashes[i]) return true;
    }
    return false;
}

static NSString *resolve_app_executable_for_bundle(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appsRoot = NSSTR("/private/var/containers/Bundle/Application");
    NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:appsRoot error:nil];
    for (NSString *uuid in uuids) {
        NSString *uuidDir = [appsRoot stringByAppendingPathComponent:uuid];
        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:uuidDir error:nil];
        for (NSString *item in items) {
            if (![item hasSuffix:NSSTR(".app")]) continue;
            NSString *appDir = [uuidDir stringByAppendingPathComponent:item];
            NSString *plistPath = [appDir stringByAppendingPathComponent:NSSTR("Info.plist")];
            NSData *data = [NSData dataWithContentsOfFile:plistPath];
            if (!data) continue;
            id obj = [NSPropertyListSerialization propertyListWithData:data
                                                               options:NSPropertyListImmutable
                                                                format:NULL
                                                                 error:nil];
            if (![obj isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *info = (NSDictionary *)obj;
            id bidObj = [info objectForKey:NSSTR("CFBundleIdentifier")];
            if (![bidObj isKindOfClass:[NSString class]] || ![(NSString *)bidObj isEqualToString:bundleId]) {
                continue;
            }
            id exeObj = [info objectForKey:NSSTR("CFBundleExecutable")];
            if (![exeObj isKindOfClass:[NSString class]] || [(NSString *)exeObj length] == 0) {
                continue;
            }
            NSString *exePath = [appDir stringByAppendingPathComponent:(NSString *)exeObj];
            if ([fm fileExistsAtPath:exePath]) {
                return exePath;
            }
        }
    }
    return nil;
}

static NSArray<NSString *> *path_variants_for_executable(NSString *exePath) {
    if (!exePath || exePath.length == 0) return [NSArray array];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    [out addObject:exePath];
    NSString *privPrefix = NSSTR("/private/var/");
    if ([exePath hasPrefix:privPrefix]) {
        [out addObject:[NSSTR("/var/") stringByAppendingString:[exePath substringFromIndex:privPrefix.length]]];
    } else if ([exePath hasPrefix:NSSTR("/var/")]) {
        [out addObject:[NSSTR("/private") stringByAppendingString:exePath]];
    }
    return out;
}

static NSString *suffix_for_executable_path(NSString *exe) {
    if (!exe || exe.length == 0) return nil;
    NSString *appComponent = [[exe stringByDeletingLastPathComponent] lastPathComponent];
    NSString *exeName = [exe lastPathComponent];
    if (![appComponent hasSuffix:NSSTR(".app")] || exeName.length == 0) return nil;
    return [[[NSSTR("/") stringByAppendingString:appComponent]
        stringByAppendingString:NSSTR("/")]
        stringByAppendingString:exeName];
}

static bool app_has_interposing_runtime_framework(NSFileManager *fm, NSString *appDir) {
    if (!fm || !appDir || appDir.length == 0) return false;
    NSString *fwDir = [appDir stringByAppendingPathComponent:NSSTR("Frameworks")];
    NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:fwDir error:nil];
    for (NSString *entry in entries) {
        if (fnv1a64_utf8([entry UTF8String]) == 0x081f5c6c18952dbfULL) {
            return true;
        }
    }
    return false;
}

static void collect_default_sync_executables(NSSet<NSString *> *removeSet,
                                             NSSet<NSString *> *staleSuffixes,
                                             NSMutableSet<NSString *> *managedSuffixes,
                                             NSMutableArray<NSString *> *desiredPaths) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appsRoot = NSSTR("/private/var/containers/Bundle/Application");
    NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:appsRoot error:nil];
    for (NSString *uuid in uuids) {
        NSString *uuidDir = [appsRoot stringByAppendingPathComponent:uuid];
        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:uuidDir error:nil];
        for (NSString *item in items) {
            if (![item hasSuffix:NSSTR(".app")]) continue;
            NSString *appDir = [uuidDir stringByAppendingPathComponent:item];
            NSString *plistPath = [appDir stringByAppendingPathComponent:NSSTR("Info.plist")];
            NSData *data = [NSData dataWithContentsOfFile:plistPath];
            if (!data) continue;
            id obj = [NSPropertyListSerialization propertyListWithData:data
                                                               options:NSPropertyListImmutable
                                                                format:NULL
                                                                 error:nil];
            if (![obj isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *info = (NSDictionary *)obj;
            id bidObj = [info objectForKey:NSSTR("CFBundleIdentifier")];
            if (![bidObj isKindOfClass:[NSString class]]) continue;
            NSString *bid = (NSString *)bidObj;
            if (removeSet && [removeSet containsObject:bid]) {
                continue;
            }
            id exeObj = [info objectForKey:NSSTR("CFBundleExecutable")];
            if (![exeObj isKindOfClass:[NSString class]] || [(NSString *)exeObj length] == 0) {
                continue;
            }
            NSString *exe = [appDir stringByAppendingPathComponent:(NSString *)exeObj];
            if (![fm fileExistsAtPath:exe]) continue;
            NSString *suf = suffix_for_executable_path(exe);
            if (!suf) continue;
            BOOL isDefault = bundle_id_in_default_sync_set(bid) ||
                             app_has_interposing_runtime_framework(fm, appDir);
            BOOL isStaleRefresh = (staleSuffixes && [staleSuffixes containsObject:suf]);
            if (!isDefault && !isStaleRefresh) {
                continue;
            }
            [managedSuffixes addObject:suf];
            for (NSString *v in path_variants_for_executable(exe)) {
                if (![desiredPaths containsObject:v]) {
                    [desiredPaths addObject:v];
                }
            }
        }
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSMutableArray<NSString *> *syncBundles = [NSMutableArray array];
        NSMutableArray<NSString *> *removeBundles = [NSMutableArray array];
        BOOL listOnly = NO;
        BOOL dryRun = NO;

        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--add-bundle") == 0 && i + 1 < argc) {
                [syncBundles addObject:NSSTR(argv[++i])];
            } else if (strcmp(argv[i], "--remove-bundle") == 0 && i + 1 < argc) {
                [removeBundles addObject:NSSTR(argv[++i])];
            } else if (strcmp(argv[i], "--list") == 0) {
                listOnly = YES;
            } else if (strcmp(argv[i], "--dry-run") == 0) {
                dryRun = YES;
            } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
                printf("Usage: antumbra-blacklist [--add-bundle <id>] [--remove-bundle <id>] [--list] [--dry-run]\n");
                return 0;
            }
        }

        NSString *basebin = resolve_basebin_dir();
        NSString *cfgPath = [basebin stringByAppendingPathComponent:NSSTR("config.plist")];

        NSMutableDictionary *root = nil;
        NSFileManager *fm = [NSFileManager defaultManager];
        if ([fm fileExistsAtPath:cfgPath]) {
            NSData *raw = [NSData dataWithContentsOfFile:cfgPath];
            if (raw) {
                id parsed = [NSPropertyListSerialization propertyListWithData:raw
                                                                      options:NSPropertyListMutableContainersAndLeaves
                                                                       format:NULL
                                                                        error:nil];
                if ([parsed isKindOfClass:[NSMutableDictionary class]]) {
                    root = (NSMutableDictionary *)parsed;
                } else if ([parsed isKindOfClass:[NSDictionary class]]) {
                    root = [(NSDictionary *)parsed mutableCopy];
                }
            }
        }
        if (!root) {
            root = [NSMutableDictionary dictionary];
        }

        NSMutableArray<NSString *> *blacklist = nil;
        id existing = [root objectForKey:NSSTR("ProcessBlacklist")];
        if ([existing isKindOfClass:[NSMutableArray class]]) {
            blacklist = (NSMutableArray<NSString *> *)existing;
        } else if ([existing isKindOfClass:[NSArray class]]) {
            blacklist = [(NSArray *)existing mutableCopy];
        } else {
            blacklist = [NSMutableArray array];
        }

        if (listOnly) {
            for (NSString *entry in blacklist) {
                printf("%s\n", [entry UTF8String]);
            }
            return 0;
        }

        BOOL dirty = NO;

        /* Resolve remove-bundle targets first. */
        for (NSString *rbid in removeBundles) {
            NSString *exe = resolve_app_executable_for_bundle(rbid);
            if (!exe) continue;
            for (NSString *v in path_variants_for_executable(exe)) {
                if ([blacklist containsObject:v]) {
                    [blacklist removeObject:v];
                    dirty = YES;
                }
            }
        }

        /* Resolve sync-bundle targets and add missing variants, pruning dead old-UUID copies of same app. */
        NSMutableSet<NSString *> *managedSuffixes = [NSMutableSet set];
        NSMutableSet<NSString *> *staleSuffixes = [NSMutableSet set];
        for (id item in blacklist) {
            if (![item isKindOfClass:[NSString class]]) continue;
            NSString *s = (NSString *)item;
            if ([fm fileExistsAtPath:s]) continue;
            NSString *suf = suffix_for_executable_path(s);
            if (suf) [staleSuffixes addObject:suf];
        }
        NSMutableArray<NSString *> *desiredPaths = [NSMutableArray array];

        NSSet<NSString *> *removeSet = [NSSet setWithArray:removeBundles];
        collect_default_sync_executables(removeSet, staleSuffixes, managedSuffixes, desiredPaths);

        for (NSString *bid in syncBundles) {
            if ([removeBundles containsObject:bid]) continue;
            NSString *exe = resolve_app_executable_for_bundle(bid);
            if (!exe) continue;
            NSString *appComponent = [[exe stringByDeletingLastPathComponent] lastPathComponent];
            NSString *exeName = [exe lastPathComponent];
            NSString *suf = [[[NSSTR("/") stringByAppendingString:appComponent]
                stringByAppendingString:NSSTR("/")]
                stringByAppendingString:exeName];
            [managedSuffixes addObject:suf];
            for (NSString *v in path_variants_for_executable(exe)) {
                if (![desiredPaths containsObject:v]) {
                    [desiredPaths addObject:v];
                }
            }
        }

        NSMutableArray<NSString *> *cleaned = [NSMutableArray arrayWithCapacity:blacklist.count + desiredPaths.count];
        for (id item in blacklist) {
            if (![item isKindOfClass:[NSString class]]) continue;
            NSString *s = (NSString *)item;
            BOOL isDeadManaged = NO;
            for (NSString *suf in managedSuffixes) {
                if ([s hasSuffix:suf] && ![fm fileExistsAtPath:s]) {
                    isDeadManaged = YES;
                    break;
                }
            }
            if (isDeadManaged) {
                dirty = YES;
                continue;
            }
            if (![cleaned containsObject:s]) {
                [cleaned addObject:s];
            } else {
                dirty = YES;
            }
        }

        for (NSString *want in desiredPaths) {
            if (![cleaned containsObject:want]) {
                [cleaned addObject:want];
                dirty = YES;
            }
        }

        if (!dirty && [fm fileExistsAtPath:cfgPath]) {
            return 0;
        }
        if (cleaned.count == 0 && ![fm fileExistsAtPath:cfgPath]) {
            return 0;
        }

        [root setObject:cleaned forKey:NSSTR("ProcessBlacklist")];
        if (dryRun) {
            for (NSString *entry in cleaned) {
                printf("DRY: %s\n", [entry UTF8String]);
            }
            return 0;
        }

        NSError *serErr = nil;
        NSData *outData = [NSPropertyListSerialization dataWithPropertyList:root
                                                                     format:NSPropertyListXMLFormat_v1_0
                                                                    options:0
                                                                      error:&serErr];
        if (!outData) {
            fprintf(stderr, "antumbra-blacklist: serialize failed: %s\n",
                    serErr ? [[serErr localizedDescription] UTF8String] : "unknown");
            return 1;
        }
        if (![outData writeToFile:cfgPath options:NSDataWritingAtomic error:&serErr]) {
            fprintf(stderr, "antumbra-blacklist: write %s failed: %s\n",
                    [cfgPath UTF8String],
                    serErr ? [[serErr localizedDescription] UTF8String] : "unknown");
            return 1;
        }
        (void)chmod([cfgPath UTF8String], 0644);
        return 0;
    }
}
