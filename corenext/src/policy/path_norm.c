#include "path_norm.h"

#include <string.h>

static char g_runtime_jb_root[512];
static size_t g_runtime_jb_root_len = 0;

static bool starts_with_prefix(const char *s, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncmp(s, prefix, plen) == 0 && (s[plen] == '\0' || s[plen] == '/');
}

void core_path_set_jb_root(const char *jb_root) {
    char norm[512];
    if (!jb_root || jb_root[0] != '/' || !core_path_normalize(jb_root, norm, sizeof(norm))) {
        g_runtime_jb_root[0] = '\0';
        g_runtime_jb_root_len = 0;
        return;
    }
    const char *store = norm;
    if (starts_with_prefix(norm, "/private/var")) {
        store = norm + strlen("/private");
    }
    if (strcmp(store, "/") == 0) {
        g_runtime_jb_root[0] = '\0';
        g_runtime_jb_root_len = 0;
        return;
    }
    size_t len = strlen(store);
    memcpy(g_runtime_jb_root, store, len + 1);
    g_runtime_jb_root_len = len;
}

bool core_path_normalize(const char *in_path, char *out, size_t out_cap) {
    if (!in_path || !out || out_cap < 2 || in_path[0] == '\0') {
        return false;
    }

    const size_t max_segs = 128;
    const char *segs[128];
    size_t lens[128];
    size_t nseg = 0;

    bool is_abs = (in_path[0] == '/');
    const char *p = in_path;

    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t slen = (size_t)(p - seg_start);
        if (slen == 1 && seg_start[0] == '.') {
            continue;
        }
        if (slen == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            if (nseg > 0 && !(lens[nseg - 1] == 2 && segs[nseg - 1][0] == '.' && segs[nseg - 1][1] == '.')) {
                nseg--;
            } else if (!is_abs) {
                if (nseg >= max_segs) return false;
                segs[nseg] = seg_start;
                lens[nseg] = 2;
                nseg++;
            }
            continue;
        }
        if (nseg >= max_segs) {
            return false;
        }
        segs[nseg] = seg_start;
        lens[nseg] = slen;
        nseg++;
    }

    size_t pos = 0;
    if (is_abs) {
        out[pos++] = '/';
    } else if (nseg == 0) {
        out[pos++] = '.';
        out[pos] = '\0';
        return true;
    }

    for (size_t i = 0; i < nseg; i++) {
        if (i > 0) {
            if (pos + 1 >= out_cap) return false;
            out[pos++] = '/';
        }
        if (pos + lens[i] >= out_cap) return false;
        memcpy(out + pos, segs[i], lens[i]);
        pos += lens[i];
    }
    out[pos] = '\0';
    return true;
}

bool core_path_is_restricted(const char *raw_path) {
    char norm[1024];
    if (!core_path_normalize(raw_path, norm, sizeof(norm))) {
        return false;
    }

    const char *canonical = norm;
    if (starts_with_prefix(norm, "/private/var")) {
        /* Map /private/var/... -> /var/... view for unified prefix checks too. */
        canonical = norm + strlen("/private");
    }

    /* Stock iOS 16-18 Cryptex mounts under /private/preboot must remain visible */
    if (starts_with_prefix(norm, "/private/preboot/Cryptexes") ||
        starts_with_prefix(norm, "/private/preboot/cryptex1") ||
        starts_with_prefix(norm, "/private/preboot/active")) {
        return false;
    }

    static const char *const restricted_prefixes[] = {
        "/var/jb",
        "/private/preboot",
        "/var/lib/apt",
        "/var/lib/cydia",
        "/var/cache/apt",
        "/var/stash",
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Library/MobileSubstrate",
        "/usr/libexec/cydia",
        "/private/var/tmp/cydia.log",
        "/var/tmp/cydia.log",
        "/var/log/syslog",
        "/usr/lib/TweakInject",
        "/usr/lib/systemhook.dylib",
    };

    for (size_t i = 0; i < sizeof(restricted_prefixes) / sizeof(restricted_prefixes[0]); i++) {
        if (starts_with_prefix(norm, restricted_prefixes[i]) ||
            starts_with_prefix(canonical, restricted_prefixes[i])) {
            return true;
        }
    }

    if (g_runtime_jb_root_len > 0 &&
        (starts_with_prefix(norm, g_runtime_jb_root) ||
         starts_with_prefix(canonical, g_runtime_jb_root))) {
        return true;
    }

    if (strstr(norm, ".fakelib") != NULL ||
        strstr(norm, "Shadow.framework") != NULL ||
        strstr(norm, "HookKit.framework") != NULL ||
        strstr(norm, "ShadowCore.dylib") != NULL ||
        strstr(norm, "dopamine-") != NULL) {
        return true;
    }

    return false;
}

bool core_mount_record_filter(const char *mnt_on, const char *mnt_from,
                              const char *fstype, uint32_t *flags_io) {
    if (fstype && strcmp(fstype, "bindfs") == 0) {
        return false;
    }
    if (mnt_from && (strstr(mnt_from, ".fakelib") != NULL || strstr(mnt_from, "dopamine-") != NULL)) {
        return false;
    }
    if (mnt_on && core_path_is_restricted(mnt_on)) {
        return false;
    }
    if (mnt_on && strcmp(mnt_on, "/") == 0 && flags_io) {
        *flags_io |= CORE_MNT_RDONLY;
    }
    return true;
}
