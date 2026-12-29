#include "path_norm.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static char g_runtime_jb_root[512];
static size_t g_runtime_jb_root_len = 0;

static core_readlink_fn g_readlink_fn = NULL;
static void *g_readlink_ctx = NULL;

void core_path_set_readlink_fn(core_readlink_fn readlink_fn, void *ctx) {
    __atomic_store_n(&g_readlink_ctx, ctx, __ATOMIC_RELAXED);
    __atomic_store_n(&g_readlink_fn, readlink_fn, __ATOMIC_RELEASE);
}

#define CORE_MAX_DYNAMIC_HIDDEN 96U
static char g_dynamic_hidden_paths[CORE_MAX_DYNAMIC_HIDDEN][512];
static size_t g_dynamic_hidden_count = 0;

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

static bool path_is_restricted_normalized(const char *norm) {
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
        "/jb",
        "/.bootstrapped_electra",
        "/.cydia_no_stash",
        "/.installed_unc0ver",
        "/var/lib/apt",
        "/var/lib/cydia",
        "/var/lib/dpkg",
        "/var/cache/apt",
        "/var/log/apt",
        "/var/binpack",
        "/var/checkra1n.dmg",
        "/var/stash",
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Library/MobileSubstrate",
        "/Library/PreferenceBundles",
        "/usr/libexec/cydia",
        "/private/var/tmp/cydia.log",
        "/var/tmp/cydia.log",
        "/var/log/syslog",
        "/usr/lib/TweakInject",
        "/usr/lib/systemhook.dylib",
        "/usr/lib/libjailbreak.dylib",
        "/usr/lib/libhooker.dylib",
        "/usr/lib/libsubstitute.dylib",
        "/usr/lib/substrate",
        "/usr/lib/Cephei.framework",
        "/usr/share/jailbreak",
    };

    for (size_t i = 0; i < sizeof(restricted_prefixes) / sizeof(restricted_prefixes[0]); i++) {
        if (starts_with_prefix(norm, restricted_prefixes[i]) ||
            starts_with_prefix(canonical, restricted_prefixes[i])) {
            return true;
        }
    }

    static const char kPrefsDir[] = "/var/mobile/Library/Preferences/";
    if (strncmp(canonical, kPrefsDir, sizeof(kPrefsDir) - 1U) == 0) {
        const char *fn = canonical + (sizeof(kPrefsDir) - 1U);
        static const char *const restricted_pref_prefixes[] = {
            "me.jjolano.",
            "com.opa334.",
            "me.fedorovskyi.",
            "ABPattern",
            "org.coolstar.",
            "org.saurik.",
            "com.saurik.",
            "kr.iolate.",
        };
        for (size_t i = 0; i < sizeof(restricted_pref_prefixes) / sizeof(restricted_pref_prefixes[0]); i++) {
            size_t plen = strlen(restricted_pref_prefixes[i]);
            if (strncmp(fn, restricted_pref_prefixes[i], plen) == 0) {
                return true;
            }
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

static const char *find_symlink_probe_anchor(const char *norm) {
    const char *c = strstr(norm, "/Containers/Data/");
    size_t skip_after = 0;
    if (c != NULL) {
        skip_after = strlen("/Containers/Data/");
    } else if ((c = strstr(norm, "/Containers/Shared/")) != NULL) {
        skip_after = strlen("/Containers/Shared/");
    }
    if (c != NULL) {
        const char *p = c + skip_after;
        /* Skip <category>/<uuid> so we only probe writable paths inside the container. */
        for (int i = 0; i < 2; i++) {
            const char *slash = strchr(p, '/');
            if (!slash || slash[1] == '\0') return NULL;
            p = slash + 1;
        }
        return p - 1; /* points to '/' before first mutable component */
    }

    static const char *const tmp_roots[] = {
        "/private/var/tmp/",
        "/var/tmp/",
        "/private/tmp/",
        "/tmp/",
    };
    for (size_t i = 0; i < sizeof(tmp_roots) / sizeof(tmp_roots[0]); i++) {
        size_t len = strlen(tmp_roots[i]);
        if (strncmp(norm, tmp_roots[i], len) == 0 && norm[len] != '\0') {
            return norm + len - 1; /* points to '/' before first child */
        }
    }
    return NULL;
}

bool core_path_resolve_symlinks(const char *raw_path, core_readlink_fn readlink_fn,
                                void *ctx, char *out, size_t out_cap) {
    if (!out || out_cap < 2) return false;

    char cur[1024];
    if (!core_path_normalize(raw_path, cur, sizeof(cur))) {
        out[0] = '\0';
        return false;
    }

    bool expanded_any = false;
    if (readlink_fn && !path_is_restricted_normalized(cur)) {
        for (int hop = 0; hop < 4; hop++) {
            const char *anchor = find_symlink_probe_anchor(cur);
            if (!anchor || anchor[0] != '/' || anchor[1] == '\0') break;

            const char *cursor = anchor + 1;
            bool expanded_hop = false;
            char probe_buf[1024];
            char link_buf[1024];

            for (int probe = 0; probe < 8 && *cursor != '\0'; probe++) {
                const char *next_slash = strchr(cursor, '/');
                size_t comp_end = next_slash ? (size_t)(next_slash - cur) : strlen(cur);
                if (comp_end == 0 || comp_end >= sizeof(probe_buf)) break;

                memcpy(probe_buf, cur, comp_end);
                probe_buf[comp_end] = '\0';

                long n = readlink_fn(probe_buf, link_buf, sizeof(link_buf) - 1, ctx);
                if (n > 0 && (size_t)n < sizeof(link_buf)) {
                    link_buf[n] = '\0';
                    const char *tail = cur + comp_end;
                    char raw_next[1536];
                    int wrote = -1;
                    if (link_buf[0] == '/') {
                        wrote = snprintf(raw_next, sizeof(raw_next), "%s%s", link_buf, tail);
                    } else {
                        size_t parent_len = (size_t)(cursor - cur - 1);
                        if (parent_len == 0) {
                            wrote = snprintf(raw_next, sizeof(raw_next), "/%s%s", link_buf, tail);
                        } else {
                            wrote = snprintf(raw_next, sizeof(raw_next), "%.*s/%s%s",
                                             (int)parent_len, cur, link_buf, tail);
                        }
                    }
                    if (wrote <= 0 || (size_t)wrote >= sizeof(raw_next)) break;
                    if (!core_path_normalize(raw_next, cur, sizeof(cur))) break;
                    expanded_any = true;
                    expanded_hop = true;
                    break;
                }

                if (!next_slash) break;
                cursor = next_slash + 1;
            }

            if (!expanded_hop || path_is_restricted_normalized(cur)) {
                break;
            }
        }
    }

    size_t clen = strlen(cur);
    if (clen >= out_cap) {
        out[0] = '\0';
        return false;
    }
    memcpy(out, cur, clen + 1);
    return expanded_any;
}

bool core_path_is_restricted_resolved(const char *raw_path, core_readlink_fn readlink_fn,
                                      void *ctx) {
    char norm[1024];
    if (!core_path_normalize(raw_path, norm, sizeof(norm))) {
        return false;
    }
    if (path_is_restricted_normalized(norm)) {
        return true;
    }
    if (readlink_fn) {
        char resolved[1024];
        if (core_path_resolve_symlinks(norm, readlink_fn, ctx, resolved, sizeof(resolved))) {
            return path_is_restricted_normalized(resolved);
        }
    }
    return false;
}

bool core_path_is_restricted(const char *raw_path) {
    core_readlink_fn fn = __atomic_load_n(&g_readlink_fn, __ATOMIC_ACQUIRE);
    void *ctx = fn ? __atomic_load_n(&g_readlink_ctx, __ATOMIC_RELAXED) : NULL;
    return core_path_is_restricted_resolved(raw_path, fn, ctx);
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

void core_path_register_hidden_image(const char *path) {
    if (!path || path[0] == '\0') return;
    char norm[512];
    const char *store = path;
    if (core_path_normalize(path, norm, sizeof(norm))) {
        store = norm;
    }
    if (strncmp(store, "/private/var/", 13) == 0) {
        store += strlen("/private");
    }
    size_t len = strlen(store);
    if (len == 0 || len >= 512) return;

    size_t cnt = g_dynamic_hidden_count;
    if (cnt > CORE_MAX_DYNAMIC_HIDDEN) cnt = CORE_MAX_DYNAMIC_HIDDEN;
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(g_dynamic_hidden_paths[i], store) == 0) {
            return;
        }
    }
    if (cnt < CORE_MAX_DYNAMIC_HIDDEN) {
        memcpy(g_dynamic_hidden_paths[cnt], store, len + 1);
        g_dynamic_hidden_count = cnt + 1;
    }
}

void core_path_clear_dynamic_hidden_images(void) {
    g_dynamic_hidden_count = 0;
}

bool core_path_is_hidden_image(const char *path) {
    if (!path) return false;
    if (core_path_is_restricted(path) ||
        strstr(path, "CoreNext.dylib") != NULL ||
        strstr(path, "TweakInject") != NULL ||
        strstr(path, "TweakLoader") != NULL ||
        strstr(path, "ellekit") != NULL ||
        strstr(path, "libinjector") != NULL ||
        strstr(path, "systemhook") != NULL ||
        strstr(path, "CydiaSubstrate") != NULL ||
        strstr(path, "MobileSubstrate") != NULL ||
        strstr(path, "libsubstrate") != NULL ||
        strstr(path, "libsandy") != NULL ||
        strstr(path, "libroot") != NULL ||
        strstr(path, "Shadow.dylib") != NULL ||
        strstr(path, "Shadow.framework") != NULL ||
        strstr(path, "ShadowCore.dylib") != NULL ||
        strstr(path, "Antumbra.dylib") != NULL ||
        strstr(path, "AntumbraPrefs") != NULL) {
        return true;
    }

    size_t cnt = g_dynamic_hidden_count;
    if (cnt == 0) return false;
    if (cnt > CORE_MAX_DYNAMIC_HIDDEN) cnt = CORE_MAX_DYNAMIC_HIDDEN;

    char norm[512];
    const char *cand = path;
    if (core_path_normalize(path, norm, sizeof(norm))) {
        cand = norm;
    }
    if (strncmp(cand, "/private/var/", 13) == 0) {
        cand += strlen("/private");
    }
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(g_dynamic_hidden_paths[i], cand) == 0 ||
            strcmp(g_dynamic_hidden_paths[i], path) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_restricted_probe_port(uint16_t port_host) {
    return port_host == 22 || port_host == 44 || port_host == 2222 ||
           port_host == 27042 || port_host == 27043;
}

static bool is_local_or_private_ipv4(uint32_t ip) {
    return ((ip >> 24) == 127U) || (ip == 0U) ||
           ((ip >> 24) == 10U) ||
           ((ip & 0xfff00000U) == 0xac100000U) ||
           ((ip & 0xffff0000U) == 0xc0a80000U) ||
           ((ip & 0xffff0000U) == 0xa9fe0000U) ||
           ((ip & 0xffc00000U) == 0x64400000U) ||
           ((ip & 0xffffff00U) == 0xc0000000U);
}

bool core_sockaddr_is_restricted_probe(const void *addr, uint32_t addrlen) {
    if (!addr || addrlen < sizeof(struct sockaddr_in)) return false;
    const struct sockaddr *sa = (const struct sockaddr *)addr;
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, addr, sizeof(sin));
        if (!is_restricted_probe_port(ntohs(sin.sin_port))) return false;
        return is_local_or_private_ipv4(ntohl(sin.sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        memcpy(&sin6, addr, sizeof(sin6));
        if (!is_restricted_probe_port(ntohs(sin6.sin6_port))) return false;
        const uint8_t *b = sin6.sin6_addr.s6_addr;
        static const uint8_t zeros15[15] = {0};
        if (memcmp(b, zeros15, 15) == 0 && (b[15] == 0 || b[15] == 1)) {
            return true; /* :: or ::1 */
        }
        if ((b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || ((b[0] & 0xfe) == 0xfc)) {
            return true; /* fe80::/10 or fc00::/7 */
        }
        /* ::ffff:<v4> */
        static const uint8_t v4map[12] = {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff};
        if (memcmp(b, v4map, 12) == 0) {
            uint32_t mapped_ip = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                                 ((uint32_t)b[14] << 8) | (uint32_t)b[15];
            if (is_local_or_private_ipv4(mapped_ip)) return true;
        }
    }
    return false;
}

static void scrub_bounded_path(void *buf, int total_len, size_t off, bool check_hidden_img) {
    if (!buf || total_len <= 0 || off >= (size_t)total_len) return;
    size_t avail = (size_t)total_len - off;
    size_t cap = avail < 1024U ? avail : 1024U;
    char *p = (char *)buf + off;
    /* Require NUL termination inside buffer before evaluating path rules */
    if (memchr(p, '\0', cap) == NULL) return;
    if (p[0] == '\0') return;
    bool hit = check_hidden_img ? core_path_is_hidden_image(p) : core_path_is_restricted(p);
    if (hit) {
        memset(p, 0, cap);
    }
}

void core_scrub_proc_info(int pid, int self_pid, int flavor, void *buf, int len) {
    if (!buf || len <= 0) return;
    if (pid != 0 && pid != self_pid) return;

    /* 2=PROC_PIDTASKALLINFO (232B), 3=PROC_PIDTBSDINFO (136B), 13=PROC_PIDT_SHORTBSDINFO (64B) */
    if ((flavor == 2 || flavor == 3 || flavor == 13) && len >= 20) {
        uint32_t u0 = 0;
        uint32_t ppid = 1U;
        memcpy(&u0, buf, sizeof(u0));
        u0 &= ~(0x00000002U | 0x00000800U); /* PROC_FLAG_TRACED | P_LTRACED */
        memcpy(buf, &u0, sizeof(u0));
        memcpy((uint8_t *)buf + 16, &ppid, sizeof(ppid));
        return;
    }

    /* 8=PROC_PIDREGIONPATHINFO (1272B): vip_path at offset 0xf8 */
    if (flavor == 8) {
        scrub_bounded_path(buf, len, 0xf8U, true);
        return;
    }

    /* 9=PROC_PIDVNODEPATHINFO (2352B): pvi_cdir.vip_path @ 0x98, pvi_rdir.vip_path @ 0x530 */
    if (flavor == 9) {
        scrub_bounded_path(buf, len, 0x98U, false);
        scrub_bounded_path(buf, len, 0x530U, false);
    }
}

bool core_scrub_exc_ports_reply(uint32_t *mw, uint32_t ozp) {
    if (!mw || ozp == 0U) return false;
    if ((mw[0] & 0x80000000U) == 0U) return false;
    uint32_t sz = mw[1];
    uint32_t desc_cnt = mw[6];
    if (desc_cnt == 0U || desc_cnt > 32U) return false;
    size_t cnt_idx = 7U + (size_t)desc_cnt * 3U + 2U;
    if ((cnt_idx + 1U) * 4U > sz) return false;
    uint32_t cnt = mw[cnt_idx];
    if (cnt == 0U || cnt > desc_cnt) return false;
    if ((cnt_idx + 1U + 3U * (size_t)cnt) * 4U > sz) return false;

    uint32_t *masks = &mw[cnt_idx + 1U];
    uint32_t *behaviors = &mw[cnt_idx + 1U + cnt];
    uint32_t *flavors = &mw[cnt_idx + 1U + 2U * cnt];

    bool stripped = false;
    for (uint32_t i = 0; i < cnt; i++) {
        if (mw[7U + i * 3U] == ozp) {
            mw[7U + i * 3U] = 0U;
            behaviors[i] = 0U;
            flavors[i] = 0U;
            stripped = true;
        }
    }
    if (!stripped) return false;

    uint32_t new_desc[32][3];
    uint32_t new_masks[32];
    uint32_t new_behaviors[32];
    uint32_t new_flavors[32];
    uint32_t out_n = 0;
    int32_t null_idx = -1;
    for (uint32_t i = 0; i < cnt; i++) {
        uint32_t h = mw[7U + i * 3U];
        uint32_t b = behaviors[i];
        uint32_t f = flavors[i];
        uint32_t m = masks[i];
        if (h == 0U && b == 0U && f == 0U) {
            if (null_idx >= 0) {
                new_masks[null_idx] |= m;
                continue;
            }
            null_idx = (int32_t)out_n;
        }
        new_desc[out_n][0] = h;
        new_desc[out_n][1] = mw[7U + i * 3U + 1U];
        new_desc[out_n][2] = mw[7U + i * 3U + 2U];
        new_masks[out_n] = m;
        new_behaviors[out_n] = b;
        new_flavors[out_n] = f;
        out_n++;
    }

    for (uint32_t i = 0; i < desc_cnt; i++) {
        mw[7U + i * 3U] = (i < out_n) ? new_desc[i][0] : 0U;
        mw[7U + i * 3U + 1U] = (i < out_n) ? new_desc[i][1] : 0U;
        mw[7U + i * 3U + 2U] = (i < out_n) ? new_desc[i][2] : 0x110000U;
    }
    mw[cnt_idx] = out_n;
    for (uint32_t i = 0; i < out_n; i++) {
        mw[cnt_idx + 1U + i] = new_masks[i];
        mw[cnt_idx + 1U + out_n + i] = new_behaviors[i];
        mw[cnt_idx + 1U + 2U * out_n + i] = new_flavors[i];
    }
    mw[1] = (uint32_t)((cnt_idx + 1U + 3U * (size_t)out_n) * 4U);
    return true;
}

bool core_sanitize_xs_cookie_value(const char *val, char *out, size_t out_cap) {
    if (!val || !out || out_cap == 0) return false;
    if (strncmp(val, "R:", 2) != 0) return false;
    const char *gs = strstr(val, "|GS:");
    if (!gs) return false;

    size_t len = strlen(val);
    if (len + 1U > out_cap) return false;
    memcpy(out, val, len + 1U);

    bool changed = false;
    /* Normalize top-level colon flags before |GS: (e.g. R:1 -> R:0, RH:1 -> RH:0). */
    size_t gs_off = (size_t)(gs - val);
    for (size_t i = 0; i + 1 < gs_off; i++) {
        if (out[i] == ':' && out[i + 1] >= '1' && out[i + 1] <= '9') {
            out[i + 1] = '0';
            changed = true;
        }
    }
    /* Inside GS:<tokens> up to next '|' or end, reset any `=<nonzero_digit>` to `=0`. */
    for (size_t i = gs_off + 4U; i + 1 < len && out[i] != '|'; i++) {
        if (out[i] == '=' && out[i + 1] >= '1' && out[i + 1] <= '9') {
            out[i + 1] = '0';
            changed = true;
        }
    }
    return changed;
}

uint64_t core_hash_fnv1a64_n(const char *s, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!s) return h;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

uint64_t core_hash_fnv1a64(const char *s) {
    return s ? core_hash_fnv1a64_n(s, strlen(s)) : 0xcbf29ce484222325ULL;
}

bool core_path_has_component_hash(const char *path, uint64_t hash) {
    if (!path || !path[0]) return false;
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        if (core_hash_fnv1a64_n(seg, (size_t)(p - seg)) == hash) {
            return true;
        }
    }
    return false;
}

bool core_path_has_prefix_hash(const char *path, uint64_t hash, size_t prefix_len) {
    if (!path || !path[0] || prefix_len == 0) return false;
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        if ((size_t)(p - seg) >= prefix_len &&
            core_hash_fnv1a64_n(seg, prefix_len) == hash) {
            return true;
        }
    }
    return false;
}

bool core_path_has_substr_hash(const char *path, uint64_t hash, size_t sub_len) {
    if (!path || sub_len == 0) return false;
    size_t plen = strlen(path);
    if (plen < sub_len) return false;
    for (size_t i = 0; i + sub_len <= plen; i++) {
        if (core_hash_fnv1a64_n(path + i, sub_len) == hash) {
            return true;
        }
    }
    return false;
}

bool core_path_matches_suffix2_hash(const char *path, uint64_t hash) {
    if (!path || !path[0]) return false;
    size_t len = strlen(path);
    while (len > 0 && path[len - 1] == '/') len--;
    if (len == 0) return false;

    const char *end = path + len;
    const char *last_slash = NULL;
    for (const char *q = end; q > path; q--) {
        if (q[-1] == '/') {
            last_slash = q - 1;
            break;
        }
    }
    const char *tail_start = path;
    if (last_slash && last_slash > path) {
        const char *prev_slash = NULL;
        for (const char *q = last_slash; q > path; q--) {
            if (q[-1] == '/') {
                prev_slash = q - 1;
                break;
            }
        }
        if (prev_slash) {
            tail_start = prev_slash + 1;
        } else if (path[0] == '/') {
            tail_start = path + 1;
        }
    } else if (last_slash == path) {
        tail_start = path + 1;
    }
    return core_hash_fnv1a64_n(tail_start, (size_t)(end - tail_start)) == hash;
}
