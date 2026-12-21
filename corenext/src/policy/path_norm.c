#include "path_norm.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

static char g_runtime_jb_root[512];
static size_t g_runtime_jb_root_len = 0;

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
        strstr(path, "CoreNext") != NULL ||
        strstr(path, "TweakInject") != NULL ||
        strstr(path, "TweakLoader") != NULL ||
        strstr(path, "ellekit") != NULL ||
        strstr(path, "libinjector") != NULL ||
        strstr(path, "systemhook") != NULL ||
        strstr(path, "Substrate") != NULL ||
        strstr(path, "libsandy") != NULL ||
        strstr(path, "libroot") != NULL ||
        strstr(path, "Shadow") != NULL ||
        strstr(path, "Antumbra") != NULL) {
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

bool core_sockaddr_is_restricted_probe(const void *addr, uint32_t addrlen) {
    if (!addr || addrlen < sizeof(struct sockaddr_in)) return false;
    const struct sockaddr *sa = (const struct sockaddr *)addr;
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, addr, sizeof(sin));
        if (!is_restricted_probe_port(ntohs(sin.sin_port))) return false;
        uint32_t ip = ntohl(sin.sin_addr.s_addr);
        return ((ip >> 24) == 127U) || (ip == 0U);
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
        /* ::ffff:127.x.x.x */
        static const uint8_t v4map[12] = {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff};
        if (memcmp(b, v4map, 12) == 0 && b[12] == 127) {
            return true;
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
