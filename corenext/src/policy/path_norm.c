#include "path_norm.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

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

bool core_path_is_hidden_image(const char *path) {
    if (!path) return false;
    return core_path_is_restricted(path) ||
           strstr(path, "CoreNext") != NULL ||
           strstr(path, "TweakInject") != NULL ||
           strstr(path, "ellekit") != NULL ||
           strstr(path, "libinjector") != NULL ||
           strstr(path, "systemhook") != NULL ||
           strstr(path, "Substrate") != NULL ||
           strstr(path, "libsandy") != NULL ||
           strstr(path, "libroot") != NULL ||
           strstr(path, "Shadow") != NULL ||
           strstr(path, "Antumbra") != NULL;
}

static bool is_restricted_frida_port(uint16_t port_host) {
    return port_host == 27042 || port_host == 27043;
}

bool core_sockaddr_is_restricted_probe(const void *addr, uint32_t addrlen) {
    if (!addr || addrlen < sizeof(struct sockaddr_in)) return false;
    const struct sockaddr *sa = (const struct sockaddr *)addr;
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, addr, sizeof(sin));
        if (!is_restricted_frida_port(ntohs(sin.sin_port))) return false;
        uint32_t ip = ntohl(sin.sin_addr.s_addr);
        return ((ip >> 24) == 127U) || (ip == 0U);
    }
    if (sa->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        memcpy(&sin6, addr, sizeof(sin6));
        if (!is_restricted_frida_port(ntohs(sin6.sin6_port))) return false;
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
