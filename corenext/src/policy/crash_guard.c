#include "crash_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static void copy_str_trunc(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

const char *core_guard_tier_name(core_guard_tier_t tier) {
    switch (tier) {
        case CORE_GUARD_TIER_STANDARD: return "standard";
        case CORE_GUARD_TIER_HARDENED: return "hardened";
        case CORE_GUARD_TIER_OFF:
        default:
            return "off";
    }
}

const char *core_rule_mode_name(core_rule_mode_t rule) {
    switch (rule) {
        case CORE_RULE_AUTO: return "auto";
        case CORE_RULE_STANDARD: return "standard";
        case CORE_RULE_HARDENED: return "hardened";
        case CORE_RULE_OFF: return "off";
        case CORE_RULE_NONE:
        default:
            return "none";
    }
}

static core_guard_tier_t parse_tier_str(const char *s) {
    if (!s) return CORE_GUARD_TIER_HARDENED;
    if (strcmp(s, "off") == 0 || strcmp(s, "0") == 0) return CORE_GUARD_TIER_OFF;
    if (strcmp(s, "standard") == 0 || strcmp(s, "1") == 0) return CORE_GUARD_TIER_STANDARD;
    if (strcmp(s, "hardened") == 0 || strcmp(s, "2") == 0) return CORE_GUARD_TIER_HARDENED;
    return CORE_GUARD_TIER_HARDENED;
}

static core_rule_mode_t parse_rule_str(const char *s) {
    if (!s) return CORE_RULE_NONE;
    if (strcmp(s, "auto") == 0) return CORE_RULE_AUTO;
    if (strcmp(s, "standard") == 0) return CORE_RULE_STANDARD;
    if (strcmp(s, "hardened") == 0) return CORE_RULE_HARDENED;
    if (strcmp(s, "off") == 0) return CORE_RULE_OFF;
    return CORE_RULE_NONE;
}

core_rule_mode_t core_target_rule_eval_buf(const char *buf, const char *exec_path) {
    if (!buf || !exec_path || exec_path[0] == '\0') {
        return CORE_RULE_NONE;
    }

    bool seen_auto = false;
    core_rule_mode_t explicit_mode = CORE_RULE_NONE;

    const char *p = buf;
    while (*p != '\0') {
        const char *eol = p;
        while (*eol != '\0' && *eol != '\n' && *eol != '\r') {
            eol++;
        }

        const char *s = p;
        while (s < eol && (*s == ' ' || *s == '\t')) s++;
        const char *e = eol;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;

        p = (*eol != '\0') ? (eol + 1) : eol;
        if (s >= e || *s == '#') continue;

        size_t len = (size_t)(e - s);
        core_rule_mode_t kind = CORE_RULE_AUTO;
        const char *pat = s;
        size_t pat_len = len;

        if (*s == '!') {
            kind = CORE_RULE_OFF;
            pat = s + 1;
            pat_len = len - 1;
        } else if (len > 5 && strncmp(s, "@off:", 5) == 0) {
            kind = CORE_RULE_OFF;
            pat = s + 5;
            pat_len = len - 5;
        } else if (len > 6 && strncmp(s, "@auto:", 6) == 0) {
            kind = CORE_RULE_AUTO;
            pat = s + 6;
            pat_len = len - 6;
        } else if (len > 10 && strncmp(s, "@standard:", 10) == 0) {
            kind = CORE_RULE_STANDARD;
            pat = s + 10;
            pat_len = len - 10;
        } else if (len > 10 && strncmp(s, "@hardened:", 10) == 0) {
            kind = CORE_RULE_HARDENED;
            pat = s + 10;
            pat_len = len - 10;
        }

        if (pat_len == 0 || pat_len >= 512) continue;
        char needle[512];
        memcpy(needle, pat, pat_len);
        needle[pat_len] = '\0';

        if (strstr(exec_path, needle) != NULL) {
            if (kind == CORE_RULE_OFF) {
                return CORE_RULE_OFF;
            }
            if (kind == CORE_RULE_STANDARD || kind == CORE_RULE_HARDENED) {
                explicit_mode = kind;
            } else {
                seen_auto = true;
            }
        }
    }

    if (explicit_mode != CORE_RULE_NONE) {
        return explicit_mode;
    }
    return seen_auto ? CORE_RULE_AUTO : CORE_RULE_NONE;
}

core_rule_eval_t core_target_rule_eval_layers(const char *defaults_buf,
                                              const char *overrides_buf,
                                              const char *exec_path) {
    core_rule_eval_t res = {
        .mode = CORE_RULE_NONE,
        .reset_epoch = 0,
    };
    if (!exec_path || exec_path[0] == '\0') return res;

    bool global_disabled = false;
    bool default_standard = false;
    core_rule_mode_t ov_mode = CORE_RULE_NONE;
    bool ov_seen_auto = false;

    if (overrides_buf) {
        const char *p = overrides_buf;
        while (*p != '\0') {
            const char *eol = p;
            while (*eol != '\0' && *eol != '\n' && *eol != '\r') eol++;
            const char *s = p;
            while (s < eol && (*s == ' ' || *s == '\t')) s++;
            const char *e = eol;
            while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
            p = (*eol != '\0') ? (eol + 1) : eol;
            if (s >= e || *s == '#') continue;

            size_t len = (size_t)(e - s);
            if (len == 9 && strncmp(s, "@disabled", 9) == 0) {
                global_disabled = true;
                continue;
            }
            if (len == 17 && strncmp(s, "@default:standard", 17) == 0) {
                default_standard = true;
                continue;
            }
            if (len == 17 && strncmp(s, "@default:hardened", 17) == 0) {
                default_standard = false;
                continue;
            }
            if (len > 13 && strncmp(s, "@reset_epoch:", 13) == 0) {
                char num[32];
                size_t nlen = len - 13;
                if (nlen < sizeof(num)) {
                    memcpy(num, s + 13, nlen);
                    num[nlen] = '\0';
                    res.reset_epoch = (int64_t)strtoll(num, NULL, 10);
                }
                continue;
            }

            core_rule_mode_t kind = CORE_RULE_NONE;
            const char *pat = NULL;
            size_t pat_len = 0;
            if (*s == '!') {
                kind = CORE_RULE_OFF; pat = s + 1; pat_len = len - 1;
            } else if (len > 5 && strncmp(s, "@off:", 5) == 0) {
                kind = CORE_RULE_OFF; pat = s + 5; pat_len = len - 5;
            } else if (len > 6 && strncmp(s, "@auto:", 6) == 0) {
                kind = CORE_RULE_AUTO; pat = s + 6; pat_len = len - 6;
            } else if (len > 10 && strncmp(s, "@standard:", 10) == 0) {
                kind = CORE_RULE_STANDARD; pat = s + 10; pat_len = len - 10;
            } else if (len > 10 && strncmp(s, "@hardened:", 10) == 0) {
                kind = CORE_RULE_HARDENED; pat = s + 10; pat_len = len - 10;
            } else {
                kind = CORE_RULE_AUTO; pat = s; pat_len = len;
            }
            if (pat_len == 0 || pat_len >= 512) continue;
            char needle[512];
            memcpy(needle, pat, pat_len);
            needle[pat_len] = '\0';
            if (strstr(exec_path, needle) != NULL) {
                if (kind == CORE_RULE_OFF) {
                    res.mode = CORE_RULE_OFF;
                    return res;
                }
                if (kind == CORE_RULE_AUTO) {
                    ov_seen_auto = true;
                } else {
                    ov_mode = kind;
                }
            }
        }
    }

    if (global_disabled) {
        res.mode = CORE_RULE_OFF;
        return res;
    }

    core_rule_mode_t def_mode = defaults_buf ? core_target_rule_eval_buf(defaults_buf, exec_path) : CORE_RULE_NONE;
    if (ov_mode != CORE_RULE_NONE) {
        res.mode = ov_mode;
    } else if (ov_seen_auto) {
        if (def_mode == CORE_RULE_OFF) {
            res.mode = CORE_RULE_OFF;
        } else {
            res.mode = default_standard ? CORE_RULE_STANDARD : CORE_RULE_AUTO;
        }
    } else {
        if (def_mode == CORE_RULE_AUTO && default_standard) {
            res.mode = CORE_RULE_STANDARD;
        } else {
            res.mode = def_mode;
        }
    }
    return res;
}

void core_guard_state_init(core_guard_state_t *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->version = CORE_GUARD_VERSION;
    st->tier = CORE_GUARD_TIER_HARDENED;
    st->last_rule = CORE_RULE_AUTO;
}

bool core_guard_parse(const char *buf, core_guard_state_t *out) {
    if (!buf || !out) return false;
    core_guard_state_init(out);

    bool any_key = false;
    const char *p = buf;
    while (*p != '\0') {
        const char *eol = p;
        while (*eol != '\0' && *eol != '\n' && *eol != '\r') {
            eol++;
        }
        size_t len = (size_t)(eol - p);
        if (len > 0 && len < 256) {
            char line[256];
            memcpy(line, p, len);
            line[len] = '\0';
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                const char *k = line;
                const char *v = eq + 1;
                any_key = true;
                if (strcmp(k, "version") == 0) {
                    out->version = (uint32_t)strtoul(v, NULL, 10);
                } else if (strcmp(k, "tier") == 0) {
                    out->tier = parse_tier_str(v);
                } else if (strcmp(k, "last_rule") == 0) {
                    out->last_rule = parse_rule_str(v);
                } else if (strcmp(k, "strikes") == 0) {
                    out->strikes = (uint32_t)strtoul(v, NULL, 10);
                } else if (strcmp(k, "healthy") == 0) {
                    out->healthy = (uint32_t)strtoul(v, NULL, 10) ? 1U : 0U;
                } else if (strcmp(k, "blocked") == 0) {
                    out->blocked = (uint32_t)strtoul(v, NULL, 10) ? 1U : 0U;
                } else if (strcmp(k, "start_sec") == 0) {
                    out->start_sec = (int64_t)strtoll(v, NULL, 10);
                } else if (strcmp(k, "alive_sec") == 0) {
                    out->alive_sec = (int64_t)strtoll(v, NULL, 10);
                } else if (strcmp(k, "reset_epoch") == 0) {
                    out->reset_epoch = (int64_t)strtoll(v, NULL, 10);
                } else if (strcmp(k, "last_pid") == 0) {
                    out->last_pid = (int32_t)strtol(v, NULL, 10);
                } else if (strcmp(k, "reason") == 0) {
                    copy_str_trunc(out->reason, sizeof(out->reason), v);
                }
            }
        }
        p = (*eol != '\0') ? (eol + 1) : eol;
    }
    return any_key;
}

bool core_guard_format(const core_guard_state_t *st, char *out, size_t out_cap) {
    if (!st || !out || out_cap == 0) return false;
    int n = snprintf(
        out, out_cap,
        "version=%u\n"
        "tier=%s\n"
        "last_rule=%s\n"
        "strikes=%u\n"
        "healthy=%u\n"
        "blocked=%u\n"
        "start_sec=%lld\n"
        "alive_sec=%lld\n"
        "reset_epoch=%lld\n"
        "last_pid=%d\n"
        "reason=%s\n",
        (unsigned)(st->version ? st->version : CORE_GUARD_VERSION),
        core_guard_tier_name(st->tier),
        core_rule_mode_name(st->last_rule),
        (unsigned)st->strikes,
        (unsigned)(st->healthy ? 1U : 0U),
        (unsigned)(st->blocked ? 1U : 0U),
        (long long)st->start_sec,
        (long long)st->alive_sec,
        (long long)st->reset_epoch,
        (int)st->last_pid,
        st->reason);
    return n > 0 && (size_t)n < out_cap;
}

core_guard_decision_t core_guard_evaluate_launch_ex(core_guard_state_t *st,
                                                    core_rule_mode_t rule,
                                                    int64_t reset_epoch,
                                                    int64_t now_sec,
                                                    int32_t pid) {
    core_guard_decision_t dec = {
        .use_corenext = false,
        .suppress_tweakloader = false,
        .state_dirty = false,
        .tier = CORE_GUARD_TIER_OFF,
    };
    if (!st) return dec;

    if (rule == CORE_RULE_NONE || rule == CORE_RULE_OFF) {
        return dec;
    }

    /* Changing rule or bumping @reset_epoch clears prior guard block and resets strikes. */
    if (st->last_rule != rule || (reset_epoch > 0 && st->reset_epoch != reset_epoch)) {
        st->last_rule = rule;
        if (reset_epoch > 0) {
            st->reset_epoch = reset_epoch;
        }
        st->blocked = 0;
        st->strikes = 0;
        st->healthy = 0;
        st->start_sec = 0;
        st->alive_sec = 0;
        st->reason[0] = '\0';
        st->tier = (rule == CORE_RULE_STANDARD) ? CORE_GUARD_TIER_STANDARD
                                                : CORE_GUARD_TIER_HARDENED;
        dec.state_dirty = true;
    }

    if (st->blocked || st->tier == CORE_GUARD_TIER_OFF) {
        dec.use_corenext = false;
        dec.suppress_tweakloader = true;
        dec.tier = CORE_GUARD_TIER_OFF;
        return dec;
    }

    if (st->start_sec > 0) {
        int64_t lived = (st->alive_sec > st->start_sec)
                            ? (st->alive_sec - st->start_sec)
                            : 0;
        if (st->healthy != 0 || lived >= CORE_GUARD_ALIVE_SECONDS) {
            st->strikes = 0;
            dec.state_dirty = true;
        } else {
            st->strikes += 1U;
            dec.state_dirty = true;
            if (st->strikes >= CORE_GUARD_MAX_STRIKES) {
                if (st->tier == CORE_GUARD_TIER_HARDENED) {
                    st->tier = CORE_GUARD_TIER_STANDARD;
                    st->strikes = 0;
                    copy_str_trunc(st->reason, sizeof(st->reason), "hardened_crash_loop");
                } else {
                    st->tier = CORE_GUARD_TIER_OFF;
                    st->blocked = 1;
                    st->start_sec = 0;
                    st->alive_sec = 0;
                    st->healthy = 0;
                    copy_str_trunc(st->reason, sizeof(st->reason), "standard_crash_loop");
                    dec.use_corenext = false;
                    dec.suppress_tweakloader = true;
                    dec.tier = CORE_GUARD_TIER_OFF;
                    return dec;
                }
            }
        }
    }

    if (rule == CORE_RULE_STANDARD && st->tier == CORE_GUARD_TIER_HARDENED) {
        st->tier = CORE_GUARD_TIER_STANDARD;
        dec.state_dirty = true;
    }

    st->version = CORE_GUARD_VERSION;
    st->start_sec = now_sec;
    st->alive_sec = now_sec;
    st->healthy = 0;
    st->last_pid = pid;
    dec.state_dirty = true;
    dec.use_corenext = true;
    dec.suppress_tweakloader = true;
    dec.tier = st->tier;
    return dec;
}

core_guard_decision_t core_guard_evaluate_launch(core_guard_state_t *st,
                                                 core_rule_mode_t rule,
                                                 int64_t now_sec,
                                                 int32_t pid) {
    return core_guard_evaluate_launch_ex(st, rule, 0, now_sec, pid);
}

bool core_guard_mark_alive_state(core_guard_state_t *st,
                                 int64_t launch_start_sec,
                                 int32_t pid,
                                 int64_t now_sec) {
    if (!st || st->blocked || st->tier == CORE_GUARD_TIER_OFF) return false;
    if (st->start_sec != launch_start_sec || st->last_pid != pid) return false;

    int64_t effective_now = now_sec;
    if (effective_now < st->start_sec) {
        effective_now = st->start_sec;
    }
    st->alive_sec = effective_now;
    st->healthy = 1;
    st->strikes = 0;
    return true;
}

bool core_guard_build_path(const char *home_dir, char *out, size_t out_cap) {
    if (!home_dir || home_dir[0] != '/' || !out || out_cap == 0) return false;
    size_t hlen = strlen(home_dir);
    while (hlen > 1 && home_dir[hlen - 1] == '/') {
        hlen--;
    }
    int n = snprintf(out, out_cap, "%.*s/Library/Application Support/Antumbra/cn_guard.txt",
                     (int)hlen, home_dir);
    return n > 0 && (size_t)n < out_cap;
}

#ifndef _WIN32
static bool ensure_guard_parent_dirs(const char *home_dir) {
    if (!home_dir || home_dir[0] != '/') return false;
    size_t hlen = strlen(home_dir);
    while (hlen > 1 && home_dir[hlen - 1] == '/') {
        hlen--;
    }
    static const char *const kRelDirs[] = {
        "/Library",
        "/Library/Application Support",
        "/Library/Application Support/Antumbra",
    };
    char dir[1024];
    for (size_t i = 0; i < sizeof(kRelDirs) / sizeof(kRelDirs[0]); i++) {
        int n = snprintf(dir, sizeof(dir), "%.*s%s", (int)hlen, home_dir, kRelDirs[i]);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return false;
        if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
            return false;
        }
    }
    return true;
}

bool core_guard_load_file(const char *path, core_guard_state_t *out) {
    if (!path || !out) return false;
    core_guard_state_init(out);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return core_guard_parse(buf, out);
}

bool core_guard_save_file(const char *path, const core_guard_state_t *st) {
    if (!path || !st) return false;
    char body[1024];
    if (!core_guard_format(st, body, sizeof(body))) return false;
    size_t len = strlen(body);

    char tmp[1088];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return false;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, body + off, len - off);
        if (w <= 0) {
            close(fd);
            unlink(tmp);
            return false;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

core_guard_decision_t core_guard_begin_launch_ex(const char *home_dir,
                                                 core_rule_mode_t rule,
                                                 int64_t reset_epoch,
                                                 int64_t now_sec,
                                                 int32_t pid,
                                                 core_guard_state_t *out_state) {
    core_guard_state_t st;
    core_guard_state_init(&st);
    st.last_rule = rule;

    if (rule == CORE_RULE_NONE || rule == CORE_RULE_OFF) {
        core_guard_decision_t dec = {
            .use_corenext = false,
            .suppress_tweakloader = false,
            .state_dirty = false,
            .tier = CORE_GUARD_TIER_OFF,
        };
        if (out_state) *out_state = st;
        return dec;
    }

    char path[1024];
    bool has_path = core_guard_build_path(home_dir, path, sizeof(path));
    if (has_path) {
        (void)core_guard_load_file(path, &st);
    }

    core_guard_decision_t dec = core_guard_evaluate_launch_ex(&st, rule, reset_epoch, now_sec, pid);
    if (dec.state_dirty && has_path && ensure_guard_parent_dirs(home_dir)) {
        (void)core_guard_save_file(path, &st);
    }
    if (out_state) *out_state = st;
    return dec;
}

core_guard_decision_t core_guard_begin_launch(const char *home_dir,
                                              core_rule_mode_t rule,
                                              int64_t now_sec,
                                              int32_t pid,
                                              core_guard_state_t *out_state) {
    return core_guard_begin_launch_ex(home_dir, rule, 0, now_sec, pid, out_state);
}

bool core_guard_mark_alive_file(const char *home_dir,
                                int64_t launch_start_sec,
                                int32_t pid,
                                int64_t now_sec) {
    char path[1024];
    if (!core_guard_build_path(home_dir, path, sizeof(path))) return false;
    core_guard_state_t st;
    if (!core_guard_load_file(path, &st)) return false;
    if (!core_guard_mark_alive_state(&st, launch_start_sec, pid, now_sec)) {
        return false;
    }
    return core_guard_save_file(path, &st);
}
#endif
