#include "sysctl_tracker.h"

#include <string.h>

#define CORE_CTL_KERN 1
#define CORE_KERN_PROC 14
#define CORE_KERN_PROC_PID 1

void core_sysctl_tracker_init(core_sysctl_tracker_t *t) {
    if (!t) return;
    memset(t, 0, sizeof(*t));
}

void core_sysctl_record_oid(core_sysctl_tracker_t *t, const char *name,
                            const int *oid, size_t oid_len) {
    if (!t || !name || !oid || oid_len == 0 || oid_len > CORE_SYSCTL_MAX_DEPTH) {
        return;
    }
    size_t slot = (size_t)(t->next_seq % CORE_SYSCTL_MAX_OIDS);
    for (size_t i = 0; i < CORE_SYSCTL_MAX_OIDS; i++) {
        if (t->entries[i].namelen == oid_len &&
            memcmp(t->entries[i].mib, oid, oid_len * sizeof(int)) == 0) {
            slot = i;
            break;
        }
    }
    core_oid_entry_t *e = &t->entries[slot];
    memset(e, 0, sizeof(*e));
    memcpy(e->mib, oid, oid_len * sizeof(int));
    e->namelen = oid_len;
    size_t nlen = strlen(name);
    if (nlen >= sizeof(e->name)) nlen = sizeof(e->name) - 1;
    memcpy(e->name, name, nlen);
    e->name[nlen] = '\0';
    e->seq = ++t->next_seq;
}

core_sysctl_action_t core_sysctl_classify_name(const char *name) {
    if (!name) return CORE_SYSCTL_ALLOW;
    if (strcmp(name, "kern.bootargs") == 0) {
        return CORE_SYSCTL_SPOOF_EMPTY_STR;
    }
    if (strcmp(name, "security.mac.amfi.developer_mode_status") == 0 ||
        strcmp(name, "security.mac.amfi.developer_mode_resolved") == 0 ||
        strcmp(name, "security.mac.amfi.launch_env_logging") == 0) {
        return CORE_SYSCTL_SPOOF_ZERO_INT;
    }
    if (strcmp(name, "security.mac.proc_enforce") == 0 ||
        strcmp(name, "security.mac.vnode_enforce") == 0 ||
        strcmp(name, "kern.cs_enforcement") == 0 ||
        strcmp(name, "kern.securelevel") == 0) {
        return CORE_SYSCTL_DENY_ENOENT;
    }
    return CORE_SYSCTL_ALLOW;
}

core_sysctl_action_t core_sysctl_classify(const core_sysctl_tracker_t *t,
                                          const int *mib, size_t namelen,
                                          int self_pid) {
    if (!mib || namelen == 0 || namelen > CORE_SYSCTL_MAX_DEPTH) {
        return CORE_SYSCTL_ALLOW;
    }

    if (namelen >= 4 && mib[0] == CORE_CTL_KERN &&
        mib[1] == CORE_KERN_PROC && mib[2] == CORE_KERN_PROC_PID &&
        (self_pid <= 0 || mib[3] == self_pid)) {
        return CORE_SYSCTL_SCRUB_P_LTRACED;
    }

    if (!t) return CORE_SYSCTL_ALLOW;

    for (size_t i = 0; i < CORE_SYSCTL_MAX_OIDS; i++) {
        const core_oid_entry_t *e = &t->entries[i];
        if (e->namelen == namelen &&
            memcmp(e->mib, mib, namelen * sizeof(int)) == 0) {
            return core_sysctl_classify_name(e->name);
        }
    }
    return CORE_SYSCTL_ALLOW;
}
