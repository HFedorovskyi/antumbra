#ifndef CORE_NEXT_SYSCTL_TRACKER_H
#define CORE_NEXT_SYSCTL_TRACKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CORE_SYSCTL_MAX_OIDS 64
#define CORE_SYSCTL_MAX_DEPTH 8

typedef enum {
    CORE_SYSCTL_ALLOW = 0,
    CORE_SYSCTL_DENY_ENOENT = 1,
    CORE_SYSCTL_SPOOF_EMPTY_STR = 2,
    CORE_SYSCTL_SCRUB_P_LTRACED = 3,
    CORE_SYSCTL_SPOOF_ZERO_INT = 4
} core_sysctl_action_t;

typedef struct {
    int mib[CORE_SYSCTL_MAX_DEPTH];
    size_t namelen;
    char name[96];
    uint64_t seq;
} core_oid_entry_t;

typedef struct {
    core_oid_entry_t entries[CORE_SYSCTL_MAX_OIDS];
    uint64_t next_seq;
} core_sysctl_tracker_t;

void core_sysctl_tracker_init(core_sysctl_tracker_t *t);

/**
 * Record an OID returned by CTL_UNSPEC (mib=[0, 3]) name2oid lookup.
 */
void core_sysctl_record_oid(core_sysctl_tracker_t *t, const char *name,
                            const int *oid, size_t oid_len);

/**
 * Evaluate a sysctl(mib, namelen) call against tracked name2oid entries and
 * static BSD MIB rules (e.g. CTL_KERN/KERN_PROC/KERN_PROC_PID -> P_LTRACED scrub).
 */
core_sysctl_action_t core_sysctl_classify(const core_sysctl_tracker_t *t,
                                          const int *mib, size_t namelen,
                                          int self_pid);

/**
 * Evaluate a sysctlbyname(name) request.
 */
core_sysctl_action_t core_sysctl_classify_name(const char *name);

#endif
