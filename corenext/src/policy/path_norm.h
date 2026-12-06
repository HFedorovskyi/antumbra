#ifndef CORE_NEXT_PATH_NORM_H
#define CORE_NEXT_PATH_NORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CORE_MNT_RDONLY
#define CORE_MNT_RDONLY 0x00000001U
#endif

/**
 * Normalize an arbitrary POSIX path lexically (resolving '.', '..', '//',
 * trailing slashes, and leading '/private' equivalence helpers) into `out`.
 * Returns true on success, false on invalid arguments or truncation.
 */
bool core_path_normalize(const char *in_path, char *out, size_t out_cap);

/**
 * Register a runtime jailbreak root path (e.g. dynamic JB_RootPath from Dopamine)
 * so path stealth covers non-default rootless/preboot prefixes too.
 */
void core_path_set_jb_root(const char *jb_root);

/**
 * Evaluate whether a raw path (after lexical normalization) touches a
 * jailbreak / preboot / fakelib / tweak-inject artifact that must be hidden.
 */
bool core_path_is_restricted(const char *raw_path);

/**
 * Decide whether a mount record (e.g. getfsstat / statfs) should remain visible
 * and normalize mount flags (marking '/' as read-only when exposed).
 * Returns true to keep record, false to drop record from userspace view.
 */
bool core_mount_record_filter(const char *mnt_on, const char *mnt_from,
                              const char *fstype, uint32_t *flags_io);

#endif
