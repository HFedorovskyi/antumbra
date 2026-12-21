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
 * Readlink callback compatible with POSIX readlink(2), returning target byte count
 * without adding a NUL terminator, or < 0 when path is missing or not a symlink.
 */
typedef long (*core_readlink_fn)(const char *path, char *buf, size_t cap, void *ctx);

/**
 * Register a runtime non-hooked readlink implementation used by
 * core_path_is_restricted() when checking container/temp paths for symlinks.
 */
void core_path_set_readlink_fn(core_readlink_fn readlink_fn, void *ctx);

/**
 * Evaluate whether a raw path (after lexical normalization and optional symlink
 * resolution via readlink_fn) touches a jailbreak / preboot / fakelib /
 * tweak-inject artifact that must be hidden.
 */
bool core_path_is_restricted(const char *raw_path);

/**
 * Resolve any symlinks inside writable container or temp prefixes along raw_path
 * using readlink_fn, returning true if at least one symlink was expanded into out.
 */
bool core_path_resolve_symlinks(const char *raw_path, core_readlink_fn readlink_fn,
                                void *ctx, char *out, size_t out_cap);

/**
 * Pure variant of core_path_is_restricted() using the supplied readlink callback.
 */
bool core_path_is_restricted_resolved(const char *raw_path, core_readlink_fn readlink_fn,
                                      void *ctx);

/**
 * Decide whether a mount record (e.g. getfsstat / statfs) should remain visible
 * and normalize mount flags (marking '/' as read-only when exposed).
 * Returns true to keep record, false to drop record from userspace view.
 */
bool core_mount_record_filter(const char *mnt_on, const char *mnt_from,
                              const char *fstype, uint32_t *flags_io);

/**
 * Register a runtime-loaded image path (e.g. an injected tweak or dependency)
 * so image/region/symbol stealth hides it dynamically even outside static prefixes.
 */
void core_path_register_hidden_image(const char *path);

/** Clear dynamically registered hidden image paths (for tests). */
void core_path_clear_dynamic_hidden_images(void);

/**
 * Evaluate whether a raw path belongs to an injected tweak, CoreNext, or
 * restricted jailbreak location that must be hidden from image/region queries.
 */
bool core_path_is_hidden_image(const char *path);

/**
 * Return true if `addr` (`addrlen` bytes) targets a loopback / unspecified
 * local dynamic instrumentation listener port (e.g. 27042/27043).
 */
bool core_sockaddr_is_restricted_probe(const void *addr, uint32_t addrlen);

/**
 * In-place scrub of sensitive process flags, ppid, and hidden image/vnode paths
 * inside a kernel `proc_info` response buffer for flavors 2, 3, 8, 9, and 13.
 */
void core_scrub_proc_info(int pid, int self_pid, int flavor, void *buf, int len);

/**
 * Remove CoreNext's own exception handler port (`ozp`) from a MIG
 * `task_get_exception_ports` (3414) reply buffer and coalesce empty slots.
 * Returns true if at least one matching port descriptor was stripped.
 */
bool core_scrub_exc_ports_reply(uint32_t *mw, uint32_t ozp);

/**
 * Normalize security telemetry cookie values matching the `R:...|GS:...` format
 * by clearing `=1` / `:1` anomaly flags to `0` while keeping structure intact.
 * Returns true if `out` received a modified value, false if unchanged.
 */
bool core_sanitize_xs_cookie_value(const char *val, char *out, size_t out_cap);

/** Compute 64-bit FNV-1a hash over `len` bytes of `s`. */
uint64_t core_hash_fnv1a64_n(const char *s, size_t len);

/** Compute 64-bit FNV-1a hash over a NUL-terminated string `s`. */
uint64_t core_hash_fnv1a64(const char *s);

/** Return true if any `/` path component in `path` hashes to `hash`. */
bool core_path_has_component_hash(const char *path, uint64_t hash);

/** Return true if any `/` path component in `path` has at least `prefix_len` bytes hashing to `hash`. */
bool core_path_has_prefix_hash(const char *path, uint64_t hash, size_t prefix_len);

/** Return true if any `sub_len`-byte window inside `path` hashes to `hash`. */
bool core_path_has_substr_hash(const char *path, uint64_t hash, size_t sub_len);

/** Return true if the trailing two `/` components `<dir>/<file>` of `path` hash to `hash`. */
bool core_path_matches_suffix2_hash(const char *path, uint64_t hash);

#endif
