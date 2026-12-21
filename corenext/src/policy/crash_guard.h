#ifndef CORE_NEXT_CRASH_GUARD_H
#define CORE_NEXT_CRASH_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CORE_GUARD_ALIVE_SECONDS 10
#define CORE_GUARD_MAX_STRIKES   2U
#define CORE_GUARD_VERSION       1U

typedef enum {
    CORE_RULE_NONE = 0,
    CORE_RULE_AUTO = 1,
    CORE_RULE_STANDARD = 2,
    CORE_RULE_HARDENED = 3,
    CORE_RULE_OFF = 4
} core_rule_mode_t;

typedef enum {
    CORE_GUARD_TIER_OFF = 0,
    CORE_GUARD_TIER_STANDARD = 1,
    CORE_GUARD_TIER_HARDENED = 2
} core_guard_tier_t;

typedef enum {
    CORE_INJECT_DISABLED = 0,
    CORE_INJECT_ALL = 1,
    CORE_INJECT_CUSTOM = 2
} core_inject_mode_t;

typedef struct {
    uint32_t version;
    core_guard_tier_t tier;
    core_rule_mode_t last_rule;
    uint32_t strikes;
    uint32_t healthy;
    uint32_t blocked;
    int64_t start_sec;
    int64_t alive_sec;
    int64_t reset_epoch;
    int32_t last_pid;
    char reason[64];
    uint32_t tweaks_blocked;
    core_inject_mode_t last_inject;
    uint32_t last_inject_sig;
} core_guard_state_t;

typedef struct {
    core_rule_mode_t mode;
    int64_t reset_epoch;
} core_rule_eval_t;

typedef struct {
    core_inject_mode_t mode;
    uint32_t signature;
    char custom_list[1024];
} core_inject_eval_t;

typedef struct {
    bool use_corenext;
    bool suppress_tweakloader;
    bool allow_tweaks;
    bool state_dirty;
    core_guard_tier_t tier;
} core_guard_decision_t;

/* Pure-C target rules parser (supports plain, !, @off:, @standard:, @hardened:, @auto:). */
core_rule_mode_t core_target_rule_eval_buf(const char *buf, const char *exec_path);

/* Layered evaluation merging system defaults + user Preferences overrides (+ @disabled/@default:/@reset_epoch:). */
core_rule_eval_t core_target_rule_eval_layers(const char *defaults_buf,
                                              const char *overrides_buf,
                                              const char *exec_path);

/* Evaluate per-target tweak injection directives (@inject:all:<pat>, @inject:custom:<pat>:<csv>). */
core_inject_eval_t core_target_inject_eval(const char *overrides_buf, const char *exec_path);

const char *core_guard_tier_name(core_guard_tier_t tier);
const char *core_rule_mode_name(core_rule_mode_t rule);
const char *core_inject_mode_name(core_inject_mode_t mode);

void core_guard_state_init(core_guard_state_t *st);
bool core_guard_parse(const char *buf, core_guard_state_t *out);
bool core_guard_format(const core_guard_state_t *st, char *out, size_t out_cap);

/* Pure state machine transitions (unit-testable without disk I/O). */
core_guard_decision_t core_guard_evaluate_launch(core_guard_state_t *st,
                                                 core_rule_mode_t rule,
                                                 int64_t now_sec,
                                                 int32_t pid);

core_guard_decision_t core_guard_evaluate_launch_ex(core_guard_state_t *st,
                                                    core_rule_mode_t rule,
                                                    int64_t reset_epoch,
                                                    int64_t now_sec,
                                                    int32_t pid);

core_guard_decision_t core_guard_evaluate_launch_v2(core_guard_state_t *st,
                                                    core_rule_mode_t rule,
                                                    int64_t reset_epoch,
                                                    core_inject_mode_t inject_mode,
                                                    uint32_t inject_sig,
                                                    int64_t now_sec,
                                                    int32_t pid);

bool core_guard_mark_alive_state(core_guard_state_t *st,
                                 int64_t launch_start_sec,
                                 int32_t pid,
                                 int64_t now_sec);

bool core_guard_build_path(const char *home_dir, char *out, size_t out_cap);

#ifndef _WIN32
bool core_guard_load_file(const char *path, core_guard_state_t *out);
bool core_guard_save_file(const char *path, const core_guard_state_t *st);
core_guard_decision_t core_guard_begin_launch(const char *home_dir,
                                              core_rule_mode_t rule,
                                              int64_t now_sec,
                                              int32_t pid,
                                              core_guard_state_t *out_state);
core_guard_decision_t core_guard_begin_launch_ex(const char *home_dir,
                                                 core_rule_mode_t rule,
                                                 int64_t reset_epoch,
                                                 int64_t now_sec,
                                                 int32_t pid,
                                                 core_guard_state_t *out_state);
core_guard_decision_t core_guard_begin_launch_v2(const char *home_dir,
                                                 core_rule_mode_t rule,
                                                 int64_t reset_epoch,
                                                 core_inject_mode_t inject_mode,
                                                 uint32_t inject_sig,
                                                 int64_t now_sec,
                                                 int32_t pid,
                                                 core_guard_state_t *out_state);
bool core_guard_mark_alive_file(const char *home_dir,
                                int64_t launch_start_sec,
                                int32_t pid,
                                int64_t now_sec);
#endif

#endif
