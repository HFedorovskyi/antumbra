#include "common/common.h"

#include <fcntl.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/getsect.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <paths.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <util.h>
#include <ptrauth.h>
#include <os/lock.h>
#include <pthread.h>
#include "../../corenext/src/policy/crash_guard.h"
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/codesign.h>
#include <libjailbreak/jbroot.h>
#include <libjailbreak/hookd.h>
#include <dyldhook/src/dyld_jbinfo.h>
#include "common/hookd_external.h"
#include <choma/CSBlob.h>
#include "litehook.h"
#include "sandbox.h"
#include "common/private.h"
#include "common/inline.h"

bool gFullyDebugged = false;
static void *gLibSandboxHandle;
char *JB_BootUUID = NULL;
char *JB_RootPath = NULL;
char *get_jbroot(void) { return JB_RootPath; }

static char gExecutablePath[PATH_MAX];
static int load_executable_path(void)
{
	char executablePath[PATH_MAX];
	uint32_t bufsize = PATH_MAX;
	if (_NSGetExecutablePath(executablePath, &bufsize) == 0) {
		if (realpath(executablePath, gExecutablePath) != NULL) return 0;
	}
	return -1;
}

static char *JB_SandboxExtensions = NULL;

void consume_tokenized_sandbox_extensions(char *sandboxExtensions)
{
	if (sandboxExtensions[0] == '\0') return;

	char *it = sandboxExtensions;
	char *last = sandboxExtensions;
	while (*(++it) != '\0') {
		if (*it == '|') {
			*it = '\0';
			sandbox_extension_consume(last);
			last = &it[1];
			*it = '|';
		}
	}
	sandbox_extension_consume(last);
}

void *(*sandbox_apply_orig)(void *) = NULL;
void *sandbox_apply_hook(void *a1)
{
	void *r = sandbox_apply_orig(a1);
	consume_tokenized_sandbox_extensions(JB_SandboxExtensions);
	return r;
}

int dyld_hook_routine(void **dyld, int idx, void *hook, void **orig, uint16_t pacSalt)
{
	if (!dyld) return -1;

	uint64_t dyldPacDiversifier = ((uint64_t)dyld & ~(0xFFFFull << 48)) | (0x63FAull << 48);
	void **dyldFuncPtrs = ptrauth_auth_data(*dyld, ptrauth_key_process_independent_data, dyldPacDiversifier);
	if (!dyldFuncPtrs) return -1;

	if (vm_protect(mach_task_self_, (mach_vm_address_t)&dyldFuncPtrs[idx], sizeof(void *), false, VM_PROT_READ | VM_PROT_WRITE) == 0) {
		uint64_t location = (uint64_t)&dyldFuncPtrs[idx];
		uint64_t pacDiversifier = (location & ~(0xFFFFull << 48)) | ((uint64_t)pacSalt << 48);

		*orig = ptrauth_auth_and_resign(dyldFuncPtrs[idx], ptrauth_key_process_independent_code, pacDiversifier, ptrauth_key_function_pointer, 0);
		dyldFuncPtrs[idx] = ptrauth_auth_and_resign(hook, ptrauth_key_function_pointer, 0, ptrauth_key_process_independent_code, pacDiversifier);
		vm_protect(mach_task_self_, (mach_vm_address_t)&dyldFuncPtrs[idx], sizeof(void *), false, VM_PROT_READ);
		return 0;
	}

	return -1;
}

// dlsym calls use __builtin_return_address(0) to determine what library called it
// Since we hook them, if we just call the original function on our own, the return address will always point to systemhook
// Therefore we must ensure the call to the original function is a tail call, which ensures that the stack and lr are restored and the compiler turns the call into a direct branch
// This is done via __attribute__((musttail)), this way __builtin_return_address(0) will point to the original calling library instead of systemhook

static void **gActiveAPIs = NULL;
static void **gAnyDyldObj = NULL;
static void *(*g_cn_dlsym_stealth)(const char *, const void *) = NULL;
static bool (*g_cn_is_hidden)(const char *) = NULL;
static int (*g_cn_dladdr_post)(const void *, void *, int) = NULL;
static bool g_cn_loading_tweaks = false;

static uint32_t (*dyld_image_count_orig)(void *dyld) = NULL;
static const struct mach_header *(*dyld_get_image_header_orig)(void *dyld, uint32_t idx) = NULL;
static intptr_t (*dyld_get_image_slide_orig)(void *dyld, uint32_t idx) = NULL;
static const char *(*dyld_get_image_name_orig)(void *dyld, uint32_t idx) = NULL;
static int (*dyld_dladdr_orig)(void *dyld, const void *addr, Dl_info *info) = NULL;

static os_unfair_lock g_vis_lock = OS_UNFAIR_LOCK_INIT;
static uint32_t g_vis_raw_total = 0;
static uint32_t g_vis_count = 0;
static uint16_t g_vis_map[2048];

static uint32_t cn_map_dyld_index(void *dyld, uint32_t vis_idx, uint32_t *out_vis_cnt)
{
	uint32_t total = dyld_image_count_orig(dyld);
	if (total <= (sizeof(g_vis_map) / sizeof(g_vis_map[0]))) {
		os_unfair_lock_lock(&g_vis_lock);
		if (total != g_vis_raw_total) {
			uint32_t seen = 0;
			for (uint32_t i = 0; i < total; i++) {
				const char *name = dyld_get_image_name_orig(dyld, i);
				if (g_cn_is_hidden && name && g_cn_is_hidden(name)) continue;
				g_vis_map[seen++] = (uint16_t)i;
			}
			g_vis_count = seen;
			g_vis_raw_total = total;
		}
		uint32_t cnt = g_vis_count;
		uint32_t mapped = (vis_idx < cnt) ? (uint32_t)g_vis_map[vis_idx] : UINT32_MAX;
		os_unfair_lock_unlock(&g_vis_lock);
		if (out_vis_cnt) *out_vis_cnt = cnt;
		return mapped;
	}
	uint32_t seen = 0;
	uint32_t mapped = UINT32_MAX;
	for (uint32_t i = 0; i < total; i++) {
		const char *name = dyld_get_image_name_orig(dyld, i);
		if (g_cn_is_hidden && name && g_cn_is_hidden(name)) continue;
		if (seen == vis_idx && mapped == UINT32_MAX) {
			mapped = i;
			if (!out_vis_cnt) return mapped;
		}
		seen++;
	}
	if (out_vis_cnt) *out_vis_cnt = seen;
	return mapped;
}

static uint32_t dyld_image_count_hook(void *dyld)
{
	if (g_cn_loading_tweaks || !g_cn_is_hidden || !dyld_image_count_orig || !dyld_get_image_name_orig) {
		return dyld_image_count_orig ? dyld_image_count_orig(dyld) : 0;
	}
	uint32_t vis = 0;
	(void)cn_map_dyld_index(dyld, UINT32_MAX, &vis);
	return vis;
}

static const struct mach_header *dyld_get_image_header_hook(void *dyld, uint32_t idx)
{
	if (g_cn_loading_tweaks || !g_cn_is_hidden) return dyld_get_image_header_orig(dyld, idx);
	uint32_t raw = cn_map_dyld_index(dyld, idx, NULL);
	return raw == UINT32_MAX ? NULL : dyld_get_image_header_orig(dyld, raw);
}

static intptr_t dyld_get_image_slide_hook(void *dyld, uint32_t idx)
{
	if (g_cn_loading_tweaks || !g_cn_is_hidden) return dyld_get_image_slide_orig(dyld, idx);
	uint32_t raw = cn_map_dyld_index(dyld, idx, NULL);
	return raw == UINT32_MAX ? 0 : dyld_get_image_slide_orig(dyld, raw);
}

static const char *dyld_get_image_name_hook(void *dyld, uint32_t idx)
{
	if (g_cn_loading_tweaks || !g_cn_is_hidden) return dyld_get_image_name_orig(dyld, idx);
	uint32_t raw = cn_map_dyld_index(dyld, idx, NULL);
	return raw == UINT32_MAX ? NULL : dyld_get_image_name_orig(dyld, raw);
}

static int dyld_dladdr_hook(void *dyld, const void *addr, Dl_info *info)
{
	int r = dyld_dladdr_orig(dyld, addr, info);
	if (!g_cn_loading_tweaks && g_cn_dladdr_post) {
		return g_cn_dladdr_post(addr, info, r);
	}
	return r;
}

static uint32_t cn_raw_dyld_count(void) {
	void *obj = gActiveAPIs ? (void *)gActiveAPIs : (void *)gAnyDyldObj;
	return (obj && dyld_image_count_orig) ? dyld_image_count_orig(obj) : _dyld_image_count();
}
static const char *cn_raw_dyld_name(uint32_t idx) {
	void *obj = gActiveAPIs ? (void *)gActiveAPIs : (void *)gAnyDyldObj;
	return (obj && dyld_get_image_name_orig) ? dyld_get_image_name_orig(obj, idx) : _dyld_get_image_name(idx);
}
static const void *cn_raw_dyld_hdr(uint32_t idx) {
	void *obj = gActiveAPIs ? (void *)gActiveAPIs : (void *)gAnyDyldObj;
	return (obj && dyld_get_image_header_orig) ? dyld_get_image_header_orig(obj, idx) : _dyld_get_image_header(idx);
}
static intptr_t cn_raw_dyld_slide(uint32_t idx) {
	void *obj = gActiveAPIs ? (void *)gActiveAPIs : (void *)gAnyDyldObj;
	return (obj && dyld_get_image_slide_orig) ? dyld_get_image_slide_orig(obj, idx) : _dyld_get_image_vmaddr_slide(idx);
}
static int cn_raw_dladdr(const void *addr, void *info) {
	void *obj = gActiveAPIs ? (void *)gActiveAPIs : (void *)gAnyDyldObj;
	return (obj && dyld_dladdr_orig) ? dyld_dladdr_orig(obj, addr, (Dl_info *)info) : dladdr(addr, (Dl_info *)info);
}

void *(*dyld_dlsym_orig)(void *dyld, void *handle, const char *name);
void *dyld_dlsym_hook(void *dyld, void *handle, const char *name)
{
	if (handle == gLibSandboxHandle && !strcmp(name, "sandbox_apply")) {
		// We abuse the fact that libsystem_sandbox will call dlsym to get the sandbox_apply pointer here
		// Because we can just return a different pointer, we avoid doing instruction replacements
		return sandbox_apply_hook;
	}
	if (g_cn_dlsym_stealth && name) {
		void *stealth = g_cn_dlsym_stealth(name, __builtin_return_address(0));
		if (stealth) {
			void *real = dyld_dlsym_orig(dyld, handle, name);
			return real ? stealth : NULL;
		}
	}
	__attribute__((musttail)) return dyld_dlsym_orig(dyld, handle, name);
}

int ptrace_hook(int request, pid_t pid, caddr_t addr, int data)
{
	int r = ptrace_inline(request, pid, addr, data);

	// ptrace works on any process when the caller is unsandboxed,
	// but when the victim process does not have the get-task-allow entitlement,
	// it will fail to set the debug flags, therefore we patch ptrace to manually apply them
	// processes that have tweak injection enabled will have their debug flags already set
	// this is only relevant for ones that don't, e.g. if you disable tweak injection on an app via choicy
	// but still want to be able to attach a debugger to them
	if (r == 0 && (request == PT_ATTACHEXC || request == PT_ATTACH)) {
		jbclient_platform_set_process_debugged(pid, true);
		jbclient_platform_set_process_debugged(getpid(), true);
	}

	return r;
}

#ifndef __arm64e__

// The NECP subsystem is the only thing in the kernel that ever checks CS_VALID on userspace processes (Only on iOS >=16)
// In order to not break system functionality, we need to readd CS_VALID before any of these are invoked

int necp_match_policy_hook(uint8_t *parameters, size_t parameters_size, void *returned_result)
{
	jbclient_cs_revalidate();
	return syscall(SYS_necp_match_policy, parameters, parameters_size, returned_result);
}

int necp_open_hook(int flags)
{
	jbclient_cs_revalidate();
	return syscall(SYS_necp_open, flags);
}

int necp_client_action_hook(int necp_fd, uint32_t action, uuid_t client_id, size_t client_id_len, uint8_t *buffer, size_t buffer_size)
{
	jbclient_cs_revalidate();
	return syscall(SYS_necp_client_action, necp_fd, action, client_id, client_id_len, buffer, buffer_size);
}

int necp_session_open_hook(int flags)
{
	jbclient_cs_revalidate();
	return syscall(SYS_necp_session_open, flags);
}

int necp_session_action_hook(int necp_fd, uint32_t action, uint8_t *in_buffer, size_t in_buffer_length, uint8_t *out_buffer, size_t out_buffer_length)
{
	jbclient_cs_revalidate();
	return syscall(SYS_necp_session_action, necp_fd, action, in_buffer, in_buffer_length, out_buffer, out_buffer_length);
}

// For the userland, there are multiple processes that will check CS_VALID for one reason or another
// As we inject system wide (or at least almost system wide), we can just patch the source of the info though - csops itself
// Additionally we also remove CS_DEBUGGED while we're at it, as on arm64e this also is not set and everything is fine
// That way we have unified behaviour between both arm64 and arm64e

int csops_hook(pid_t pid, unsigned int ops, void *useraddr, size_t usersize)
{
	int rv = syscall(SYS_csops, pid, ops, useraddr, usersize);
	if (rv != 0) return rv;
	if (ops == CS_OPS_STATUS) {
		if (useraddr && usersize == sizeof(uint32_t)) {
			uint32_t* csflag = (uint32_t *)useraddr;
			*csflag |= CS_VALID;
			*csflag &= ~CS_DEBUGGED;
			if (pid == getpid() && gFullyDebugged) {
				*csflag |= CS_DEBUGGED;
			}
		}
	}
	return rv;
}

int csops_audittoken_hook(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, audit_token_t *token)
{
	int rv = syscall(SYS_csops_audittoken, pid, ops, useraddr, usersize, token);
	if (rv != 0) return rv;
	if (ops == CS_OPS_STATUS) {
		if (useraddr && usersize == sizeof(uint32_t)) {
			uint32_t* csflag = (uint32_t *)useraddr;
			*csflag |= CS_VALID;
			*csflag &= ~CS_DEBUGGED;
			if (pid == getpid() && gFullyDebugged) {
				*csflag |= CS_DEBUGGED;
			}
		}
	}
	return rv;
}

#endif

static bool is_excluded_jb_binary(const char *path)
{
	if (jbclient_dopamine_is_jailbroken(NULL)) return true;
	static const char *const kSkipPaths[] = {
		"/Dopamine.app/",
		"/Sileo.app/",
		"/Zebra.app/",
		"/Filza.app/",
		"/NewTerm.app/",
		"/TrollStore",
		"/Geranium.app/",
		"/AppStore.app/",
		"/Books.app/",
		"/Bridge.app/",
		"/Calculator.app/",
		"/Camera.app/",
		"/Clock.app/",
		"/Compass.app/",
		"/Contacts.app/",
		"/FaceTime.app/",
		"/Files.app/",
		"/FindMy.app/",
		"/Fitness.app/",
		"/Freeform.app/",
		"/Health.app/",
		"/Home.app/",
		"/Journal.app/",
		"/Magnifier.app/",
		"/Maps.app/",
		"/Measure.app/",
		"/MobileCal.app/",
		"/MobileMail.app/",
		"/MobileNotes.app/",
		"/MobileSafari.app/",
		"/MobileSlideShow.app/",
		"/MobileSMS.app/",
		"/Music.app/",
		"/Passbook.app/",
		"/Podcasts.app/",
		"/Preferences.app/",
		"/Reminders.app/",
		"/Shortcuts.app/",
		"/Stocks.app/",
		"/Tips.app/",
		"/Translate.app/",
		"/Videos.app/",
		"/VoiceMemos.app/",
		"/Weather.app/",
	};
	for (size_t i = 0; i < sizeof(kSkipPaths) / sizeof(kSkipPaths[0]); i++) {
		if (strstr(path, kSkipPaths[i]) != NULL) return true;
	}
	return false;
}

static const char *cn_jbroot_path(const char *rel, char *buf, size_t cap)
{
	if (!rel || !buf || cap == 0) return NULL;
	const char *root = (JB_RootPath && JB_RootPath[0] == '/') ? JB_RootPath : "/var/jb";
	size_t rlen = strlen(root);
	while (rlen > 1 && root[rlen - 1] == '/') rlen--;
	int n = snprintf(buf, cap, "%.*s%s", (int)rlen, root, rel);
	return (n > 0 && (size_t)n < cap) ? buf : NULL;
}

static bool eval_corenext_guard(core_guard_decision_t *out_dec, core_guard_state_t *out_state, core_inject_eval_t *out_inj)
{
	core_guard_decision_t dec = {
		.use_corenext = false,
		.suppress_tweakloader = false,
		.allow_tweaks = false,
		.state_dirty = false,
		.tier = CORE_GUARD_TIER_OFF,
	};
	if (out_dec) *out_dec = dec;
	if (out_inj) memset(out_inj, 0, sizeof(*out_inj));
	char safe_mode_path[PATH_MAX];
	if (cn_jbroot_path("/basebin/.safe_mode", safe_mode_path, sizeof(safe_mode_path)) &&
	    access(safe_mode_path, F_OK) == 0) {
		return false;
	}
	if (gExecutablePath[0] == '\0' || is_excluded_jb_binary(gExecutablePath)) {
		return false;
	}
	char corenext_path[PATH_MAX];
	if (!cn_jbroot_path("/basebin/CoreNext.dylib", corenext_path, sizeof(corenext_path)) ||
	    access(corenext_path, F_OK) != 0) {
		return false;
	}
	char targets_path[PATH_MAX];
	char defaults_buf[8192];
	defaults_buf[0] = '\0';
	if (cn_jbroot_path("/basebin/corenext_targets.txt", targets_path, sizeof(targets_path))) {
		int fd = open(targets_path, O_RDONLY);
		if (fd >= 0) {
			ssize_t n = read(fd, defaults_buf, sizeof(defaults_buf) - 1);
			close(fd);
			if (n > 0) defaults_buf[n] = '\0';
		}
	}

	char ov_path[PATH_MAX];
	char ov_buf[16384];
	ov_buf[0] = '\0';
	if (cn_jbroot_path("/var/mobile/Library/Preferences/me.fedorovskyi.antumbra.targets.txt", ov_path, sizeof(ov_path))) {
		int fd = open(ov_path, O_RDONLY);
		if (fd >= 0) {
			ssize_t n = read(fd, ov_buf, sizeof(ov_buf) - 1);
			close(fd);
			if (n > 0) ov_buf[n] = '\0';
		}
	}

	if (defaults_buf[0] == '\0' && ov_buf[0] == '\0') {
		return false;
	}

	core_rule_eval_t ev = core_target_rule_eval_layers(defaults_buf, ov_buf[0] ? ov_buf : NULL, gExecutablePath);
	if (ev.mode == CORE_RULE_NONE || ev.mode == CORE_RULE_OFF) {
		return false;
	}

	core_inject_eval_t inj = core_target_inject_eval(ov_buf[0] ? ov_buf : NULL, gExecutablePath);
	if (out_inj) *out_inj = inj;

	dec = core_guard_begin_launch_v2(getenv("HOME"), ev.mode, ev.reset_epoch,
	                                 inj.mode, inj.signature,
	                                 (int64_t)time(NULL), (int32_t)getpid(), out_state);
	if (out_dec) *out_dec = dec;
	return dec.use_corenext;
}

static bool cn_should_hide_loaded_image(const char *path)
{
	if (!path || path[0] == '\0') return false;
	if (gExecutablePath[0] != '\0' && strcmp(path, gExecutablePath) == 0) return false;
	if (strncmp(path, "/System/", 8) == 0) return false;
	if (strncmp(path, "/usr/lib/system/", 16) == 0) return false;
	if (strncmp(path, "/Developer/", 11) == 0) return false;
	if (strcmp(path, "/usr/lib/dyld") == 0) return false;
	return true;
}

static void cn_load_configured_tweaks(const core_inject_eval_t *inj,
                                      void (*set_tweak_loading)(bool),
                                      void (*register_hidden_image)(const char *, uintptr_t))
{
	if (!inj || inj->mode == CORE_INJECT_DISABLED) return;

	uint32_t prev_imgs = cn_raw_dyld_count();
	g_cn_loading_tweaks = true;
	if (set_tweak_loading) set_tweak_loading(true);

	if (inj->mode == CORE_INJECT_ALL) {
		char tl_buf[PATH_MAX];
		const char *tl_path = cn_jbroot_path("/usr/lib/TweakLoader.dylib", tl_buf, sizeof(tl_buf));
		if (tl_path && access(tl_path, F_OK) == 0) {
			void *h = dlopen(tl_path, RTLD_NOW);
			if (h) dlclose(h);
		}
	} else if (inj->mode == CORE_INJECT_CUSTOM && inj->custom_list[0] != '\0') {
		char list_copy[1024];
		strlcpy(list_copy, inj->custom_list, sizeof(list_copy));
		char *cursor = list_copy;
		while (cursor && *cursor != '\0') {
			char *comma = strchr(cursor, ',');
			if (comma) *comma = '\0';
			const char *name = cursor;
			while (*name == ' ' || *name == '\t') name++;
			if (name[0] != '\0' && strchr(name, '/') == NULL && strstr(name, "..") == NULL) {
				char rel[512];
				char full[PATH_MAX];
				int rn = snprintf(rel, sizeof(rel), "/usr/lib/TweakInject/%s", name);
				if (rn > 0 && (size_t)rn < sizeof(rel) &&
				    cn_jbroot_path(rel, full, sizeof(full)) &&
				    access(full, F_OK) == 0) {
					(void)dlopen(full, RTLD_NOW);
				}
			}
			cursor = comma ? (comma + 1) : NULL;
		}
	}

	uint32_t after_imgs = cn_raw_dyld_count();
	for (uint32_t i = prev_imgs; i < after_imgs; i++) {
		const char *nm = cn_raw_dyld_name(i);
		const void *mh = cn_raw_dyld_hdr(i);
		if (cn_should_hide_loaded_image(nm) && register_hidden_image) {
			register_hidden_image(nm, (uintptr_t)mh);
		}
	}

	os_unfair_lock_lock(&g_vis_lock);
	g_vis_raw_total = 0;
	os_unfair_lock_unlock(&g_vis_lock);

	if (set_tweak_loading) set_tweak_loading(false);
	g_cn_loading_tweaks = false;
}

bool should_enable_tweaks(void)
{
	if (access(JBROOT_PATH("/basebin/.safe_mode"), F_OK) == 0) {
		return false;
	}

	char *tweaksDisabledEnv = getenv("DISABLE_TWEAKS");
	if (tweaksDisabledEnv) {
		if (!strcmp(tweaksDisabledEnv, "1")) {
			return false;
		}
	}

	if (jbclient_dopamine_is_jailbroken(NULL)) {
		// Probe whether we are the Dopamine app
		// Only the Dopamine app is allowed to contact this domain
		// In this case we want to disable tweak injection to prevent jailbreak detections etc messing with the app functionality
		return false;
	}

	const char *tweaksDisabledPathSuffixes[] = {
		// System binaries
		"/usr/libexec/xpcproxy",
	};
	for (size_t i = 0; i < sizeof(tweaksDisabledPathSuffixes) / sizeof(const char*); i++) {
		if (string_has_suffix(gExecutablePath, tweaksDisabledPathSuffixes[i])) return false;
	}

	if (__builtin_available(iOS 16.0, *)) {
		// These seem to be problematic on iOS 16+ (dyld gets stuck in a weird way when opening TweakLoader)
		const char *iOS16TweaksDisabledPaths[] = {
			"/usr/libexec/logd",
			"/usr/sbin/notifyd",
			"/usr/libexec/usermanagerd",
		};
		for (size_t i = 0; i < sizeof(iOS16TweaksDisabledPaths) / sizeof(const char*); i++) {
			if (!strcmp(gExecutablePath, iOS16TweaksDisabledPaths[i])) return false;
		}
	}

	return true;
}

int __posix_spawn_hook(pid_t *restrict pid, const char *restrict path, struct _posix_spawn_args_desc *desc, char *const argv[restrict], char * const envp[restrict])
{
	return posix_spawn_hook_shared(pid, path, desc, argv, envp, (void *)__posix_spawn_inline, jbclient_trust_file_by_path, jbclient_platform_set_process_debugged, jbclient_jbsettings_get_double("jetsamMultiplier"));
}

int __posix_spawn_hook_with_filter(pid_t *restrict pid, const char *restrict path, char *const argv[restrict], char * const envp[restrict], struct _posix_spawn_args_desc *desc, int *ret)
{
	*ret = posix_spawn_hook_shared(pid, path, desc, argv, envp, (void *)__posix_spawn_inline, jbclient_trust_file_by_path, jbclient_platform_set_process_debugged, jbclient_jbsettings_get_double("jetsamMultiplier"));
	return 1;
}

int __execve_hook(const char *path, char *const argv[], char *const envp[])
{
	return execve_hook_shared(path, argv, envp, (void *)__execve_inline, jbclient_trust_file_by_path);
}

xpc_object_t copy_entitlements_xpc(void)
{
	pid_t pid = getpid();
	CS_GenericBlob hdr = {0};

	// Get size (will fail with ERANGE)
	if (csops(pid, CS_OPS_ENTITLEMENTS_BLOB, &hdr, sizeof(hdr)) != 0) {
		if (errno != ERANGE) {
			return NULL;
		}
	}

	if (hdr.length <= sizeof(hdr)) {
		// No entitlements
		return NULL;
	}

	// Get blob
	void *buf = malloc(hdr.length);
	if (!buf)
		return NULL;

	if (csops(pid, CS_OPS_ENTITLEMENTS_BLOB, buf, hdr.length) != 0) {
		free(buf);
		return NULL;
	}

	// Skip cs_blob header
	const void *plist = (const uint8_t *)buf + sizeof(CS_GenericBlob);
	size_t plist_size = hdr.length - sizeof(CS_GenericBlob);

	// Convert to XPC dictionary
	xpc_object_t obj = xpc_create_from_plist(plist, plist_size);

	free(buf);

	if (!obj || xpc_get_type(obj) != XPC_TYPE_DICTIONARY) {
		if (obj) xpc_release(obj);
		return NULL;
	}

	return obj;
}

bool process_requires_hookd(void)
{
	xpc_object_t entitlementsXdict = copy_entitlements_xpc();
	if (!entitlementsXdict) return true;

	bool requiresHookd = xpc_dictionary_get_bool(entitlementsXdict, "com.apple.private.cs.debugger") != true;
	xpc_release(entitlementsXdict);
	return requiresHookd;
}

static const struct mach_header_64 *g_dyldMachHeader = NULL;
static pthread_once_t g_dyldMachHeaderOnce = PTHREAD_ONCE_INIT;

static void init_dyld_mach_header(void)
{
	task_dyld_info_data_t dyldInfo;
	uint32_t count = TASK_DYLD_INFO_COUNT;
	kern_return_t kr = task_info(mach_task_self_, TASK_DYLD_INFO, (task_info_t)&dyldInfo, &count);
	if (kr == KERN_SUCCESS) {
		struct dyld_all_image_infos *infos = (struct dyld_all_image_infos *)dyldInfo.all_image_info_addr;
		g_dyldMachHeader = (const struct mach_header_64 *)infos->dyldImageLoadAddress;
	}
}

const struct mach_header_64 *get_dyld_mach_header(void)
{
	pthread_once(&g_dyldMachHeaderOnce, init_dyld_mach_header);
	return g_dyldMachHeader;
}

int parse_dyldhook_jbinfo(char **jbRootPathOut, char **bootUUIDOut, char **sandboxExtensionsOut, bool *fullyDebuggedOut)
{
	// Get dyld header
	const struct mach_header_64 *dyldHeader = get_dyld_mach_header();
	if (!dyldHeader) return -1;

	// Check if dyld LC_UUID contains dopamine magic
	uuid_t dyldUUID;
	if (!_dyld_get_image_uuid((const struct mach_header *)dyldHeader, dyldUUID)) return -2;
	if (!string_has_prefix((char *)dyldUUID, "DOPA")) return -3;

	// If so, get __jbinfo section
	size_t jbInfoSize = 0;
	struct dyld_jbinfo *jbInfo = (struct dyld_jbinfo *)getsectiondata(dyldHeader, "__DATA", "__jbinfo", &jbInfoSize);
	if (!jbInfo) return -4;

	// Check if dyld already performed check-in
	if (jbInfo->state != DYLD_STATE_CHECKED_IN) return -5;

	// If so, parse jbinfo
	if (jbRootPathOut)        *jbRootPathOut        = jbInfo->jbRootPath;
	if (bootUUIDOut)          *bootUUIDOut          = jbInfo->bootUUID;
	if (sandboxExtensionsOut) *sandboxExtensionsOut = jbInfo->sandboxExtensions;
	if (fullyDebuggedOut)     *fullyDebuggedOut     = jbInfo->fullyDebugged;

	return 0;
}

static bool has_indirect_slot_image(void)
{
	uint32_t cnt = _dyld_image_count();
	for (uint32_t i = 0; i < cnt; i++) {
		const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
		if (!mh || mh->magic != MH_MAGIC_64 || (mh->flags & 0x80000000U)) continue;
		const char *name = _dyld_get_image_name(i);
		if (!name || (!strstr(name, ".app/") && !strstr(name, ".framework/"))) continue;
		unsigned long sz = 0;
		const uint8_t *p = getsectiondata(mh, "__TEXT", "__const", &sz);
		if (!p || sz < 8) continue;
		bool has_site = false;
		for (unsigned long off = 0; off + 8 <= sz; off += 4) {
			uint32_t w0 = 0, w1 = 0;
			memcpy(&w0, p + off, 4);
			memcpy(&w1, p + off + 4, 4);
			if (w0 == 0xd4001001U && w1 == 0xd65f03c0U) {
				has_site = true;
				break;
			}
		}
		if (!has_site) continue;
		unsigned long tsz = 0;
		const uint8_t *tp = getsectiondata(mh, "__TEXT", "__text", &tsz);
		if (!tp || tsz < 16) continue;
		for (unsigned long off = 0; off + 16 <= tsz; off += 4) {
			uint32_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
			memcpy(&w0, tp + off, 4);
			memcpy(&w1, tp + off + 4, 4);
			memcpy(&w2, tp + off + 8, 4);
			memcpy(&w3, tp + off + 12, 4);
			if (w3 == 0xd63f0220U && w2 == 0xf9400231U &&
			    (w0 & 0x9f00001fU) == 0x90000011U &&
			    (w1 & 0xffc003ffU) == 0x91000231U) {
				return true;
			}
		}
	}
	return false;
}

__attribute__((constructor)) static void initializer(void)
{
	// Under normal circumstances, dyldhook will have already handled the check-in, so get the check-in information from the __jbinfo section
	// For more information on the check-in process, check the comments in dyldhook
	if (parse_dyldhook_jbinfo(&JB_RootPath, &JB_BootUUID, &JB_SandboxExtensions, &gFullyDebugged) != 0) {
		// If under any circumstances dyldhook has *not* performed a check-in, do it now
		// This code path is taken inside xpcproxy on iOS 16, because launchd apparently no longer passes it a bootstrap port
		if (jbclient_process_checkin(&JB_RootPath, &JB_BootUUID, &JB_SandboxExtensions, &gFullyDebugged, NULL) == 0) {
			consume_tokenized_sandbox_extensions(JB_SandboxExtensions);
		}
		else {
			// If neither dyldhook nor systemhook managed to perform the check-in, something is very wrong and the best thing we can do is bail out
			// Should realistically never happen though
			return;
		}
	}

	// Unset DYLD_INSERT_LIBRARIES, but only if systemhook itself is the only thing contained in it
	// Feeable attempt at making jailbreak detection harder
	const char *dyldInsertLibraries = getenv("DYLD_INSERT_LIBRARIES");
	if (dyldInsertLibraries) {
		if (!strcmp(dyldInsertLibraries, HOOK_DYLIB_PATH)) {
			unsetenv("DYLD_INSERT_LIBRARIES");
		}
	}

	bool cn_have_exec = (load_executable_path() == 0);
	core_guard_decision_t cn_dec;
	core_guard_state_t cn_state;
	core_inject_eval_t cn_inj;
	memset(&cn_dec, 0, sizeof(cn_dec));
	memset(&cn_state, 0, sizeof(cn_state));
	memset(&cn_inj, 0, sizeof(cn_inj));
	bool cn_use = cn_have_exec ? eval_corenext_guard(&cn_dec, &cn_state, &cn_inj) : false;
	bool cn_skip_text_hooks = (cn_use && cn_dec.tier >= CORE_GUARD_TIER_HARDENED && has_indirect_slot_image());

	// On iOS 26+, hooks have to be applied through hookd
	if (__builtin_available(iOS 19.0, *)) {

		// If available, use jbclient_mach_hookd_send_msg inside dyld instead...
		// The reason for this is that dyldhook in itself is fully self contained without calling any external code
		// We want to make sure no external code is invoked when some binary calls vm_protect
		// This is mainly due to the fact if the binary is trying to remove the executable flag of a page our logic depends on, the binary will crash
		// Instrumentation runtimes hook into libsystem in every injected process
		// Alternatively we could also
		// - Implement inline mach_msg* syscalls into systemhook
		// - Refactor all logic involving hookd into it's own library and implement the inline syscalls there
		// But for now this works, the only problem could be something trying to hook a page in dyld itself....
		void *dyld_jbclient_mach_hookd_send_msg = litehook_find_symbol(get_dyld_mach_header(), "_jbclient_mach_hookd_send_msg");
		if (dyld_jbclient_mach_hookd_send_msg) {
			hookd_send_msg = dyld_jbclient_mach_hookd_send_msg;
		}

		if (!cn_skip_text_hooks && process_requires_hookd()) {
			litehook_hook_memory = litehook_hook_memory_hookd;
			litehook_hook_function(mach_vm_protect, mach_vm_protect_fixed);
			init_hookd_external_support();
		}
	}

	// Apply posix_spawn / execve hooks (skip inline __TEXT patches on Hardened targets so DSC hashes stay intact)
	if (__builtin_available(iOS 16.0, *)) {
		if (!cn_skip_text_hooks) {
			litehook_hook_function(__posix_spawn, __posix_spawn_hook);
			litehook_hook_function(__execve,      __execve_hook);
		}
	}
	else {
		// On iOS 15 there is a way to hook posix_spawn and execve without doing instruction replacements
		// Unfortunately Apple decided to remove these in iOS 16 :(

		void **posix_spawn_with_filter = litehook_find_dsc_symbol("/usr/lib/system/libsystem_kernel.dylib", "_posix_spawn_with_filter");
		void **execve_with_filter      = litehook_find_dsc_symbol("/usr/lib/system/libsystem_kernel.dylib", "_execve_with_filter");

		*posix_spawn_with_filter = __posix_spawn_hook_with_filter;
		*execve_with_filter      = __execve_hook;
	}

	// Hook the dyld_shared_cache __fcntl to jump to the dyld __fcntl instead
	// This makes it so that library validation is also bypassed if someone calls fcntl in userspace to attach a signature manually
	if (!cn_skip_text_hooks) {
		void *dyld___fcntl = litehook_find_symbol(get_dyld_mach_header(), "___fcntl");
		extern int __fcntl(int fd, int op, ... /* arg */ );
		litehook_hook_function(__fcntl, dyld___fcntl);
	}

	// Initialize stuff neccessary for sandbox_apply hook
	gLibSandboxHandle = dlopen("/usr/lib/libsandbox.1.dylib", RTLD_FIRST | RTLD_LOCAL | RTLD_LAZY);
	sandbox_apply_orig = dlsym(gLibSandboxHandle, "sandbox_apply");

	// Apply dyld hooks
	void ***gDyldPtr = litehook_find_dsc_symbol("/usr/lib/system/libdyld.dylib", "__ZN5dyld45gDyldE");
	if (gDyldPtr) {
		// TODO: Maybe we can just rebind sandbox_apply instead?
		gAnyDyldObj = *gDyldPtr;
		dyld_hook_routine(*gDyldPtr, 17, (void *)&dyld_dlsym_hook, (void **)&dyld_dlsym_orig, 0x839D);
	} else {
		void ***gAPIsPtr = litehook_find_dsc_symbol("/usr/lib/system/libdyld.dylib", "__ZN5dyld45gAPIsE");
		if (gAPIsPtr) {
			gActiveAPIs = *gAPIsPtr;
			gAnyDyldObj = *gAPIsPtr;
			dyld_hook_routine(gActiveAPIs, 16, (void *)&dyld_dlsym_hook, (void **)&dyld_dlsym_orig, 0x839D);
		}
	}

#ifdef __arm64e__
	// Since pages have been modified in this process, we need to load forkfix to ensure forking will work
	// Optimization: If the process cannot fork at all due to sandbox, we don't need to do anything
	if (!cn_skip_text_hooks && sandbox_check(getpid(), "process-fork", SANDBOX_CHECK_NO_REPORT, NULL) == 0) {
		dlopen(JBROOT_PATH("/basebin/forkfix.dylib"), RTLD_NOW);
	}
#endif

	if (cn_have_exec) {
		// Load rootlesshooks / watchdoghook when neccessary
		if (!strcmp(gExecutablePath, "/usr/sbin/cfprefsd") ||
			!strcmp(gExecutablePath, "/System/Library/CoreServices/SpringBoard.app/SpringBoard") ||
			!strcmp(gExecutablePath, "/usr/libexec/lsd")) {
			dlopen(JBROOT_PATH("/basebin/rootlesshooks.dylib"), RTLD_NOW);
		}
		else if (!strcmp(gExecutablePath, "/usr/libexec/watchdogd")) {
			dlopen(JBROOT_PATH("/basebin/watchdoghook.dylib"), RTLD_NOW);
		}

		// ptrace hook to allow attaching a debugger to processes that systemhook did not inject into
		// e.g. allows attaching debugserver to an app where tweak injection has been disabled via choicy
		// since we want to keep hooks minimal and debugserver is the only thing I can think of that would
		// call ptrace and expect it to allow invalid pages, we only hook it in debugserver
		// this check is a bit shit since we rely on the name of the binary, but who cares ¯\_(ツ)_/¯
		if (!cn_skip_text_hooks && string_has_suffix(gExecutablePath, "/debugserver")) {
			litehook_hook_function(ptrace, ptrace_hook);
		}

#ifndef __arm64e__
		if (!cn_skip_text_hooks) {
			// On arm64, writing to executable pages removes CS_VALID from the csflags of the process
			// These hooks are neccessary to get the system to behave with this (since multiple system APIs check for CS_VALID and produce failures if it's not set)
			// They are ugly but needed
			litehook_hook_function(csops, csops_hook);
			litehook_hook_function(csops_audittoken, csops_audittoken_hook);
			if (__builtin_available(iOS 16.0, *)) {
				litehook_hook_function(necp_match_policy, necp_match_policy_hook);
				litehook_hook_function(necp_open, necp_open_hook);
				litehook_hook_function(necp_client_action, necp_client_action_hook);
				litehook_hook_function(necp_session_open, necp_session_open_hook);
				litehook_hook_function(necp_session_action, necp_session_action_hook);
			}
		}
#endif
		// Load CoreNext stealth-shim when configured, otherwise honor guard suppression or stock TweakLoader.dylib
		if (cn_use) {
			bool want_tweaks = cn_dec.allow_tweaks && should_enable_tweaks();
			unsetenv("DYLD_INSERT_LIBRARIES");
			unsetenv("DISABLE_TWEAKS");
			unsetenv("_MSSafeMode");
			unsetenv("_SafeMode");
			setenv("__CN_TIER", core_guard_tier_name(cn_dec.tier), 1);
			if (JB_RootPath && JB_RootPath[0] == '/') {
				setenv("__CN_JB_ROOT", JB_RootPath, 1);
			}
			setenv("__CN_DYLD_MODE", gActiveAPIs ? "gAPIs" : (gAnyDyldObj ? "gDyld" : "none"), 1);
			if (cn_state.start_sec > 0) {
				char start_buf[32];
				snprintf(start_buf, sizeof(start_buf), "%lld", (long long)cn_state.start_sec);
				setenv("__CN_GUARD_START", start_buf, 1);
			}
			char corenext_dylib_path[PATH_MAX];
			const char *cn_load_path = cn_jbroot_path("/basebin/CoreNext.dylib", corenext_dylib_path, sizeof(corenext_dylib_path));
			void *cnHandle = cn_load_path ? dlopen(cn_load_path, RTLD_NOW) : NULL;
			unsetenv("__CN_TIER");
			unsetenv("__CN_JB_ROOT");
			unsetenv("__CN_DYLD_MODE");
			unsetenv("__CN_GUARD_START");
			if (cnHandle) {
				void *(*sym_fn)(void *, void *, const char *) = (void *(*)(void *, void *, const char *))dyld_dlsym_orig;
				void *dyld_this = (void *)gAnyDyldObj;
				void (*set_shim_range)(uintptr_t, uintptr_t) = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_set_shim_range") : dlsym(cnHandle, "core_next_set_shim_range");
				if (set_shim_range) {
					Dl_info sh_di;
					if (dladdr((const void *)dyld_dlsym_hook, &sh_di) && sh_di.dli_fbase) {
						unsigned long text_sz = 0;
						const uint8_t *text_sec = getsegmentdata((const struct mach_header_64 *)sh_di.dli_fbase, "__TEXT", &text_sz);
						uintptr_t end_va = (text_sec && text_sz) ? ((uintptr_t)sh_di.dli_fbase + (uintptr_t)text_sz) : ((uintptr_t)sh_di.dli_fbase + 0x40000ULL);
						set_shim_range((uintptr_t)sh_di.dli_fbase, end_va);
					}
				}
				void (*set_dyld_raws)(uint32_t (*)(void), const char *(*)(uint32_t), const void *(*)(uint32_t), intptr_t (*)(uint32_t), int (*)(const void *, void *)) =
					(sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_set_dyld_raws") : dlsym(cnHandle, "core_next_set_dyld_raws");
				g_cn_is_hidden = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_is_hidden_image") : dlsym(cnHandle, "core_next_is_hidden_image");
				g_cn_dladdr_post = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_dladdr_post") : dlsym(cnHandle, "core_next_dladdr_post");
				if (gActiveAPIs && set_dyld_raws && g_cn_is_hidden && g_cn_dladdr_post) {
					dyld_hook_routine(gActiveAPIs, 2, (void *)&dyld_image_count_hook, (void **)&dyld_image_count_orig, 0x2020);
					dyld_hook_routine(gActiveAPIs, 3, (void *)&dyld_get_image_header_hook, (void **)&dyld_get_image_header_orig, 0x4BF5);
					dyld_hook_routine(gActiveAPIs, 4, (void *)&dyld_get_image_slide_hook, (void **)&dyld_get_image_slide_orig, 0x7D2D);
					dyld_hook_routine(gActiveAPIs, 5, (void *)&dyld_get_image_name_hook, (void **)&dyld_get_image_name_orig, 0x0586);
					dyld_hook_routine(gActiveAPIs, 12, (void *)&dyld_dladdr_hook, (void **)&dyld_dladdr_orig, 0x3DC1);
					set_dyld_raws(cn_raw_dyld_count, cn_raw_dyld_name, cn_raw_dyld_hdr, cn_raw_dyld_slide, cn_raw_dladdr);
				}
				if (!cn_skip_text_hooks) {
					void *raw_acc = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_raw_hook_access") : dlsym(cnHandle, "core_next_raw_hook_access");
					void *raw_st = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_raw_hook_stat") : dlsym(cnHandle, "core_next_raw_hook_stat");
					void *raw_lst = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_raw_hook_lstat") : dlsym(cnHandle, "core_next_raw_hook_lstat");
					void *raw_rl = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_raw_hook_readlink") : dlsym(cnHandle, "core_next_raw_hook_readlink");
					if (raw_acc) litehook_hook_function((void *)access, raw_acc);
					if (raw_st) litehook_hook_function((void *)stat, raw_st);
					if (raw_lst) litehook_hook_function((void *)lstat, raw_lst);
					if (raw_rl) litehook_hook_function((void *)readlink, raw_rl);
				}
				g_cn_dlsym_stealth = (sym_fn && dyld_this) ? sym_fn(dyld_this, cnHandle, "core_next_dlsym_stealth") : dlsym(cnHandle, "core_next_dlsym_stealth");
				if (want_tweaks) {
					void (*set_tweak_loading)(bool) = (sym_fn && dyld_this)
						? sym_fn(dyld_this, cnHandle, "core_next_set_tweak_loading")
						: dlsym(cnHandle, "core_next_set_tweak_loading");
					void (*register_hidden_image)(const char *, uintptr_t) = (sym_fn && dyld_this)
						? sym_fn(dyld_this, cnHandle, "core_next_register_hidden_image")
						: dlsym(cnHandle, "core_next_register_hidden_image");
					cn_load_configured_tweaks(&cn_inj, set_tweak_loading, register_hidden_image);
				}
			}
		}
		else if (cn_dec.suppress_tweakloader) {
			unsetenv("DYLD_INSERT_LIBRARIES");
			unsetenv("DISABLE_TWEAKS");
			unsetenv("_MSSafeMode");
			unsetenv("_SafeMode");
		}
		else if (should_enable_tweaks()) {
			char tl_buf[PATH_MAX];
			const char *tweakLoaderPath = cn_jbroot_path("/usr/lib/TweakLoader.dylib", tl_buf, sizeof(tl_buf));
			if (tweakLoaderPath && access(tweakLoaderPath, F_OK) == 0) {
				void *tweakLoaderHandle = dlopen(tweakLoaderPath, RTLD_NOW);
				if (tweakLoaderHandle != NULL) {
					dlclose(tweakLoaderHandle);
				}
			}
		}

#ifndef __arm64e__
		if (!cn_skip_text_hooks) {
			// Feeable attempt at adding back CS_VALID
			jbclient_cs_revalidate();
		}
#endif
	}
}