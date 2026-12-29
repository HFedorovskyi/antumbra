#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "../include/core_config.h"
#include "../src/adapters/guard_sink_adapter.h"
#include "../src/adapters/integrity_adapter.h"
#include "../src/hook/macho_rebind.h"
#include "../src/hook/pointer_stealth.h"
#include "../src/hook/slot_redirector.h"
#include "../src/policy/crash_guard.h"
#include "../src/policy/path_norm.h"
#include "../src/policy/sysctl_tracker.h"
#include "../src/policy/vm_guard.h"
#include "../src/svc/svc_engine.h"

static long mock_container_readlink(const char *path, char *buf, size_t cap, void *ctx) {
    (void)ctx;
    struct {
        const char *link;
        const char *target;
    } table[] = {
        {"/private/var/mobile/Containers/Data/Application/1234/tmp/sym_root", "/"},
        {"/private/var/mobile/Containers/Data/Application/1234/tmp/sym_jb", "/var/jb"},
        {"/private/var/mobile/Containers/Data/Application/1234/tmp/sub/rel_hop", "../sym_root"},
        {"/var/tmp/chain_a", "/var/tmp/chain_b"},
        {"/var/tmp/chain_b", "/private/preboot/dopamine-test/procursus"},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strcmp(path, table[i].link) == 0) {
            size_t n = strlen(table[i].target);
            if (n >= cap) return -1;
            memcpy(buf, table[i].target, n);
            return (long)n;
        }
    }
    return -1;
}

static void test_path_norm_and_mounts(void) {
    char out[256];

    assert(core_path_normalize("/System/Library/PrivateFrameworks/../../../System/Cryptexes/../../private/preboot",
                               out, sizeof(out)));
    assert(strcmp(out, "/private/preboot") == 0);
    assert(core_path_is_restricted("/System/Library/PrivateFrameworks/../../../System/Cryptexes/../../private/preboot"));
    assert(!core_path_is_restricted("/private/preboot/Cryptexes/OS"));
    assert(core_path_is_restricted("/private/preboot/Cryptexes/../9B48/dopamine-ktpz2o/procursus"));

    assert(core_path_normalize("///var//mobile/../jb/./usr/bin/", out, sizeof(out)));
    assert(strcmp(out, "/var/jb/usr/bin") == 0);
    assert(core_path_is_restricted("///var//mobile/../jb/./usr/bin/"));

    assert(core_path_is_restricted("/private/var/containers/Bundle/Application/Shadow.framework/Shadow"));
    assert(core_path_is_restricted("/var/mobile/Library/Preferences/me.jjolano.shadow.plist"));
    assert(core_path_is_restricted("/private/var/mobile/Library/Preferences/com.opa334.Dopamine-roothide.plist"));
    assert(core_path_is_restricted("/var/mobile/Library/Preferences/ABPattern"));
    assert(!core_path_is_restricted("/var/mobile/Library/Preferences/com.apple.UIKit.plist"));
    assert(!core_path_is_restricted("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"));
    assert(!core_path_is_restricted("/private/var/mobile/Containers/Data/Application/1234/Library/Caches/test"));

    /* Container and /tmp symlink traversal resolution */
    assert(core_path_resolve_symlinks(
        "/private/var/mobile/Containers/Data/Application/1234/tmp/sym_root/var/jb",
        mock_container_readlink, NULL, out, sizeof(out)));
    assert(strcmp(out, "/var/jb") == 0);
    assert(core_path_is_restricted_resolved(
        "/private/var/mobile/Containers/Data/Application/1234/tmp/sym_root/var/jb",
        mock_container_readlink, NULL));
    assert(!core_path_is_restricted_resolved(
        "/private/var/mobile/Containers/Data/Application/1234/tmp/sym_root/dev/null",
        mock_container_readlink, NULL));
    assert(core_path_is_restricted_resolved(
        "/private/var/mobile/Containers/Data/Application/1234/tmp/sym_jb/usr/bin",
        mock_container_readlink, NULL));
    assert(core_path_is_restricted_resolved(
        "/private/var/mobile/Containers/Data/Application/1234/tmp/sub/rel_hop/var/jb",
        mock_container_readlink, NULL));
    assert(core_path_is_restricted_resolved(
        "/var/tmp/chain_a/bin/bash",
        mock_container_readlink, NULL));
    core_path_set_readlink_fn(mock_container_readlink, NULL);
    assert(core_path_is_restricted(
        "/private/var/mobile/Containers/Data/Application/1234/tmp/sym_root/var/jb"));
    core_path_set_readlink_fn(NULL, NULL);

    uint32_t flags = 0;
    assert(!core_mount_record_filter("/usr/lib",
                                     "/private/preboot/abc/dopamine-ktpz2o/procursus/basebin/.fakelib",
                                     "bindfs", &flags));
    assert(!core_mount_record_filter("/private/preboot", "/dev/disk1s6", "apfs", &flags));
    assert(core_mount_record_filter("/", "/dev/disk1s1", "apfs", &flags));
    assert((flags & CORE_MNT_RDONLY) != 0);
}

static void test_sysctl_tracker(void) {
    core_sysctl_tracker_t t;
    core_sysctl_tracker_init(&t);

    int boot_oid[2] = {1, 42};
    core_sysctl_record_oid(&t, "kern.bootargs", boot_oid, 2);
    assert(core_sysctl_classify(&t, boot_oid, 2, 1234) == CORE_SYSCTL_SPOOF_EMPTY_STR);

    int mac_oid[3] = {500, 12, 3};
    core_sysctl_record_oid(&t, "security.mac.proc_enforce", mac_oid, 3);
    assert(core_sysctl_classify(&t, mac_oid, 3, 1234) == CORE_SYSCTL_DENY_ENOENT);

    int dev_oid[4] = {10, 2, 3, 4};
    core_sysctl_record_oid(&t, "security.mac.amfi.developer_mode_status", dev_oid, 4);
    assert(core_sysctl_classify(&t, dev_oid, 4, 1234) == CORE_SYSCTL_SPOOF_ZERO_INT);

    int dev_res_oid[4] = {10, 2, 3, 5};
    core_sysctl_record_oid(&t, "security.mac.amfi.developer_mode_resolved", dev_res_oid, 4);
    assert(core_sysctl_classify(&t, dev_res_oid, 4, 1234) == CORE_SYSCTL_SPOOF_ZERO_INT);

    int env_log_oid[4] = {10, 2, 3, 6};
    core_sysctl_record_oid(&t, "security.mac.amfi.launch_env_logging", env_log_oid, 4);
    assert(core_sysctl_classify(&t, env_log_oid, 4, 1234) == CORE_SYSCTL_SPOOF_ZERO_INT);

    int proc_mib[4] = {1, 14, 1, 9962};
    assert(core_sysctl_classify(&t, proc_mib, 4, 9962) == CORE_SYSCTL_SCRUB_P_LTRACED);
    assert(core_sysctl_classify(&t, proc_mib, 4, 1000) == CORE_SYSCTL_ALLOW);
}

static void test_vm_guard(void) {
    core_vm_guard_t g;
    core_vm_guard_init(&g);
    assert(core_vm_guard_add_code_range(&g, 0x104ea4000ULL, 0x400000ULL));

    assert(!core_vm_guard_allow_protect(&g, 0x104ea4000ULL, 0x4000ULL,
                                        CORE_VM_PROT_READ | CORE_VM_PROT_WRITE | CORE_VM_PROT_EXECUTE,
                                        true));
    assert(core_vm_guard_allow_protect(&g, 0x104ea4000ULL, 0x4000ULL,
                                       CORE_VM_PROT_READ | CORE_VM_PROT_EXECUTE,
                                       true));
    core_vm_guard_enter_internal(&g);
    assert(core_vm_guard_allow_protect(&g, 0x104ea4000ULL, 0x4000ULL,
                                       CORE_VM_PROT_READ | CORE_VM_PROT_WRITE | CORE_VM_PROT_EXECUTE,
                                       true));
    core_vm_guard_leave_internal(&g);
    assert(!core_vm_guard_allow_protect(&g, 0x104ea4000ULL, 0x4000ULL,
                                        CORE_VM_PROT_WRITE, true));
}

static void test_slot_redirector(void) {
    uint32_t text[4] = {
        0xa9bf7bfdU,
        CORE_ARM64_SVC_0,
        CORE_ARM64_SVC_80,
        CORE_ARM64_RET,
    };
    core_svc_hit_t svc_hits[8];
    size_t nsvc = core_scan_svc_instructions((const uint8_t *)text, sizeof(text), svc_hits, 8);
    assert(nsvc == 2);
    assert(svc_hits[0].offset == 4 && svc_hits[0].is_svc_0 == true);
    assert(svc_hits[1].offset == 8 && svc_hits[1].is_svc_0 == false);

    assert(core_arm64_insn_reloc_safe(text[0]) == true);
    assert(core_arm64_insn_reloc_safe(text[3]) == false);
    assert(core_arm64_insn_reloc_safe(0x14000010U) == false);

    uint64_t gadget = 0x00000001a1230b3cULL;
    uint64_t slots_buf[4] = {
        0x0000000100001000ULL,
        gadget,
        0x12340001a1230b3cULL,
        0xdeadbeefULL,
    };
    core_data_slot_hit_t dhits[4];
    size_t nd = core_scan_dsc_data_slots((const uint8_t *)slots_buf, sizeof(slots_buf),
                                         &gadget, 1, 0x00007fffffffffffULL, dhits, 4);
    assert(nd == 2);
    assert(dhits[0].slot_offset == 8);
    assert(dhits[1].slot_offset == 16);

    core_slot_patch_record_t rec;
    uint64_t my_disp = 0x0000000108001234ULL;
    assert(core_apply_data_slot_redirect(&slots_buf[1], gadget, my_disp, &rec));
    assert(slots_buf[1] == my_disp);
    core_rollback_data_slot_redirect(&rec);
    assert(slots_buf[1] == gadget);

    /* Synthetic svc#0+cset code buffer: 5 cluster sites + 1 far trailing site */
    size_t syn_len = 0x30000;
    uint8_t *syn = (uint8_t *)calloc(1, syn_len);
    assert(syn != NULL);
    size_t syn_offs[6] = { 0x1000, 0x1800, 0x2000, 0x2600, 0x2900, 0x28000 };
    for (size_t i = 0; i < 6; i++) {
        uint32_t s_insn = CORE_ARM64_SVC_0;
        uint32_t c_insn = 0x1a9f37e8U;
        memcpy(syn + syn_offs[i], &s_insn, 4);
        memcpy(syn + syn_offs[i] + 4, &c_insn, 4);
    }
    core_svc_hit_t syn_hits[16];
    size_t syn_n = core_scan_svc_instructions(syn, syn_len, syn_hits, 16);
    assert(syn_n == 6);
    size_t picked[6] = {0};
    size_t np = core_svc_select_svc0_cluster(syn, syn_len, syn_hits, syn_n, picked, 4);
    assert(np == 4);
    assert(picked[0] == syn_offs[1] && picked[1] == syn_offs[2] &&
           picked[2] == syn_offs[3] && picked[3] == syn_offs[4]);
    free(syn);
}

static void test_pointer_stealth_and_diag_ring(void) {
    assert(CORE_STEALTH_MAX_SYMS == 128);
    core_pointer_stealth_t ps;
    core_pointer_stealth_init(&ps);
    assert(core_pointer_stealth_register(&ps, "xpc_pipe_routine_with_flags",
                                         0x22b8044e4ULL, 0x11647b770ULL,
                                         "/usr/lib/system/libxpc.dylib", 0x22b7e0000ULL));
    const core_stealth_sym_t *by_name = core_pointer_stealth_lookup_name(&ps, "xpc_pipe_routine_with_flags");
    assert(by_name && by_name->orig_addr == 0x22b8044e4ULL);
    const core_stealth_sym_t *by_hook = core_pointer_stealth_lookup_hook(&ps, 0x11647b770ULL);
    assert(by_hook && strcmp(by_hook->spoof_fname, "/usr/lib/system/libxpc.dylib") == 0);

    core_diag_ring_t ring;
    core_diag_ring_init(&ring);
    char msg[64];
    for (int i = 0; i < 300; i++) {
        snprintf(msg, sizeof(msg), "evt-%d", i);
        core_diag_ring_push(&ring, msg);
    }
    char out[16][CORE_DIAG_LINE_MAX];
    size_t got = core_diag_ring_snapshot(&ring, out, 16);
    assert(got == 16);
    assert(strcmp(out[0], "evt-284") == 0);
    assert(strcmp(out[15], "evt-299") == 0);
}

static void *synth_lookup(const char *sym, void *ctx) {
    uintptr_t rep = *(uintptr_t *)ctx;
    return strcmp(sym, "_access") == 0 ? (void *)rep : NULL;
}

static bool synth_store(uintptr_t slot, void *rep, void *ctx) {
    (void)ctx;
    void **cell = (void **)slot;
    if (*cell == rep) return false;
    *cell = rep;
    return true;
}

static void *addr_lookup_test(uintptr_t addr, void *ctx) {
    struct { uintptr_t orig; void *rep; } *ac = ctx;
    return addr == ac->orig ? ac->rep : NULL;
}

static void test_macho_rebind_and_integrity_uuid(void) {
    /* Synthetic Mach-O 64 with __TEXT, __DATA (1 GOT slot), LC_UUID, LC_DYLD_INFO */
    uint8_t image[8192];
    memset(image, 0, sizeof(image));

    core_mach_header64_t *mh = (core_mach_header64_t *)image;
    mh->magic = CORE_MH_MAGIC_64;
    mh->ncmds = 4;

    uint8_t *lc = image + sizeof(*mh);
    core_segment64_t *text = (core_segment64_t *)lc;
    text->cmd = CORE_LC_SEGMENT_64;
    text->cmdsize = sizeof(*text);
    memcpy(text->segname, "__TEXT", 6);
    text->vmaddr = 0;
    text->vmsize = 4096;
    text->fileoff = 0;
    text->filesize = 4096;
    lc += sizeof(*text);

    core_segment64_t *data_seg = (core_segment64_t *)lc;
    data_seg->cmd = CORE_LC_SEGMENT_64;
    data_seg->cmdsize = sizeof(*data_seg);
    memcpy(data_seg->segname, "__DATA", 6);
    data_seg->vmaddr = 4096;
    data_seg->vmsize = 4096;
    data_seg->fileoff = 4096;
    data_seg->filesize = 4096;
    lc += sizeof(*data_seg);

    core_uuid_lc_t *u = (core_uuid_lc_t *)lc;
    u->cmd = CORE_LC_UUID;
    u->cmdsize = sizeof(*u);
    uint8_t pl_uuid[16] = { 0x1d, 0xf2, 0xb2, 0x56, 0x70, 0x76, 0x31, 0x12,
                          0x87, 0x3b, 0x19, 0x91, 0xb6, 0x67, 0x91, 0xda };
    memcpy(u->uuid, pl_uuid, 16);
    lc += sizeof(*u);

    core_dyld_info_lc_t *di = (core_dyld_info_lc_t *)lc;
    di->cmd = CORE_LC_DYLD_INFO_ONLY;
    di->cmdsize = sizeof(*di);
    di->bind_off = 5120;
    di->bind_size = 16;
    lc += sizeof(*di);
    mh->sizeofcmds = (uint32_t)(lc - (image + sizeof(*mh)));

    /* Bind stream: SET_SYMBOL("_access"), SET_SEGMENT_AND_OFFSET(seg=1, off=0), DO_BIND, DONE */
    uint8_t *bs = image + 5120;
    size_t bi = 0;
    bs[bi++] = 0x40;
    memcpy(bs + bi, "_access\0", 8);
    bi += 8;
    bs[bi++] = 0x71; /* seg 1 */
    bs[bi++] = 0x00; /* offset 0 */
    bs[bi++] = 0x90; /* DO_BIND */
    bs[bi++] = 0x00; /* DONE */
    di->bind_size = (uint32_t)bi;

    uintptr_t orig_val = 0x11112222ULL;
    uintptr_t rep_val = 0xdeadbeefcafeULL;
    memcpy(image + 4096, &orig_val, sizeof(orig_val));

    uint32_t rebound = core_rebind_image(image, synth_lookup, synth_store, &rep_val);
    assert(rebound == 1);
    uintptr_t got_after = 0;
    memcpy(&got_after, image + 4096, sizeof(got_after));
    assert(got_after == rep_val);

    /* Bind stream with positive/negative SLEB128 addends and reset to 0 */
    bi = 0;
    bs[bi++] = 0x40;
    memcpy(bs + bi, "_access\0", 8);
    bi += 8;
    bs[bi++] = 0x71; /* seg 1 */
    bs[bi++] = 0x00; /* offset 0 */
    /* addend = +0x983d5500 -> SLEB128: 80 aa f5 c1 09 */
    bs[bi++] = 0x60;
    bs[bi++] = 0x80; bs[bi++] = 0xaa; bs[bi++] = 0xf5; bs[bi++] = 0xc1; bs[bi++] = 0x09;
    bs[bi++] = 0x90; /* DO_BIND at offset 0 */
    /* addend = -0x1000 -> SLEB128: 80 60 */
    bs[bi++] = 0x60;
    bs[bi++] = 0x80; bs[bi++] = 0x60;
    bs[bi++] = 0x90; /* DO_BIND at offset 8 */
    /* addend = 0 -> SLEB128: 00 */
    bs[bi++] = 0x60;
    bs[bi++] = 0x00;
    bs[bi++] = 0x90; /* DO_BIND at offset 16 */
    bs[bi++] = 0x00; /* DONE */
    di->bind_size = (uint32_t)bi;
    memset(image + 4096, 0, 24);
    assert(core_rebind_image(image, synth_lookup, synth_store, &rep_val) == 3);
    uintptr_t got_add[3] = {0};
    memcpy(got_add, image + 4096, sizeof(got_add));
    assert(got_add[0] == rep_val + 0x983d5500ULL);
    assert(got_add[1] == rep_val - 0x1000ULL);
    assert(got_add[2] == rep_val);

    assert(core_integrity_should_skip_svc(image, NULL));
    assert(!core_integrity_should_skip_svc(image, "/App/Frameworks/Other.framework/Other"));

    const char *sample_tail = "/App/Frameworks/SamplePkg.framework/SamplePkg";
    uint64_t h_comp = core_hash_fnv1a64("SamplePkg.framework");
    uint64_t h_pref = core_hash_fnv1a64("Sample");
    uint64_t h_sub = core_hash_fnv1a64("Frameworks");
    uint64_t h_suf2 = core_hash_fnv1a64("SamplePkg.framework/SamplePkg");
    assert(core_path_has_component_hash(sample_tail, h_comp));
    assert(!core_path_has_component_hash(sample_tail, h_pref));
    assert(core_path_has_prefix_hash(sample_tail, h_pref, 6));
    assert(core_path_has_substr_hash(sample_tail, h_sub, 10));
    assert(core_path_matches_suffix2_hash(sample_tail, h_suf2));
    assert(!core_path_matches_suffix2_hash("/App/Frameworks/Other.framework/Other", h_suf2));

    /* Synthetic __DATA_CONST.__got resolved-address rebinding (chained-fixups post-dyld case) */
    uint8_t got_img[8192];
    memset(got_img, 0, sizeof(got_img));
    core_mach_header64_t *gmh = (core_mach_header64_t *)got_img;
    gmh->magic = CORE_MH_MAGIC_64;
    gmh->ncmds = 2;
    uint8_t *glc = got_img + sizeof(*gmh);
    core_segment64_t *gtext = (core_segment64_t *)glc;
    gtext->cmd = CORE_LC_SEGMENT_64;
    gtext->cmdsize = sizeof(*gtext);
    memcpy(gtext->segname, "__TEXT", 6);
    gtext->vmaddr = 0; gtext->vmsize = 4096; gtext->filesize = 4096;
    glc += sizeof(*gtext);
    core_segment64_t *gdata = (core_segment64_t *)glc;
    gdata->cmd = CORE_LC_SEGMENT_64;
    gdata->cmdsize = sizeof(*gdata) + sizeof(core_section64_t);
    memcpy(gdata->segname, "__DATA_CONST", 12);
    gdata->vmaddr = 4096; gdata->vmsize = 4096; gdata->fileoff = 4096; gdata->filesize = 4096;
    gdata->nsects = 1;
    core_section64_t *gsec = (core_section64_t *)(gdata + 1);
    memcpy(gsec->sectname, "__got", 5);
    memcpy(gsec->segname, "__DATA_CONST", 12);
    gsec->addr = 4096; gsec->size = 16; gsec->flags = 0x6u;
    gmh->sizeofcmds = (uint32_t)((glc + gdata->cmdsize) - (got_img + sizeof(*gmh)));

    uint64_t slot_val = 0x0000000181234560ULL;
    memcpy(got_img + 4096, &slot_val, 8);
    uintptr_t fake_rep = 0x109998880ULL;
    struct { uintptr_t orig; void *rep; } actx = { 0x181234560ULL, (void *)fake_rep };
    uint32_t greb = core_rebind_got_by_addr(got_img, addr_lookup_test, synth_store, &actx);
    assert(greb == 1);
    uint64_t got_slot_after = 0;
    memcpy(&got_slot_after, got_img + 4096, 8);
    assert(got_slot_after == (uint64_t)fake_rep);
}

static void test_svc_stub_encoding(void) {
    uint32_t insn = 0;
    assert(core_svc_encode_branch(0x100001000ULL, 0x100001040ULL, &insn));
    assert(insn == (0x14000000U | (0x40U >> 2)));
    assert(!core_svc_encode_branch(0x100000000ULL, 0x120000000ULL, &insn)); /* >128MB rejected */

    uint8_t stub[CORE_SVC_STUB_BYTES];
    uint64_t stub_va = 0x104000000ULL;
    uint64_t site_va = 0x104010000ULL;
    uint64_t tramp_va = 0x118000800ULL; /* >128MB away: still supported cleanly! */
    assert(core_svc_encode_stub(stub, stub_va, site_va, tramp_va));

    uint64_t stored_site = 0, stored_tramp = 0;
    memcpy(&stored_site, stub + 24, 8);
    memcpy(&stored_tramp, stub + 32, 8);
    assert(stored_site == site_va);
    assert(stored_tramp == tramp_va);
}

static void test_crash_guard_and_profiles(void) {
    core_profile_t std_prof = core_profile_default_standard();
    core_profile_t hrd_prof = core_profile_default_stealth();
    assert(std_prof.mode == CORE_MODE_STANDARD);
    assert(!std_prof.hook_mainexe_svc && !std_prof.hook_framework_svc);
    assert(!std_prof.hook_dsc_slots && !std_prof.hook_hw_bp);
    assert(!std_prof.adapter_integrity);
    assert(std_prof.path_canonicalize && std_prof.sysctl_oid_track &&
           std_prof.vm_protect_guard && std_prof.dlsym_stealth);
    assert(hrd_prof.mode == CORE_MODE_HARDENED);
    assert(hrd_prof.hook_mainexe_svc && hrd_prof.hook_framework_svc &&
           hrd_prof.hook_dsc_slots && hrd_prof.hook_hw_bp && hrd_prof.adapter_integrity);

    const char *rules =
        "# comment\n"
        "/var/containers/Bundle/Application/\n"
        "@standard:/StandardApp.app/\n"
        "@hardened:/HardenedApp.app/\n"
        "!/PlugIns/\n"
        "@off:/SkippedApp.app/\n";
    assert(core_target_rule_eval_buf(rules, "/var/containers/Bundle/Application/X/Foo.app/Foo") == CORE_RULE_AUTO);
    assert(core_target_rule_eval_buf(rules, "/var/containers/Bundle/Application/X/StandardApp.app/StandardApp") == CORE_RULE_STANDARD);
    assert(core_target_rule_eval_buf(rules, "/var/containers/Bundle/Application/X/HardenedApp.app/HardenedApp") == CORE_RULE_HARDENED);
    assert(core_target_rule_eval_buf(rules, "/var/containers/Bundle/Application/X/StandardApp.app/PlugIns/Ext") == CORE_RULE_OFF);
    assert(core_target_rule_eval_buf(rules, "/var/containers/Bundle/Application/X/SkippedApp.app/SkippedApp") == CORE_RULE_OFF);
    assert(core_target_rule_eval_buf(rules, "/usr/libexec/rtcreportingd") == CORE_RULE_NONE);

    char gpath[256];
    assert(core_guard_build_path("/var/mobile/Containers/Data/Application/123/", gpath, sizeof(gpath)));
    assert(strcmp(gpath, "/var/mobile/Containers/Data/Application/123/Library/Application Support/Antumbra/cn_guard.txt") == 0);

    core_guard_state_t st;
    core_guard_state_init(&st);

    /* Launch 1: unknown app starts in Hardened. */
    core_guard_decision_t d1 = core_guard_evaluate_launch(&st, CORE_RULE_AUTO, 1000, 101);
    assert(d1.use_corenext && d1.suppress_tweakloader && d1.tier == CORE_GUARD_TIER_HARDENED);
    assert(st.strikes == 0 && st.start_sec == 1000 && st.healthy == 0);

    /* Launch 2 after immediate crash (0s lived): 1 strike, stays Hardened. */
    core_guard_decision_t d2 = core_guard_evaluate_launch(&st, CORE_RULE_AUTO, 1005, 102);
    assert(d2.use_corenext && d2.tier == CORE_GUARD_TIER_HARDENED);
    assert(st.strikes == 1);

    /* Launch 3 after second short crash: 2 strikes -> auto-downgrade to Standard, strikes reset. */
    core_guard_decision_t d3 = core_guard_evaluate_launch(&st, CORE_RULE_AUTO, 1010, 103);
    assert(d3.use_corenext && d3.tier == CORE_GUARD_TIER_STANDARD);
    assert(st.strikes == 0 && strcmp(st.reason, "hardened_crash_loop") == 0);

    /* Round-trip serialization/parsing check */
    char ser[1024];
    core_guard_state_t parsed;
    assert(core_guard_format(&st, ser, sizeof(ser)));
    assert(core_guard_parse(ser, &parsed));
    assert(parsed.tier == CORE_GUARD_TIER_STANDARD && parsed.start_sec == 1010 && parsed.last_pid == 103);
    assert(strcmp(parsed.reason, "hardened_crash_loop") == 0);

    /* Stale PID/start mark_alive is ignored; matching PID/start marks healthy & resets strikes */
    assert(!core_guard_mark_alive_state(&parsed, 1005, 103, 1025));
    assert(!core_guard_mark_alive_state(&parsed, 1010, 999, 1025));
    assert(core_guard_mark_alive_state(&parsed, 1010, 103, 1021));
    assert(parsed.healthy == 1 && parsed.alive_sec == 1021);

    /* Next launch stays in stabilized Standard with 0 strikes */
    core_guard_decision_t d4 = core_guard_evaluate_launch(&parsed, CORE_RULE_AUTO, 1100, 104);
    assert(d4.use_corenext && d4.tier == CORE_GUARD_TIER_STANDARD && parsed.strikes == 0);

    /* Two short crashes in Standard -> auto-disabled (OFF), TweakLoader suppressed */
    core_guard_decision_t d5 = core_guard_evaluate_launch(&parsed, CORE_RULE_AUTO, 1103, 105);
    assert(d5.use_corenext && d5.tier == CORE_GUARD_TIER_STANDARD && parsed.strikes == 1);
    core_guard_decision_t d6 = core_guard_evaluate_launch(&parsed, CORE_RULE_AUTO, 1106, 106);
    assert(!d6.use_corenext && d6.suppress_tweakloader && d6.tier == CORE_GUARD_TIER_OFF);
    assert(parsed.blocked == 1 && strcmp(parsed.reason, "standard_crash_loop") == 0);

    /* Subsequent launch in Auto remains blocked without crash loop */
    core_guard_decision_t d7 = core_guard_evaluate_launch(&parsed, CORE_RULE_AUTO, 1200, 107);
    assert(!d7.use_corenext && d7.suppress_tweakloader && d7.tier == CORE_GUARD_TIER_OFF);

    /* Changing rule explicitly to @standard resets block and re-arms at Standard */
    core_guard_decision_t d8 = core_guard_evaluate_launch(&parsed, CORE_RULE_STANDARD, 1300, 108);
    assert(d8.use_corenext && d8.tier == CORE_GUARD_TIER_STANDARD);
    assert(parsed.blocked == 0 && parsed.strikes == 0);

    /* Layered config + @disabled + @default:standard + @reset_epoch */
    const char *defs = "/var/containers/Bundle/Application/\n!/PlugIns/\n";
    const char *ovs =
        "@default:standard\n"
        "@reset_epoch:42\n"
        "@hardened:/HardenedApp.app/\n"
        "!/ExcludedApp.app/\n";
    const char *app_any = "/var/containers/Bundle/Application/A/Other.app/Other";
    const char *app_hard = "/var/containers/Bundle/Application/B/HardenedApp.app/HardenedApp";
    const char *app_excl = "/var/containers/Bundle/Application/C/ExcludedApp.app/ExcludedApp";
    core_rule_eval_t e1 = core_target_rule_eval_layers(defs, ovs, app_any);
    assert(e1.mode == CORE_RULE_STANDARD && e1.reset_epoch == 42);
    core_rule_eval_t e2 = core_target_rule_eval_layers(defs, ovs, app_hard);
    assert(e2.mode == CORE_RULE_HARDENED && e2.reset_epoch == 42);
    core_rule_eval_t e3 = core_target_rule_eval_layers(defs, ovs, app_excl);
    assert(e3.mode == CORE_RULE_OFF);
    core_rule_eval_t e4 = core_target_rule_eval_layers(defs, "@disabled\n@hardened:/HardenedApp.app/\n", app_hard);
    assert(e4.mode == CORE_RULE_OFF);

    /* Bumping reset_epoch clears blocked state cleanly */
    core_guard_evaluate_launch_ex(&parsed, CORE_RULE_STANDARD, 10, 1400, 109);
    core_guard_evaluate_launch_ex(&parsed, CORE_RULE_STANDARD, 10, 1402, 110);
    core_guard_decision_t d_blk = core_guard_evaluate_launch_ex(&parsed, CORE_RULE_STANDARD, 10, 1404, 111);
    assert(!d_blk.use_corenext && parsed.blocked == 1);
    core_guard_decision_t d_rst = core_guard_evaluate_launch_ex(&parsed, CORE_RULE_STANDARD, 42, 1410, 112);
    assert(d_rst.use_corenext && parsed.blocked == 0 && parsed.strikes == 0 && parsed.reset_epoch == 42);

    /* Pinning @hardened:/PinnedApp.app/ overrides auto fallback and unblocks prior auto block */
    const char *defs_pin = "/var/containers/Bundle/Application/\n@hardened:/PinnedApp.app/\n!/PlugIns/\n";
    const char *app_pin = "/private/var/containers/Bundle/Application/UUID/PinnedApp.app/PinnedApp";
    core_rule_eval_t epin = core_target_rule_eval_layers(defs_pin, "@default:hardened\n", app_pin);
    assert(epin.mode == CORE_RULE_HARDENED);
    parsed.last_rule = CORE_RULE_AUTO;
    parsed.blocked = 1;
    parsed.tier = CORE_GUARD_TIER_OFF;
    core_guard_decision_t dpin = core_guard_evaluate_launch_ex(&parsed, CORE_RULE_HARDENED, 42, 1500, 113);
    assert(dpin.use_corenext && dpin.tier == CORE_GUARD_TIER_HARDENED && parsed.blocked == 0 && parsed.strikes == 0);
}

static void test_portability_and_heuristics(void) {
    /* Dynamic JB root registration covers custom preboot/rootless prefixes cleanly */
    assert(!core_path_is_restricted("/custom/jbroot/usr/lib/TweakLoader.dylib"));
    core_path_set_jb_root("/custom/jbroot/");
    assert(core_path_is_restricted("/custom/jbroot/usr/lib/TweakLoader.dylib"));
    assert(core_path_is_restricted("/private/custom/jbroot/bin/bash") == false);
    core_path_set_jb_root("/private/var/containers/Bundle/jbroot-XYZ");
    assert(core_path_is_restricted("/var/containers/Bundle/jbroot-XYZ/basebin/CoreNext.dylib"));
    assert(core_path_is_restricted("/private/var/containers/Bundle/jbroot-XYZ/usr/lib/TweakLoader.dylib"));
    core_path_set_jb_root(NULL);
    assert(!core_path_is_restricted("/custom/jbroot/usr/lib/TweakLoader.dylib"));

    /* Obfuscated SVC pattern detection & OZ mov x16, x3; svc #0x80 scanner */
    uint32_t obf_code[6] = {
        0xd503201fU,       /* nop */
        0xaa0303f0U,       /* mov x16, x3 */
        CORE_ARM64_SVC_80, /* svc #0x80 */
        CORE_ARM64_RET,
        0xaa0003e0U,
        CORE_ARM64_SVC_80,
    };
    core_svc_hit_t hits[8];
    size_t n = core_scan_svc_instructions((const uint8_t *)obf_code, sizeof(obf_code), hits, 8);
    assert(n == 2);
    size_t obf_off = 999;
    assert(core_svc_image_is_obfuscated((const uint8_t *)obf_code, sizeof(obf_code), hits, n, &obf_off));
    assert(obf_off == 8);

    size_t oz_off = 999;
    assert(core_svc_find_mov_x16_x3_svc80((const uint8_t *)obf_code, sizeof(obf_code), &oz_off));
    assert(oz_off == 4);

    /* Synthetic encrypted Mach-O header check */
    uint8_t mh_buf[128];
    memset(mh_buf, 0, sizeof(mh_buf));
    core_mach_header64_t *mh = (core_mach_header64_t *)mh_buf;
    mh->magic = CORE_MH_MAGIC_64;
    mh->ncmds = 1;
    mh->sizeofcmds = 24;
    uint32_t *enc = (uint32_t *)(mh_buf + 32);
    enc[0] = 0x2cu; /* LC_ENCRYPTION_INFO_64 */
    enc[1] = 24u;
    enc[4] = 1u;    /* cryptid = 1 */
    assert(core_macho_is_encrypted(mh_buf));
    enc[4] = 0u;
    assert(!core_macho_is_encrypted(mh_buf));
}

static void test_sockaddr_and_proc_info_scrub(void) {
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(27042);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));

    sin.sin_port = htons(22);
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));
    sin.sin_port = htons(44);
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));
    sin.sin_port = htons(2222);
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));

    sin.sin_port = htons(27042);
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));

    sin.sin_port = htons(443);
    assert(!core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));

    sin.sin_port = htons(27042);
    sin.sin_addr.s_addr = htonl(0x08080808U);
    assert(!core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));

    sin.sin_addr.s_addr = htonl(0xc0a8b22bU); /* 192.168.178.43 */
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));
    sin.sin_port = htons(22);
    sin.sin_addr.s_addr = htonl(0xc0000006U); /* 192.0.0.6 */
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));
    sin.sin_port = htons(2222);
    sin.sin_addr.s_addr = htonl(0x0a000001U); /* 10.0.0.1 */
    assert(core_sockaddr_is_restricted_probe(&sin, sizeof(sin)));

    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(27042);
    sin6.sin6_addr.s6_addr[15] = 1; /* ::1 */
    assert(core_sockaddr_is_restricted_probe(&sin6, sizeof(sin6)));

    memset(&sin6.sin6_addr, 0, sizeof(sin6.sin6_addr));
    sin6.sin6_addr.s6_addr[10] = 0xff;
    sin6.sin6_addr.s6_addr[11] = 0xff;
    sin6.sin6_addr.s6_addr[12] = 127;
    sin6.sin6_addr.s6_addr[15] = 1;
    sin6.sin6_port = htons(27043);
    assert(core_sockaddr_is_restricted_probe(&sin6, sizeof(sin6)));

    sin6.sin6_port = htons(443);
    assert(!core_sockaddr_is_restricted_probe(&sin6, sizeof(sin6)));

    uint32_t bsd[16];
    memset(bsd, 0, sizeof(bsd));
    bsd[0] = 0x20404812U;
    bsd[4] = 9999U;
    core_scrub_proc_info(123, 123, 3, bsd, sizeof(bsd));
    assert((bsd[0] & (0x2U | 0x800U)) == 0U);
    assert(bsd[4] == 1U);

    uint8_t reg[1272];
    memset(reg, 0, sizeof(reg));
    strcpy((char *)(reg + 0xf8), "/private/preboot/9B48/dopamine-ktpz2o/procursus/basebin/systemhook.dylib");
    core_scrub_proc_info(0, 123, 8, reg, sizeof(reg));
    assert(reg[0xf8] == '\0');

    uint32_t m3414[120];
    memset(m3414, 0, sizeof(m3414));
    m3414[0] = 0x80001200U;
    m3414[1] = 448U;
    m3414[6] = 32U;
    for (uint32_t i = 0; i < 32U; i++) {
        m3414[7U + i * 3U + 2U] = 0x110000U;
    }
    m3414[7] = 0x1907U;
    m3414[105] = 2U;
    m3414[106] = 0x004eU;
    m3414[107] = 0x1bb0U;
    m3414[108] = 0x80000003U;
    m3414[109] = 0U;
    m3414[110] = 6U;
    m3414[111] = 0U;
    assert(core_scrub_exc_ports_reply(m3414, 0x1907U));
    assert(m3414[1] == 436U);
    assert(m3414[7] == 0U);
    assert(m3414[105] == 1U);
    assert(m3414[106] == 0x1bfeU);
    assert(m3414[107] == 0U);
    assert(m3414[108] == 0U);

    strcpy((char *)(reg + 0xf8), "/System/Library/Frameworks/UIKit.framework/UIKit");
    core_scrub_proc_info(0, 123, 8, reg, sizeof(reg));
    assert(strcmp((char *)(reg + 0xf8), "/System/Library/Frameworks/UIKit.framework/UIKit") == 0);

    uint8_t vnode[2352];
    memset(vnode, 0, sizeof(vnode));
    strcpy((char *)(vnode + 0x98), "/private/preboot/abc/dopamine-ktpz2o/procursus/var/root");
    strcpy((char *)(vnode + 0x530), "/");
    core_scrub_proc_info(123, 123, 9, vnode, sizeof(vnode));
    assert(vnode[0x98] == '\0');
    assert(strcmp((char *)(vnode + 0x530), "/") == 0);

    uint32_t trap1[3] = { 0xd2800030U, 0xd4001001U, 0xf84107f0U };
    assert(core_svc_has_antitamper_trap((const uint8_t *)trap1, sizeof(trap1)));
    uint32_t trap2[2] = { 0xd2800350U, 0xd4001001U };
    assert(core_svc_has_antitamper_trap((const uint8_t *)trap2, sizeof(trap2)));
    uint32_t trap3[4] = { 0xf9401be7U, 0xd2800010U, 0xaa0003e0U, 0xd4001001U };
    assert(core_svc_has_antitamper_trap((const uint8_t *)trap3, sizeof(trap3)));
    uint32_t clean_code[3] = { 0xd2800420U, 0xd4001001U, 0xd65f03c0U };
    assert(!core_svc_has_antitamper_trap((const uint8_t *)clean_code, sizeof(clean_code)));

    /* Filtered SVC scanner: skips benign I/O/getpid, keeps access(33)/sysctl(202). */
    uint32_t filt_code[10] = {
        0xd2800090U, CORE_ARM64_SVC_80, /* write(4) */
        0xd2800430U, CORE_ARM64_SVC_80, /* access(33) */
        0x52800288U, 0xaa0803f0U, CORE_ARM64_SVC_80, /* mov w8,#20; mov x16,x8; svc */
        0xd2801950U, CORE_ARM64_SVC_80, /* sysctl(202) */
        CORE_ARM64_RET,
    };
    core_svc_hit_t fhits[8];
    size_t total_svc = 0;
    bool trap_like = true;
    size_t kept = core_scan_sensitive_svc_instructions((const uint8_t *)filt_code, sizeof(filt_code),
                                                       fhits, 8, &total_svc, &trap_like);
    assert(total_svc == 4);
    assert(!trap_like);
    assert(kept == 2);
    assert(fhits[0].offset == 12 && fhits[1].offset == 32);
    assert(!core_svc_image_is_obfuscated((const uint8_t *)filt_code, sizeof(filt_code), fhits, kept, NULL));
}

static void test_indirect_slot_finder(void) {
    /* 1. Classic 4-insn x17 stub: adrp x17, +0x20000; add x17, x17, #0x880; ldr x17, [x17]; blr x17 */
    uint32_t p4_x17[4] = {
        0x90000111U,
        0x91220231U,
        0xf9400231U,
        0xd63f0220U,
    };
    uintptr_t s1 = core_svc_find_indirect_slot_va((const uint8_t *)p4_x17, sizeof(p4_x17),
                                                  0x100004000ULL, 0x100020000ULL, 0x100030000ULL);
    assert(s1 == 0x100024880ULL);
    /* Reject if computed slot falls outside __DATA range */
    assert(core_svc_find_indirect_slot_va((const uint8_t *)p4_x17, sizeof(p4_x17),
                                           0x100004000ULL, 0x100030000ULL, 0x100040000ULL) == 0);

    /* 2. Linker-relaxed 3-insn x16 stub: adrp x16, +0x20000; ldr x16, [x16, #0x880]; br x16 */
    uint32_t p3_x16[3] = {
        0x90000110U,
        0xf9444210U,
        0xd61f0200U,
    };
    uintptr_t s2 = core_svc_find_indirect_slot_va((const uint8_t *)p3_x16, sizeof(p3_x16),
                                                  0x100004000ULL, 0x100020000ULL, 0x100030000ULL);
    assert(s2 == 0x100024880ULL);
}

static void test_guard_sink_discovery(void) {
    uint32_t insns[384];
    for (size_t i = 0; i < 384; i++) insns[i] = 0xd503201fU;

    /* Negative: plain NOP buffer must not match. */
    core_guard_sink_plan_t neg_plan;
    assert(!core_guard_sink_discover(insns, 384, 0x10000ULL, 0x20000ULL, 0x22000ULL, &neg_plan));

    /* Double movk x*, #0x5ecc, lsl #48 anchor at 0x10500 & 0x10510. */
    insns[0x140] = 0xf2ebd98aU;
    insns[0x144] = 0xf2ebd98bU;

    /* Sink fn init at 0x10040: adrp+add -> 0x10200, adrp+str -> 0x20c80. */
    insns[0x10] = 0x90000008U;
    insns[0x11] = 0x91080108U;
    insns[0x12] = 0x90000089U;
    insns[0x13] = 0xf9064128U;

    /* Pointer threshold guard before mov w1, #0x9f0 (slot 0x20278, +0x5d8). */
    insns[0x30] = 0x90000088U;
    insns[0x31] = 0xf9413d08U;
    insns[0x32] = 0xb945d509U;
    insns[0x33] = 0xb945d90aU;
    insns[0x40] = 0x52813e01U;

    /* Inline pair threshold guard before mov w2, #0xa5d (pair 0x21118 -> +0x2111c). */
    insns[0x70] = 0xb0000088U;
    insns[0x71] = 0x91046108U;
    insns[0x72] = 0x29402909U;
    insns[0x80] = 0x52814ba2U;

    core_guard_sink_plan_t plan;
    assert(core_guard_sink_discover(insns, 384, 0x10000ULL, 0x20000ULL, 0x22000ULL, &plan));
    assert(plan.found);
    assert(plan.anchor_movk_rva == 0x10500ULL);
    assert(plan.sink_fn_rva == 0x10200ULL);
    assert(plan.c80_slot_rva == 0x20c80ULL);
    assert(plan.ptr_slot_count == 1U);
    assert(plan.ptr_slots[0].slot_rva == 0x20278ULL);
    assert(plan.ptr_slots[0].thresh_off == 0x5d8U);
    assert(plan.inline_thresh_count == 1U);
    assert(plan.inline_thresh_rvas[0] == 0x2111cULL);
}

static void test_integ_data_guard_and_xs_sanitizer(void) {
    /* Verify runtime __DATA slot restoration without touching __TEXT */
    size_t img_sz = 0x656000U;
    uint8_t *img = (uint8_t *)calloc(1U, img_sz);
    assert(img != NULL);

    core_mach_header64_t *mh = (core_mach_header64_t *)img;
    mh->magic = CORE_MH_MAGIC_64;
    mh->ncmds = 3;
    mh->sizeofcmds = (uint32_t)(sizeof(core_segment64_t) * 2U + sizeof(core_uuid_lc_t));

    uint8_t *lc = img + sizeof(*mh);
    core_segment64_t *text = (core_segment64_t *)lc;
    text->cmd = CORE_LC_SEGMENT_64;
    text->cmdsize = sizeof(*text);
    memcpy(text->segname, "__TEXT", 6);
    text->vmaddr = 0;
    text->vmsize = 0x655000U;
    text->fileoff = 0;
    text->filesize = 0x655000U;
    lc += sizeof(*text);

    core_segment64_t *data_seg = (core_segment64_t *)lc;
    data_seg->cmd = CORE_LC_SEGMENT_64;
    data_seg->cmdsize = sizeof(*data_seg);
    memcpy(data_seg->segname, "__DATA", 6);
    data_seg->vmaddr = 0x655000U;
    data_seg->vmsize = 0x1000U;
    data_seg->fileoff = 0x655000U;
    data_seg->filesize = 0x1000U;
    lc += sizeof(*data_seg);

    core_uuid_lc_t *u = (core_uuid_lc_t *)lc;
    u->cmd = CORE_LC_UUID;
    u->cmdsize = sizeof(*u);
    uint8_t ft_uuid[16] = { 0x86, 0xc0, 0x9d, 0xd4, 0x48, 0x40, 0x3e, 0x9b,
                            0x85, 0x2c, 0xa8, 0x55, 0xc0, 0xa4, 0x72, 0x72 };
    memcpy(u->uuid, ft_uuid, 16);

    assert(core_integrity_match(img, NULL) != NULL);
    assert(core_integrity_should_skip_svc(img, NULL));
    assert(core_integrity_match(img, "/App/Frameworks/Other.framework/Other") == NULL);

    uint64_t *slot = (uint64_t *)(img + 0x655008U);
    uint64_t bad = (uint64_t)(uintptr_t)img + 0x304898ULL;
    uint64_t good = (uint64_t)(uintptr_t)img + 0x342ba0ULL;

    *slot = good;
    assert(core_integrity_apply_data(img, NULL) == 0U);
    assert(*slot == good);

    *slot = bad;
    assert(core_integrity_apply_data(img, NULL) == 1U);
    assert(*slot == good);
    assert(core_integrity_apply_data(img, NULL) == 0U);

    *slot = 0x12345678ULL;
    assert(core_integrity_apply_data(img, NULL) == 0U);
    assert(*slot == 0x12345678ULL);

    free(img);

    /* Verify xs telemetry cookie sanitizer */
    char buf[128];
    assert(core_sanitize_xs_cookie_value("R:0|E:0|RH:0|N:0|GS:SL=1_R=1", buf, sizeof(buf)));
    assert(strcmp(buf, "R:0|E:0|RH:0|N:0|GS:SL=0_R=0") == 0);

    assert(core_sanitize_xs_cookie_value("R:1|E:0|RH:1|N:0|GS:R=1_SL=1", buf, sizeof(buf)));
    assert(strcmp(buf, "R:0|E:0|RH:0|N:0|GS:R=0_SL=0") == 0);

    assert(!core_sanitize_xs_cookie_value("R:0|E:0|RH:0|N:0|GS:R=0_SL=0", buf, sizeof(buf)));
    assert(!core_sanitize_xs_cookie_value("session=1|GS:R=1", buf, sizeof(buf)));
    assert(!core_sanitize_xs_cookie_value("R:0|E:0|GS:R=1", buf, 8));
}

static uint32_t encode_adrp_test(uint32_t rd, uint64_t pc, uint64_t target_page) {
    int64_t delta_pages = ((int64_t)(target_page & ~0xfffULL) - (int64_t)(pc & ~0xfffULL)) >> 12;
    uint32_t immlo = (uint32_t)(delta_pages & 3LL);
    uint32_t immhi = (uint32_t)((delta_pages >> 2) & 0x7ffffLL);
    return 0x90000000U | (immlo << 29) | (immhi << 5) | (rd & 0x1fU);
}

static uint32_t encode_add_imm12_test(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x91000000U | ((imm12 & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t encode_str_uoff64_test(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xf9000000U | (((byte_off >> 3) & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rt & 0x1fU);
}

static uint32_t encode_ldrb_uoff_test(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0x39400000U | ((byte_off & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rt & 0x1fU);
}

static void test_universal_integrity_slot_discovery(void) {
    /* Synthetic page-aligned Mach-O 64 exercising both direct (ADRP+STR / ADRP+LDRB)
     * and offset (ADRP+ADD+STR / ADRP+ADD+LDRB) universal __DATA slot guards. */
    size_t img_size = 0x5000U;
    uint8_t *raw = (uint8_t *)calloc(1, img_size + 0x1000U);
    assert(raw != NULL);
    uint8_t *img = (uint8_t *)(((uintptr_t)raw + 0xfffULL) & ~0xfffULL);

    core_mach_header64_t *mh = (core_mach_header64_t *)img;
    mh->magic = CORE_MH_MAGIC_64;
    mh->ncmds = 2;
    mh->sizeofcmds = (uint32_t)(2 * sizeof(core_segment64_t) + 3 * sizeof(core_section64_t));

    uint8_t *lc = img + sizeof(*mh);
    core_segment64_t *text_seg = (core_segment64_t *)lc;
    text_seg->cmd = CORE_LC_SEGMENT_64;
    text_seg->cmdsize = (uint32_t)(sizeof(*text_seg) + sizeof(core_section64_t));
    memcpy(text_seg->segname, "__TEXT", 6);
    text_seg->vmaddr = 0;
    text_seg->vmsize = 0x2000U;
    text_seg->fileoff = 0;
    text_seg->filesize = 0x2000U;
    text_seg->nsects = 1;
    core_section64_t *text_sec = (core_section64_t *)(text_seg + 1);
    memcpy(text_sec->sectname, "__text", 6);
    memcpy(text_sec->segname, "__TEXT", 6);
    text_sec->addr = 0x1000U;
    text_sec->size = 0x1000U;
    text_sec->offset = 0x1000U;
    lc += text_seg->cmdsize;

    core_segment64_t *data_seg = (core_segment64_t *)lc;
    data_seg->cmd = CORE_LC_SEGMENT_64;
    data_seg->cmdsize = (uint32_t)(sizeof(*data_seg) + 2 * sizeof(core_section64_t));
    memcpy(data_seg->segname, "__DATA", 6);
    data_seg->vmaddr = 0x2000U;
    data_seg->vmsize = 0x3000U;
    data_seg->fileoff = 0x2000U;
    data_seg->filesize = 0x2000U;
    data_seg->nsects = 2;
    core_section64_t *data_sec = (core_section64_t *)(data_seg + 1);
    memcpy(data_sec[0].sectname, "__data", 6);
    memcpy(data_sec[0].segname, "__DATA", 6);
    data_sec[0].addr = 0x2000U;
    data_sec[0].size = 0x1000U;
    data_sec[0].offset = 0x2000U;
    memcpy(data_sec[1].sectname, "__bss", 5);
    memcpy(data_sec[1].segname, "__DATA", 6);
    data_sec[1].addr = 0x4000U;
    data_sec[1].size = 0x1000U;
    data_sec[1].offset = 0;

    uintptr_t base = (uintptr_t)img;
    uintptr_t text_va = base + 0x1000U;
    uintptr_t data_page = base + 0x2000U;
    uintptr_t bss_page = base + 0x4000U;

    uint32_t *code = (uint32_t *)(img + 0x1000U);
    /* Pattern A (offset 0x1000): ADRP+STR + ADRP+LDRB -> slot +0x10 */
    code[0] = encode_adrp_test(8, text_va + 0, data_page);
    code[1] = encode_str_uoff64_test(9, 8, 0x10U);
    code[2] = encode_adrp_test(9, text_va + 8, bss_page);
    code[3] = encode_ldrb_uoff_test(9, 9, 0x04U);

    /* Pattern B (offset 0x1040): ADRP+ADD+STR + ADRP+ADD+LDRB -> slot +0x20 */
    code[16] = encode_adrp_test(9, text_va + 64, data_page);
    code[17] = encode_add_imm12_test(9, 9, 0x20U);
    code[18] = encode_str_uoff64_test(8, 9, 0x0U);
    code[19] = encode_adrp_test(8, text_va + 76, bss_page);
    code[20] = encode_add_imm12_test(8, 8, 0x18U);
    code[21] = encode_ldrb_uoff_test(8, 8, 0x0U);

    /* Pattern C (offset 0x1080): negative control -> slot +0x30 points to non-spinlock fn */
    code[32] = encode_adrp_test(8, text_va + 128, data_page);
    code[33] = encode_str_uoff64_test(9, 8, 0x30U);
    code[34] = encode_adrp_test(9, text_va + 136, bss_page);
    code[35] = encode_ldrb_uoff_test(9, 9, 0x08U);

    /* Spinlock init target A at +0x1200 */
    uint32_t *fn_a = (uint32_t *)(img + 0x1200U);
    fn_a[0] = 0xd10043ffU; /* sub sp, sp, #0x10 */
    fn_a[4] = 0x085ffd0cU; /* ldaxrb w12, [x8] */
    fn_a[5] = 0x080afd09U; /* stlxrb w10, w9, [x8] */

    /* Spinlock init target B at +0x1300 */
    uint32_t *fn_b = (uint32_t *)(img + 0x1300U);
    fn_b[3] = 0x085ffc00U; /* ldaxrb w0, [x0] */
    fn_b[4] = 0x0801fc00U; /* stlxrb w1, w0, [x0] */

    /* Non-spinlock target C at +0x1400 (all NOPs -> must be ignored) */
    uint32_t *fn_c = (uint32_t *)(img + 0x1400U);
    for (int i = 0; i < 12; i++) fn_c[i] = 0xd503201fU;

    uint64_t *slot_a = (uint64_t *)(img + 0x2010U);
    uint64_t *slot_b = (uint64_t *)(img + 0x2020U);
    uint64_t *slot_c = (uint64_t *)(img + 0x2030U);
    *slot_a = (uint64_t)(uintptr_t)fn_a;
    *slot_b = (uint64_t)(uintptr_t)fn_b;
    *slot_c = (uint64_t)(uintptr_t)fn_c;

    core_integ_watch_table_t tbl;
    memset(&tbl, 0, sizeof(tbl));
    assert(core_integrity_discover_slots(img, &tbl) == 2U);
    assert(tbl.count == 2U);
    assert(tbl.slots[0].slot_va == (uintptr_t)slot_a && tbl.slots[0].init_val == (uint64_t)(uintptr_t)fn_a);
    assert(tbl.slots[1].slot_va == (uintptr_t)slot_b && tbl.slots[1].init_val == (uint64_t)(uintptr_t)fn_b);
    /* Re-discovery deduplicates cleanly */
    assert(core_integrity_discover_slots(img, &tbl) == 0U);
    assert(tbl.count == 2U);

    /* Simulate runtime tamper poisoning and verify restore */
    *slot_a = (uint64_t)(uintptr_t)fn_c;
    *slot_b = 0xdeadbeefULL;
    *slot_c = 0xbadc0deULL;
    assert(core_integrity_restore_slots(&tbl) == 2U);
    assert(*slot_a == (uint64_t)(uintptr_t)fn_a);
    assert(*slot_b == (uint64_t)(uintptr_t)fn_b);
    assert(*slot_c == 0xbadc0deULL);
    assert(core_integrity_restore_slots(&tbl) == 0U);

    free(raw);
}

static void test_integ_watch_windows(void) {
    core_integ_watch_table_t tbl;
    memset(&tbl, 0, sizeof(tbl));
    for (size_t i = 0; i < 14U; i++) {
        tbl.slots[i].slot_va = (uintptr_t)(0x10077cd88ULL + i * 8ULL);
        tbl.slots[i].init_val = 0x10004af3cULL + i * 0x10ULL;
    }
    tbl.count = 14U;

    core_integ_watch_window_t wins[CORE_INTEG_MAX_WATCH_WINDOWS];
    size_t nw = core_integrity_compute_watch_windows(&tbl, wins, CORE_INTEG_MAX_WATCH_WINDOWS);
    assert(nw > 0U && nw <= CORE_INTEG_MAX_WATCH_WINDOWS);
    for (size_t i = 0; i < tbl.count; i++) {
        bool covered = false;
        for (size_t w = 0; w < nw; w++) {
            uint64_t end = (uint64_t)wins[w].base + (1ULL << wins[w].mask_bits);
            if (tbl.slots[i].slot_va >= wins[w].base && tbl.slots[i].slot_va + 7U < end) {
                covered = true;
                break;
            }
        }
        assert(covered);
    }
    /* Adjacent bytes outside 0x77cd80..ff must stay uncovered. */
    for (size_t w = 0; w < nw; w++) {
        assert(wins[w].base >= 0x10077cd80ULL);
    }

    uint64_t val = 0;
    assert(core_integrity_find_slot(&tbl, 0x10077cdf0ULL, &val) && val == 0x10004af3cULL + 13ULL * 0x10ULL);
    assert(core_integrity_find_slot(&tbl, 0x10077cdf4ULL, &val) && val == 0x10004af3cULL + 13ULL * 0x10ULL);
    assert(!core_integrity_find_slot(&tbl, 0x10077cd80ULL, &val));
    assert(!core_integrity_find_slot(&tbl, 0x10077cdf8ULL, &val));

    /* Verify 32-bit truncated Mach exception code[1] reconstruction (both bit31=0 and bit31=1). */
    core_integ_watch_window_t w32[2] = {
        { (uintptr_t)0x10de10d80ULL, 5U },
        { (uintptr_t)0x18de10dc0ULL, 6U },
    };
    uint64_t full = 0;
    size_t widx = 99U;
    assert(core_integrity_match_window32(w32, 2U, 0x0de10d90U, &full, &widx));
    assert(full == 0x10de10d90ULL && widx == 0U);
    assert(core_integrity_match_window32(w32, 2U, 0x8de10df0U, &full, &widx));
    assert(full == 0x18de10df0ULL && widx == 1U);
    assert(core_integrity_match_window32(w32, 2U, 0x0de10d78U, &full, &widx));
    assert(full == 0x10de10d78ULL && widx == 0U);
    assert(!core_integrity_match_window32(w32, 2U, 0x12345678U, &full, &widx));
}

static void test_obf_probe_site_finder(void) {
    /* Synthetic __TEXT,__text containing:
     * 1) Pattern A (MBA Sandbox __mac_syscall check with non-SP result ldr + tst #0xfffffffe)
     * 2) Pattern A negative (stack ldr [sp, #0x40] is ignored)
     * 3) Pattern B (MBA readlink with +0x39, +0xff before svc #0x80 and lsr #63 after)
     */
    uint32_t code[64];
    for (size_t i = 0; i < 64U; i++) code[i] = 0xd503201fU; /* nop */

    /* Pattern A around word index 8 (offset 0x20) */
    code[4]  = 0xb005ae60U; /* adrp x0, ... */
    code[5]  = 0x91265000U; /* add x0, x0, #0x994 */
    code[6]  = 0x91040262U; /* add x2, x19, #0x100 */
    code[7]  = 0xaa0803f0U; /* mov x16, x8 */
    code[8]  = 0xd4001001U; /* svc #0x80 */
    code[9]  = 0x9a9f37e8U; /* cset x8, hs */
    code[10] = 0xf100051fU; /* cmp x8, #1 */
    code[11] = 0x5a9f1008U; /* csinv w8, w0, wzr, ne */
    code[12] = 0xf9409a69U; /* ldr x9, [x19, #0x130] */
    code[13] = 0xf27f793fU; /* tst x9, #0xfffffffe */

    /* Negative Pattern A (stack ldr [sp, #0x40]) around word index 22 */
    code[18] = 0xb005ae60U; /* adrp x0, ... */
    code[19] = 0x91265000U; /* add x0, x0, #0x994 */
    code[20] = 0x91040262U; /* add x2, x19, #0x100 */
    code[21] = 0xaa0803f0U; /* mov x16, x8 */
    code[22] = 0xd4001001U; /* svc #0x80 */
    code[23] = 0xf94023e9U; /* ldr x9, [sp, #0x40] */
    code[24] = 0xf27f793fU; /* tst x9, #0xfffffffe */

    /* Pattern B around word index 44 (offset 0xb0) */
    code[36] = 0x9100e749U; /* add x9, x26, #0x39 */
    code[39] = 0x9103ff4aU; /* add x10, x26, #0xff */
    code[43] = 0xaa0803f0U; /* mov x16, x8 */
    code[44] = 0xd4001001U; /* svc #0x80 */
    code[47] = 0xd37ffd08U; /* lsr x8, x8, #63 */

    size_t sb[4] = {0}, rl[2] = {0};
    size_t sb_cnt = 99U, rl_cnt = 99U;
    core_svc_find_obf_probe_sites((const uint8_t *)code, sizeof(code),
                                  sb, 4U, &sb_cnt, rl, 2U, &rl_cnt);
    assert(sb_cnt == 1U && sb[0] == 8U * 4U);
    assert(rl_cnt == 1U && rl[0] == 44U * 4U);
}

static void test_tweak_injection_policy_and_guard_fallback(void) {
    const char *defs = "/var/containers/Bundle/Application/\n";
    const char *ovs =
        "@default:hardened\n"
        "@inject:all:/AppA.app/\n"
        "@inject:custom:/AppB.app/:ModA.dylib,ModB.dylib\n"
        "@inject:disabled:/Strict.app/\n";

    const char *exec_a = "/private/var/containers/Bundle/Application/111/AppA.app/AppA";
    const char *exec_b = "/private/var/containers/Bundle/Application/222/AppB.app/AppB";
    const char *exec_c = "/private/var/containers/Bundle/Application/333/Plain.app/Plain";
    const char *exec_s = "/private/var/containers/Bundle/Application/444/Strict.app/Strict";

    /* @inject lines must not interfere with core_target_rule_eval_layers */
    assert(core_target_rule_eval_layers(defs, ovs, exec_a).mode == CORE_RULE_AUTO);
    assert(core_target_rule_eval_layers(defs, ovs, exec_b).mode == CORE_RULE_AUTO);

    core_inject_eval_t ia = core_target_inject_eval(ovs, exec_a);
    assert(ia.mode == CORE_INJECT_ALL && ia.signature != 0U && ia.custom_list[0] == '\0');

    core_inject_eval_t ib = core_target_inject_eval(ovs, exec_b);
    assert(ib.mode == CORE_INJECT_CUSTOM && ib.signature != 0U &&
           strcmp(ib.custom_list, "ModA.dylib,ModB.dylib") == 0);

    core_inject_eval_t ic = core_target_inject_eval(ovs, exec_c);
    assert(ic.mode == CORE_INJECT_DISABLED && ic.signature == 0U);

    core_inject_eval_t is = core_target_inject_eval(ovs, exec_s);
    assert(is.mode == CORE_INJECT_DISABLED && is.signature == 0U);

    assert(core_target_inject_eval("@disabled\n@inject:all:/AppA.app/\n", exec_a).mode == CORE_INJECT_DISABLED);

    /* Crash Guard step-down: tweaks_blocked first (keeps Hardened CoreNext alive), then Standard, then Off */
    core_guard_state_t st;
    core_guard_state_init(&st);

    core_guard_decision_t d1 = core_guard_evaluate_launch_v2(&st, CORE_RULE_AUTO, 0, ib.mode, ib.signature, 1000, 201);
    assert(d1.use_corenext && d1.allow_tweaks && !d1.suppress_tweakloader && d1.tier == CORE_GUARD_TIER_HARDENED);

    core_guard_decision_t d2 = core_guard_evaluate_launch_v2(&st, CORE_RULE_AUTO, 0, ib.mode, ib.signature, 1002, 202);
    assert(d2.use_corenext && d2.allow_tweaks && st.strikes == 1U);

    /* 2nd early crash disables tweaks first, preserving CoreNext Hardened */
    core_guard_decision_t d3 = core_guard_evaluate_launch_v2(&st, CORE_RULE_AUTO, 0, ib.mode, ib.signature, 1004, 203);
    assert(d3.use_corenext && !d3.allow_tweaks && d3.suppress_tweakloader &&
           d3.tier == CORE_GUARD_TIER_HARDENED && st.tweaks_blocked == 1U &&
           strcmp(st.reason, "tweak_crash_loop") == 0);

    /* Serialization preserves tweaks_blocked + last_inject + last_inject_sig */
    char ser[1024];
    core_guard_state_t parsed;
    assert(core_guard_format(&st, ser, sizeof(ser)));
    assert(core_guard_parse(ser, &parsed));
    assert(parsed.tweaks_blocked == 1U && parsed.last_inject == CORE_INJECT_CUSTOM && parsed.last_inject_sig == ib.signature);

    /* Changing selected tweak list gives a fresh attempt even without reset_epoch */
    const char *ovs_new = "@inject:custom:/AppB.app/:OnlySafe.dylib\n";
    core_inject_eval_t ib_new = core_target_inject_eval(ovs_new, exec_b);
    assert(ib_new.signature != ib.signature);
    core_guard_decision_t d4 = core_guard_evaluate_launch_v2(&parsed, CORE_RULE_AUTO, 0, ib_new.mode, ib_new.signature, 1010, 204);
    assert(d4.use_corenext && d4.allow_tweaks && parsed.tweaks_blocked == 0U && parsed.strikes == 0U);

    /* App bundle names containing substrings must not be hidden */
    assert(!core_path_is_hidden_image("/private/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000001/ShadowedApp.app/ShadowedApp"));
    assert(!core_path_is_hidden_image("/private/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000001/ShadowedApp.app/Frameworks/CustomModule.framework/CustomModule"));
    assert(core_path_is_hidden_image("/Library/Frameworks/Shadow.framework/Shadow"));
    assert(core_path_is_hidden_image("/usr/lib/CoreNext.dylib"));

    /* Dynamic hidden image registration */
    core_path_clear_dynamic_hidden_images();
    assert(!core_path_is_hidden_image("/usr/local/lib/CustomModule.dylib"));

    /* Indirect syscall dispatcher + inline ptrace trap scanner */
    uint32_t trap_text[12] = {
        0x94000003U, /* 0x00: bl 0x0c (dispatcher A) */
        0x94000002U, /* 0x04: bl 0x0c (dispatcher A) */
        0xd65f03c0U, /* 0x08: ret */
        0xd2800010U, /* 0x0c: mov x16, #0 */
        0xd4001001U, /* 0x10: svc #0x80 */
        0xd65f03c0U, /* 0x14: ret */
        0xd2800010U, /* 0x18: uncalled decoy mov x16, #0 */
        0xd4001001U, /* 0x1c: uncalled decoy svc #0x80 */
        0xd2800350U, /* 0x20: mov x16, #0x1a (ptrace) */
        0xd4001001U, /* 0x24: svc #0x80 */
        0xd65f03c0U, /* 0x28: ret */
        0xd65f03c0U  /* 0x2c: ret */
    };
    size_t trap_offs[4] = {0};
    size_t ntrap = core_svc_find_trap_svc_sites((const uint8_t *)trap_text, sizeof(trap_text), trap_offs, 4U);
    assert(ntrap == 2U);
    assert(trap_offs[0] == 0x10U);
    assert(trap_offs[1] == 0x24U);

    uint32_t indirect_pad_text[12] = {
        0x94000002U, /* 0x00: bl #0x08 */
        0xd65f03c0U, /* 0x04: ret */
        0xf9401be7U, /* 0x08: ldr x7, [sp, #0x30] */
        0xd2800010U, /* 0x0c: mov x16, #0 */
        0xaa0003e0U, /* 0x10: mov x0, x0 (benign pad) */
        0xd4001001U, /* 0x14: svc #0x80 */
        0xd65f03c0U, /* 0x18: ret */
        0xf9401be7U, /* 0x1c: indirect stack-arg stub (e.g. ADRP+ADD called) */
        0xd2800010U, /* 0x20: mov x16, #0 */
        0xd4001001U, /* 0x24: svc #0x80 */
        0xd65f03c0U, /* 0x28: ret */
        0xd65f03c0U  /* 0x2c: ret */
    };
    size_t ip_offs[4] = {0};
    size_t nip = core_svc_find_trap_svc_sites((const uint8_t *)indirect_pad_text, sizeof(indirect_pad_text), ip_offs, 4U);
    assert(nip == 2U);
    assert(ip_offs[0] == 0x14U);
    assert(ip_offs[1] == 0x24U);
    core_path_register_hidden_image("/usr/local/lib/CustomModule.dylib");
    assert(core_path_is_hidden_image("/usr/local/lib/CustomModule.dylib"));
    core_path_clear_dynamic_hidden_images();
    assert(!core_path_is_hidden_image("/usr/local/lib/CustomModule.dylib"));
}

int main(void) {
    test_path_norm_and_mounts();
    test_sysctl_tracker();
    test_vm_guard();
    test_slot_redirector();
    test_pointer_stealth_and_diag_ring();
    test_macho_rebind_and_integrity_uuid();
    test_svc_stub_encoding();
    test_crash_guard_and_profiles();
    test_portability_and_heuristics();
    test_sockaddr_and_proc_info_scrub();
    test_indirect_slot_finder();
    test_guard_sink_discovery();
    test_integ_data_guard_and_xs_sanitizer();
    test_universal_integrity_slot_discovery();
    test_integ_watch_windows();
    test_obf_probe_site_finder();
    test_tweak_injection_policy_and_guard_fallback();
    puts("core-next unit tests: all assertions passed");
    return 0;
}
