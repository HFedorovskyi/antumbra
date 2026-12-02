#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/adapters/purelive_adapter.h"
#include "../src/hook/macho_rebind.h"
#include "../src/hook/pointer_stealth.h"
#include "../src/hook/slot_redirector.h"
#include "../src/policy/path_norm.h"
#include "../src/policy/sysctl_tracker.h"
#include "../src/policy/vm_guard.h"
#include "../src/svc/svc_engine.h"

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
    assert(!core_path_is_restricted("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"));
    assert(!core_path_is_restricted("/private/var/mobile/Containers/Data/Application/1234/Library/Caches/test"));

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

static void test_macho_rebind_and_purelive_uuid(void) {
    /* Synthetic Mach-O 64 with __TEXT, __DATA (1 GOT slot), LC_UUID (PureLiveSDK), LC_DYLD_INFO */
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

    assert(core_purelive_should_skip_svc(image, "/App/Frameworks/PureLiveSDK.framework/PureLiveSDK"));
    assert(!core_purelive_should_skip_svc(image, "/App/Frameworks/Other.framework/Other"));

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

int main(void) {
    test_path_norm_and_mounts();
    test_sysctl_tracker();
    test_vm_guard();
    test_slot_redirector();
    test_pointer_stealth_and_diag_ring();
    test_macho_rebind_and_purelive_uuid();
    test_svc_stub_encoding();
    puts("core-next unit tests: all assertions passed");
    return 0;
}
