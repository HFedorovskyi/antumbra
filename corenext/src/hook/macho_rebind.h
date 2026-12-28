#ifndef CORE_NEXT_MACHO_REBIND_H
#define CORE_NEXT_MACHO_REBIND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../include/core_pac.h"

#define CORE_REBIND_MAX_SEGMENTS 24

typedef struct {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
} core_mach_header64_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    char segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    int32_t maxprot;
    int32_t initprot;
    uint32_t nsects;
    uint32_t flags;
} core_segment64_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
} core_linkedit_lc_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t rebase_off;
    uint32_t rebase_size;
    uint32_t bind_off;
    uint32_t bind_size;
    uint32_t weak_bind_off;
    uint32_t weak_bind_size;
    uint32_t lazy_bind_off;
    uint32_t lazy_bind_size;
    uint32_t export_off;
    uint32_t export_size;
} core_dyld_info_lc_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint8_t uuid[16];
} core_uuid_lc_t;

typedef struct {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
} core_chained_header_t;

typedef struct {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
} core_starts_in_seg_t;

#define CORE_MH_MAGIC_64         0xfeedfacfu
#define CORE_LC_SEGMENT_64       0x19u
#define CORE_LC_UUID             0x1bu
#define CORE_LC_DYLD_INFO        0x22u
#define CORE_LC_DYLD_INFO_ONLY   0x80000022u
#define CORE_LC_DYLD_CHAINED     0x80000034u
#define CORE_CHAINED_START_NONE  0xFFFFu
#define CORE_CHAINED_START_MULTI 0x8000u

typedef void *(*core_rebind_lookup_fn)(const char *symbol, void *ctx);
typedef void *(*core_rebind_addr_lookup_fn)(uintptr_t resolved_addr, void *ctx);
typedef bool (*core_rebind_store_fn)(uintptr_t slot, void *replacement, void *ctx);

typedef struct {
    char sectname[16];
    char segname[16];
    uint64_t addr;
    uint64_t size;
    uint32_t offset;
    uint32_t align;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t reserved3;
} core_section64_t;

typedef struct {
    const void *mh;
    uintptr_t base;
    int64_t slide;
    uint64_t text_vmaddr;
    const core_segment64_t *seg[CORE_REBIND_MAX_SEGMENTS];
    uint32_t nseg;
    const core_dyld_info_lc_t *dyld_info;
    const core_linkedit_lc_t *chained;
    bool has_uuid;
    uint8_t uuid[16];
} core_rebind_image_t;

static inline int core_uleb128(const uint8_t **pp, const uint8_t *end, uint64_t *out) {
    uint64_t res = 0;
    uint32_t shift = 0;
    const uint8_t *p = *pp;
    while (p < end) {
        uint8_t b = *p++;
        if (shift < 64) res |= ((uint64_t)(b & 0x7fu)) << shift;
        shift += 7;
        if (!(b & 0x80u)) {
            *pp = p;
            *out = res;
            return 1;
        }
    }
    return 0;
}

static inline int core_sleb128(const uint8_t **pp, const uint8_t *end, int64_t *out) {
    uint64_t res = 0;
    uint32_t shift = 0;
    const uint8_t *p = *pp;
    while (p < end) {
        uint8_t b = *p++;
        if (shift < 64) res |= ((uint64_t)(b & 0x7fu)) << shift;
        shift += 7;
        if (!(b & 0x80u)) {
            if (shift < 64 && (b & 0x40u)) res |= (~0ULL) << shift;
            *pp = p;
            *out = (int64_t)res;
            return 1;
        }
    }
    return 0;
}

static inline void core_rebind_parse_image(core_rebind_image_t *img, const void *mh) {
    memset(img, 0, sizeof(*img));
    if (!mh) return;
    img->mh = mh;
    img->base = (uintptr_t)mh;
    const core_mach_header64_t *h = (const core_mach_header64_t *)mh;
    if (h->magic != CORE_MH_MAGIC_64) return;

    const uint8_t *p = (const uint8_t *)mh + sizeof(*h);
    const uint8_t *end = p + h->sizeofcmds;
    for (uint32_t i = 0; i < h->ncmds; i++) {
        if (p + 8 > end) break;
        uint32_t cmd = *(const uint32_t *)p;
        uint32_t cmdsize = *(const uint32_t *)(p + 4);
        if (cmdsize < 8 || p + cmdsize > end) break;
        if (cmd == CORE_LC_SEGMENT_64 && cmdsize >= sizeof(core_segment64_t)) {
            if (img->nseg < CORE_REBIND_MAX_SEGMENTS) {
                img->seg[img->nseg++] = (const core_segment64_t *)p;
            }
        } else if (cmd == CORE_LC_UUID && cmdsize >= sizeof(core_uuid_lc_t)) {
            const core_uuid_lc_t *u = (const core_uuid_lc_t *)p;
            memcpy(img->uuid, u->uuid, 16);
            img->has_uuid = true;
        } else if (cmd == CORE_LC_DYLD_INFO_ONLY || cmd == CORE_LC_DYLD_INFO) {
            if (cmdsize >= sizeof(core_dyld_info_lc_t)) {
                img->dyld_info = (const core_dyld_info_lc_t *)p;
            }
        } else if (cmd == CORE_LC_DYLD_CHAINED) {
            if (cmdsize >= sizeof(core_linkedit_lc_t)) {
                img->chained = (const core_linkedit_lc_t *)p;
            }
        }
        p += cmdsize;
    }

    for (uint32_t i = 0; i < img->nseg; i++) {
        if (strncmp(img->seg[i]->segname, "__TEXT", 6) == 0) {
            img->text_vmaddr = img->seg[i]->vmaddr;
            break;
        }
    }
    img->slide = (int64_t)img->base - (int64_t)img->text_vmaddr;
}

static inline const uint8_t *core_rebind_file_ptr(const core_rebind_image_t *img,
                                                   uint64_t fileoff, uint64_t size) {
    for (uint32_t i = 0; i < img->nseg; i++) {
        const core_segment64_t *s = img->seg[i];
        if (fileoff >= s->fileoff && fileoff - s->fileoff <= s->filesize &&
            size <= s->filesize - (fileoff - s->fileoff)) {
            return (const uint8_t *)((intptr_t)s->vmaddr + (intptr_t)img->slide + (intptr_t)(fileoff - s->fileoff));
        }
    }
    return NULL;
}

static inline bool core_rebind_slot_in_data_ex(const core_rebind_image_t *img, uintptr_t slot,
                                               bool *out_is_auth) {
    for (uint32_t i = 0; i < img->nseg; i++) {
        const core_segment64_t *s = img->seg[i];
        uintptr_t start = (uintptr_t)((intptr_t)s->vmaddr + (intptr_t)img->slide);
        if (slot < start || s->vmsize < sizeof(void *) || slot - start > s->vmsize - sizeof(void *)) {
            continue;
        }
        bool is_auth = (strncmp(s->segname, "__AUTH", 6) == 0);
        if (is_auth || strncmp(s->segname, "__DATA", 6) == 0) {
            if (!is_auth && out_is_auth) {
                const core_section64_t *secs = (const core_section64_t *)(s + 1);
                for (uint32_t j = 0; j < s->nsects; j++) {
                    const core_section64_t *sec = &secs[j];
                    uintptr_t sstart = (uintptr_t)((intptr_t)sec->addr + (intptr_t)img->slide);
                    if (slot >= sstart && sec->size >= sizeof(void *) &&
                        slot - sstart <= sec->size - sizeof(void *) &&
                        strncmp(sec->sectname, "__auth", 6) == 0) {
                        is_auth = true;
                        break;
                    }
                }
            }
            if (out_is_auth) *out_is_auth = is_auth;
            return true;
        }
    }
    return false;
}

static inline bool core_rebind_slot_in_data(const core_rebind_image_t *img, uintptr_t slot) {
    return core_rebind_slot_in_data_ex(img, slot, NULL);
}

static inline uint32_t core_rebind_try_bind_addend(const core_rebind_image_t *img, uint64_t vmaddr,
                                                   const char *sym, int64_t addend,
                                                   core_rebind_lookup_fn lookup,
                                                   core_rebind_store_fn store, void *ctx) {
    if (!sym || !sym[0]) return 0;
    uintptr_t slot = (uintptr_t)((intptr_t)vmaddr + (intptr_t)img->slide);
    bool is_auth = false;
    if (!core_rebind_slot_in_data_ex(img, slot, &is_auth)) return 0;
    if (is_auth && addend != 0) return 0;
    void *rep = lookup(sym, ctx);
    if (!rep) return 0;
    void *val = rep;
    if (addend != 0) {
#ifdef CORE_HAS_PTRAUTH
        uintptr_t base_rep = core_strip_u64((uint64_t)(uintptr_t)rep);
#else
        uintptr_t base_rep = (uintptr_t)rep;
#endif
        val = (void *)(base_rep + (uint64_t)addend);
    }
    return store(slot, val, ctx) ? 1u : 0u;
}

static inline uint32_t core_rebind_try_bind(const core_rebind_image_t *img, uint64_t vmaddr,
                                            const char *sym, core_rebind_lookup_fn lookup,
                                            core_rebind_store_fn store, void *ctx) {
    return core_rebind_try_bind_addend(img, vmaddr, sym, 0, lookup, store, ctx);
}

static inline uint32_t core_rebind_walk_dyld_info(const core_rebind_image_t *img,
                                                   uint32_t fileoff, uint32_t filesize, bool lazy,
                                                   core_rebind_lookup_fn lookup,
                                                   core_rebind_store_fn store, void *ctx) {
    if (!fileoff || !filesize) return 0;
    const uint8_t *p = core_rebind_file_ptr(img, fileoff, filesize);
    if (!p) return 0;
    const uint8_t *end = p + filesize;

    uint32_t applied = 0;
    uint64_t addr = 0;
    const char *sym = NULL;
    int64_t addend = 0;

    while (p < end) {
        uint8_t byte = *p++;
        uint8_t op = byte & 0xF0u;
        uint8_t imm = byte & 0x0Fu;
        uint64_t val = 0;
        switch (op) {
        case 0x00u:
            if (lazy) {
                addend = 0;
                continue;
            }
            return applied;
        case 0x10u:
        case 0x30u:
        case 0x50u:
            break;
        case 0x20u:
            if (!core_uleb128(&p, end, &val)) return applied;
            break;
        case 0x40u: {
            const uint8_t *st = p;
            while (p < end && *p) p++;
            if (p >= end) return applied;
            sym = (const char *)st;
            p++;
            break;
        }
        case 0x60u:
            if (!core_sleb128(&p, end, &addend)) return applied;
            break;
        case 0x70u:
            if (!core_uleb128(&p, end, &val) || imm >= img->nseg) return applied;
            addr = img->seg[imm]->vmaddr + val;
            break;
        case 0x80u:
            if (!core_uleb128(&p, end, &val)) return applied;
            addr += val;
            break;
        case 0x90u:
            applied += core_rebind_try_bind_addend(img, addr, sym, addend, lookup, store, ctx);
            addr += sizeof(void *);
            break;
        case 0xA0u:
            if (!core_uleb128(&p, end, &val)) return applied;
            applied += core_rebind_try_bind_addend(img, addr, sym, addend, lookup, store, ctx);
            addr += sizeof(void *) + val;
            break;
        case 0xB0u:
            applied += core_rebind_try_bind_addend(img, addr, sym, addend, lookup, store, ctx);
            addr += sizeof(void *) + (uint64_t)imm * sizeof(void *);
            break;
        case 0xC0u: {
            uint64_t cnt = 0, skip = 0;
            if (!core_uleb128(&p, end, &cnt) || !core_uleb128(&p, end, &skip)) return applied;
            for (uint64_t i = 0; i < cnt && p <= end; i++) {
                applied += core_rebind_try_bind_addend(img, addr, sym, addend, lookup, store, ctx);
                addr += sizeof(void *) + skip;
            }
            break;
        }
        default:
            return applied;
        }
    }
    return applied;
}

static inline const char *core_rebind_chained_sym(const core_chained_header_t *h,
                                                  uint32_t ordinal,
                                                  const uint8_t *data,
                                                  const uint8_t *data_end) {
    if (ordinal >= h->imports_count) return NULL;
    const uint8_t *imports = data + h->imports_offset;
    const uint8_t *symbols = data + h->symbols_offset;
    uint32_t name_off = 0;
    if (h->imports_format == 1) {
        if (imports + (uint64_t)(ordinal + 1) * 4 > data_end) return NULL;
        name_off = ((const uint32_t *)imports)[ordinal] >> 9;
    } else if (h->imports_format == 2) {
        if (imports + (uint64_t)(ordinal + 1) * 8 > data_end) return NULL;
        name_off = ((const uint32_t *)imports)[ordinal * 2] >> 9;
    } else if (h->imports_format == 3) {
        if (imports + (uint64_t)(ordinal + 1) * 16 > data_end) return NULL;
        name_off = ((const uint32_t *)imports)[ordinal * 4 + 1];
    } else {
        return NULL;
    }
    if (symbols + name_off >= data_end) return NULL;
    const char *name = (const char *)(symbols + name_off);
    if (!memchr(name, 0, (size_t)(data_end - (const uint8_t *)name))) return NULL;
    return name;
}

static inline uint32_t core_rebind_walk_chain(const core_rebind_image_t *img,
                                              uintptr_t loc, uint16_t fmt,
                                              const core_chained_header_t *h,
                                              const uint8_t *data, const uint8_t *data_end,
                                              core_rebind_lookup_fn lookup,
                                              core_rebind_store_fn store, void *ctx) {
    uint32_t applied = 0;
    for (uint32_t step = 0; step < 4096; step++) {
        if (!core_rebind_slot_in_data(img, loc)) break;
        uint64_t val = *(const uint64_t *)loc;
        uint64_t ord = 0, next = 0;
        uint32_t stride = 8;
        int is_bind = 0;

        switch (fmt) {
        case 1: case 7: case 9: case 10: case 11: case 12:
            is_bind = (int)((val >> 62) & 1);
            next = (val >> 51) & 0x7FFu;
            stride = 8;
            ord = (fmt == 11) ? (val & 0xFFFFFFu) : (val & 0xFFFFu);
            break;
        case 2: case 6:
            is_bind = (int)((val >> 63) & 1);
            next = (val >> 51) & 0xFFFu;
            stride = 4;
            ord = val & 0xFFFFFFu;
            break;
        default:
            return applied;
        }

        if (is_bind) {
            const char *sym = core_rebind_chained_sym(h, (uint32_t)ord, data, data_end);
            if (sym) {
                void *rep = lookup(sym, ctx);
                if (rep && store(loc, rep, ctx)) applied++;
            }
        }
        if (!next) break;
        loc += next * stride;
    }
    return applied;
}

static inline uint32_t core_rebind_walk_chained(const core_rebind_image_t *img,
                                                core_rebind_lookup_fn lookup,
                                                core_rebind_store_fn store, void *ctx) {
    const core_linkedit_lc_t *lc = img->chained;
    if (!lc || !lc->dataoff || lc->datasize < sizeof(core_chained_header_t)) return 0;
    const uint8_t *data = core_rebind_file_ptr(img, lc->dataoff, lc->datasize);
    if (!data) return 0;
    const uint8_t *data_end = data + lc->datasize;
    const core_chained_header_t *h = (const core_chained_header_t *)data;
    if (h->fixups_version != 0 || h->symbols_format != 0) return 0;
    if (h->starts_offset + 4 > lc->datasize) return 0;

    uint32_t seg_count = *(const uint32_t *)(data + h->starts_offset);
    if (seg_count > img->nseg || h->starts_offset + 4 + (uint64_t)seg_count * 4 > lc->datasize) return 0;

    const uint8_t *starts = data + h->starts_offset;
    const uint32_t *seg_info = (const uint32_t *)(starts + 4);
    uint32_t applied = 0;

    for (uint32_t si = 0; si < seg_count; si++) {
        uint32_t info_off = seg_info[si];
        const uint8_t *ss_bytes = starts + info_off;
        if (!info_off || ss_bytes < starts || (uint64_t)(data_end - ss_bytes) < 22) continue;
        const core_starts_in_seg_t *ss = (const core_starts_in_seg_t *)ss_bytes;
        if (ss->page_size == 0 || (uint64_t)(data_end - ss_bytes) < 22 + (uint64_t)ss->page_count * 2) continue;

        const uint16_t *page_start = (const uint16_t *)(ss_bytes + 22);
        uintptr_t seg_base = img->base + (uintptr_t)ss->segment_offset;
        for (uint32_t pg = 0; pg < ss->page_count; pg++) {
            uint16_t st = page_start[pg];
            if (st == CORE_CHAINED_START_NONE) continue;
            if (st & CORE_CHAINED_START_MULTI) {
                uint32_t idx = st & 0x7FFFu;
                while (idx < ss->page_count && page_start[idx] != CORE_CHAINED_START_NONE) {
                    applied += core_rebind_walk_chain(
                        img, seg_base + (uintptr_t)pg * ss->page_size + page_start[idx],
                        ss->pointer_format, h, data, data_end, lookup, store, ctx);
                    idx++;
                }
            } else {
                applied += core_rebind_walk_chain(
                    img, seg_base + (uintptr_t)pg * ss->page_size + st,
                    ss->pointer_format, h, data, data_end, lookup, store, ctx);
            }
        }
    }
    return applied;
}

static inline uint32_t core_rebind_image(const void *mh, core_rebind_lookup_fn lookup,
                                         core_rebind_store_fn store, void *ctx) {
    if (!mh || !lookup || !store) return 0;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    if (!img.nseg) return 0;

    uint32_t applied = 0;
    if (img.dyld_info) {
        applied += core_rebind_walk_dyld_info(&img, img.dyld_info->bind_off,
                                              img.dyld_info->bind_size, false, lookup, store, ctx);
        applied += core_rebind_walk_dyld_info(&img, img.dyld_info->lazy_bind_off,
                                              img.dyld_info->lazy_bind_size, true, lookup, store, ctx);
    }
    return applied;
}

static inline uint32_t core_rebind_got_by_addr(const void *mh,
                                               core_rebind_addr_lookup_fn lookup_addr,
                                               core_rebind_store_fn store, void *ctx) {
    if (!mh || !lookup_addr || !store) return 0;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    if (!img.nseg) return 0;

    uint32_t applied = 0;
    for (uint32_t si = 0; si < img.nseg; si++) {
        const core_segment64_t *seg = img.seg[si];
        if (strncmp(seg->segname, "__DATA", 6) != 0 && strncmp(seg->segname, "__AUTH", 6) != 0) {
            continue;
        }
        const core_section64_t *secs = (const core_section64_t *)(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; j++) {
            const core_section64_t *sec = &secs[j];
            uint32_t stype = sec->flags & 0xFFu;
            bool is_got = (stype == 0x6u || stype == 0x7u ||
                           strncmp(sec->sectname, "__got", 5) == 0 ||
                           strncmp(sec->sectname, "__la_symbol_ptr", 15) == 0);
            if (!is_got || sec->size < sizeof(uintptr_t)) continue;
            /* Skip PAC-signed auth_got when scanning unsigned resolved pointers */
            if (strncmp(sec->sectname, "__auth_got", 10) == 0) continue;

            uintptr_t start = (uintptr_t)((intptr_t)sec->addr + (intptr_t)img.slide);
            size_t count = (size_t)(sec->size / sizeof(uintptr_t));
            const uintptr_t *slots = (const uintptr_t *)start;
            for (size_t k = 0; k < count; k++) {
                uintptr_t cur = slots[k];
                if (cur < 0x100000000ULL) continue;
                void *rep = lookup_addr(core_strip_u64((uint64_t)cur), ctx);
                if (rep && store((uintptr_t)&slots[k], rep, ctx)) {
                    applied++;
                }
            }
        }
    }
    return applied;
}

typedef void (*core_rebind_match_log_fn)(uintptr_t slot, uintptr_t resolved_addr, void *ctx);

static inline uint32_t core_rebind_data_stubs_by_addr(const void *mh,
                                                      core_rebind_addr_lookup_fn lookup_addr,
                                                      core_rebind_store_fn store,
                                                      core_rebind_match_log_fn on_match,
                                                      void *ctx) {
    if (!mh || !lookup_addr || !store) return 0;
    core_rebind_image_t img;
    core_rebind_parse_image(&img, mh);
    if (!img.nseg) return 0;

    uintptr_t stubs_start = 0, stubs_end = 0;
    uintptr_t data_start = 0, data_end = 0;
    for (uint32_t si = 0; si < img.nseg; si++) {
        const core_segment64_t *seg = img.seg[si];
        if (strncmp(seg->segname, "__TEXT", 6) == 0) {
            const core_section64_t *secs = (const core_section64_t *)(seg + 1);
            for (uint32_t j = 0; j < seg->nsects; j++) {
                if (strncmp(secs[j].sectname, "__stubs", 7) == 0 && secs[j].size >= 12) {
                    stubs_start = (uintptr_t)((intptr_t)secs[j].addr + (intptr_t)img.slide);
                    stubs_end = stubs_start + (uintptr_t)secs[j].size;
                }
            }
        } else if (strcmp(seg->segname, "__DATA") == 0) {
            data_start = (uintptr_t)((intptr_t)seg->vmaddr + (intptr_t)img.slide);
            data_end = data_start + (uintptr_t)seg->vmsize;
        }
    }
    if (!stubs_start || !data_start || stubs_end <= stubs_start) return 0;

    uint32_t applied = 0;
    for (uintptr_t pc = stubs_start; pc + 12 <= stubs_end; pc += 12) {
        uint32_t w0 = 0, w1 = 0, w2 = 0;
        memcpy(&w0, (const void *)pc, 4);
        memcpy(&w1, (const void *)(pc + 4), 4);
        memcpy(&w2, (const void *)(pc + 8), 4);
        /* adrp x16, #page; ldr x16, [x16, #imm12*8]; br x16 */
        if ((w0 & 0x9f00001fU) == 0x90000010U &&
            (w1 & 0xffc003ffU) == 0xf9400210U &&
            w2 == 0xd61f0200U) {
            int64_t immlo = (int64_t)((w0 >> 29) & 3U);
            int64_t immhi = (int64_t)((w0 >> 5) & 0x7ffffU);
            int64_t page_off = ((immhi << 2) | immlo) << 12;
            if (page_off & (1LL << 32)) page_off -= (1LL << 33);
            uint64_t slot_u = (uint64_t)((int64_t)(pc & ~0xfffULL) + page_off + (int64_t)(((w1 >> 10) & 0xfffU) << 3));
            if (slot_u >= (uint64_t)data_start && slot_u + sizeof(uintptr_t) <= (uint64_t)data_end) {
                uintptr_t slot = (uintptr_t)slot_u;
                uintptr_t cur = *(const uintptr_t *)slot;
                if (cur < 0x100000000ULL) continue;
                uintptr_t raw = (uintptr_t)core_strip_u64((uint64_t)cur);
                void *rep = lookup_addr(raw, ctx);
                if (rep && store(slot, rep, ctx)) {
                    if (on_match) on_match(slot, raw, ctx);
                    applied++;
                }
            }
        }
    }
    return applied;
}

#endif
