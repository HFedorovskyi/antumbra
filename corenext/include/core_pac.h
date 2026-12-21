#ifndef CORE_NEXT_PAC_H
#define CORE_NEXT_PAC_H

#include <stdint.h>

#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define CORE_HAS_PTRAUTH 1
#endif
#endif

static inline uintptr_t core_strip_u64(uint64_t val) {
#ifdef CORE_HAS_PTRAUTH
    return (uintptr_t)ptrauth_strip((void *)(uintptr_t)val, ptrauth_key_function_pointer);
#else
    return (uintptr_t)(val & 0x00007fffffffffffULL);
#endif
}

static inline uintptr_t core_strip_ptr(const void *ptr) {
    return core_strip_u64((uint64_t)(uintptr_t)ptr);
}

#endif
