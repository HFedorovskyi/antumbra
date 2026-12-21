#ifndef CORE_NEXT_OBJC_H
#define CORE_NEXT_OBJC_H

#include <objc/runtime.h>
#include <stdbool.h>
#include "../hook/pointer_stealth.h"

void core_objc_install(core_diag_ring_t *diag);
void core_objc_try_late_hooks(const char *loaded_path);
const void *core_objc_lookup_orig_imp(const void *hook_addr);
bool core_objc_is_hidden_class(Class cls);
bool core_objc_is_hidden_image_path(const char *path);
void core_objc_set_tweak_loading(bool loading);

#endif
