#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

UNAME_S=$(uname -s)
if [ "$UNAME_S" = "Darwin" ]; then
    if uname -m | grep -q '^iP'; then
        IOS_CLANG=${IOS_CLANG:-clang}
        IOS_LDID=${IOS_LDID:-ldid}
        IOS_SDK=${IOS_SDK:-/var/jb/usr/share/SDKs/iPhoneOS.sdk}
        HOST_CC=${HOST_CC:-clang}
        HOST_SYSROOT_FLAG="-isysroot $IOS_SDK"
    else
        IOS_CLANG=${IOS_CLANG:-$(xcrun --sdk iphoneos --find clang)}
        IOS_LDID=${IOS_LDID:-$(command -v ldid || echo /opt/theos/toolchain/darwin/iphone/bin/ldid)}
        IOS_SDK=${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}
        HOST_CC=${HOST_CC:-cc}
        HOST_SYSROOT_FLAG=""
    fi
else
    IOS_CLANG=${IOS_CLANG:-/opt/theos/toolchain/linux/iphone/bin/clang}
    IOS_LDID=${IOS_LDID:-/opt/theos/toolchain/linux/iphone/bin/ldid}
    IOS_SDK=${IOS_SDK:-/opt/theos/sdks/iPhoneOS16.5.sdk}
    HOST_CC=${HOST_CC:-cc}
    HOST_SYSROOT_FLAG=""
fi

C_CORE_SRCS=(
    corenext/src/policy/crash_guard.c
    corenext/src/policy/path_norm.c
    corenext/src/policy/sysctl_tracker.c
    corenext/src/policy/vm_guard.c
    corenext/src/hook/slot_redirector.c
    corenext/src/hook/pointer_stealth.c
    corenext/src/adapters/integrity_adapter.c
    corenext/src/adapters/guard_sink_adapter.c
    corenext/src/svc/svc_encode.c
)

OBJC_SRCS=(
    corenext/src/svc/svc_trampoline.S
    corenext/src/svc/svc_engine.m
    corenext/src/runtime/core_hooks.m
    corenext/src/runtime/core_objc.m
    corenext/src/runtime/core_init.m
)

SHIM_SRCS=(
    systemhook-shim/src/main.c
    systemhook-shim/src/common/common.c
    systemhook-shim/src/common/envbuf.c
    systemhook-shim/src/common/hookd_external.c
    systemhook-shim/src/common/memory_hooks.c
    systemhook-shim/src/common/inline.S
    systemhook-shim/deps/libjailbreak/jbclient_mach.c
    systemhook-shim/deps/libjailbreak/jbclient_xpc.c
    systemhook-shim/deps/libjailbreak/inline_svc.c
    systemhook-shim/deps/libjailbreak/inline_svc.S
    systemhook-shim/deps/libjailbreak/hookd.c
    systemhook-shim/deps/litehook/litehook.c
    corenext/src/policy/crash_guard.c
)

run_test() {
    mkdir -p corenext/build
    # shellcheck disable=SC2086
    "$HOST_CC" -std=c99 -O2 -Wall -Wextra -Werror \
        -Icorenext/include -Icorenext/src $HOST_SYSROOT_FLAG \
        -o corenext/build/test_core corenext/tests/test_core.c "${C_CORE_SRCS[@]}"
    ./corenext/build/test_core
}

build_corenext() {
    mkdir -p corenext/build
    "$IOS_CLANG" \
        -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc \
        -Icorenext/include -Icorenext/src \
        -dynamiclib -framework Foundation \
        -o corenext/build/CoreNext.dylib \
        "${C_CORE_SRCS[@]}" "${OBJC_SRCS[@]}"
    "$IOS_LDID" -S corenext/build/CoreNext.dylib
    ls -lh corenext/build/CoreNext.dylib
}

build_shim() {
    mkdir -p systemhook-shim/build
    "$IOS_CLANG" \
        -Isystemhook-shim/src -Isystemhook-shim/deps/include \
        -Isystemhook-shim/deps/litehook -Isystemhook-shim/deps/include/libjailbreak \
        -isysroot "$IOS_SDK" \
        -arch arm64 -arch arm64e \
        -miphoneos-version-min=15.0 \
        -install_name @loader_path/systemhook.dylib \
        -Wno-deprecated-declarations \
        -DBUILD_STANDALONE=0 \
        -Os -moutline \
        -dynamiclib \
        -o systemhook-shim/build/antumbra-systemhook.dylib \
        "${SHIM_SRCS[@]}"
    "$IOS_LDID" -Isystemhook.dylib -Cadhoc -S systemhook-shim/build/antumbra-systemhook.dylib
    ls -lh systemhook-shim/build/antumbra-systemhook.dylib
}

build_prefs() {
    mkdir -p prefs/build/AntumbraPrefs.bundle
    "$IOS_CLANG" \
        -arch arm64 -arch arm64e \
        -miphoneos-version-min=15.0 \
        -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc \
        -Iprefs/src -Icorenext/include \
        -bundle -framework Foundation -framework UIKit -framework QuartzCore -framework CoreGraphics -lobjc \
        -o prefs/build/AntumbraPrefs.bundle/AntumbraPrefs \
        prefs/src/AntumbraPrefs.m corenext/src/policy/crash_guard.c
    "$IOS_LDID" -S prefs/build/AntumbraPrefs.bundle/AntumbraPrefs
    cp prefs/Resources/Info.plist prefs/build/AntumbraPrefs.bundle/Info.plist
    cp prefs/Resources/icon*.png prefs/build/AntumbraPrefs.bundle/
    ls -lh prefs/build/AntumbraPrefs.bundle/AntumbraPrefs
}

build_blacklist() {
    mkdir -p packaging/build
    "$IOS_CLANG" \
        -arch arm64 -arch arm64e \
        -miphoneos-version-min=15.0 \
        -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc \
        -framework Foundation \
        -o packaging/build/antumbra-blacklist \
        packaging/antumbra_blacklist.m
    "$IOS_LDID" -S packaging/build/antumbra-blacklist
    ls -lh packaging/build/antumbra-blacklist
}

build_lated() {
    mkdir -p packaging/build
    "$IOS_CLANG" \
        -arch arm64 \
        -miphoneos-version-min=15.0 \
        -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc \
        -Icorenext/include -Icorenext/src -Isystemhook-shim/deps/include \
        -framework Foundation -framework Security \
        -o packaging/build/antumbra-lated \
        packaging/antumbra_lated.m corenext/src/policy/crash_guard.c
    "$IOS_LDID" -Spackaging/rootless/antumbra_lated_ent.plist packaging/build/antumbra-lated
    ls -lh packaging/build/antumbra-lated
}

case "${1:-deb}" in
    test) run_test ;;
    corenext) build_corenext ;;
    shim) build_shim ;;
    prefs) build_prefs ;;
    blacklist) build_blacklist ;;
    lated) build_lated ;;
    deb)
        run_test
        build_corenext
        build_shim
        build_prefs
        build_blacklist
        build_lated
        bash "$ROOT/packaging/build_deb.sh" "${2:-5.1.25}"
        ;;
    *) echo "usage: $0 [test|corenext|shim|prefs|blacklist|lated|deb [version]]" >&2; exit 2 ;;
esac
