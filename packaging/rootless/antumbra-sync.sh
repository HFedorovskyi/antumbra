#!/bin/sh
set -e

BASEBIN="/var/jb/basebin"
if [ ! -d "$BASEBIN" ]; then
    for cand in /private/preboot/*/dopamine-*/procursus/basebin; do
        if [ -d "$cand" ]; then
            BASEBIN="$cand"
            break
        fi
    done
fi
[ -d "$BASEBIN" ] || exit 0

JBROOT_DIR="${BASEBIN%/basebin}"
STORE_DIR="$JBROOT_DIR/usr/libexec/antumbra"
JBCTL="$BASEBIN/jbctl"
export PATH="$JBROOT_DIR/usr/local/bin:$JBROOT_DIR/usr/bin:$JBROOT_DIR/bin:/usr/bin:/bin"

if [ ! -f "$BASEBIN/systemhook.dylib" ] && [ ! -f "$BASEBIN/systemhook.dylib.orig" ]; then
    exit 0
fi

# Snapshot trustcache once to avoid redundant jbctl/ldid calls during boot load.
TC_CACHE=""
if [ -x "$JBCTL" ]; then
    TC_CACHE=$("$JBCTL" trustcache info 2>/dev/null || true)
fi

add_trustcache_once() {
    f="$1"
    [ -f "$f" ] || return 0
    [ -x "$JBCTL" ] || return 0
    command -v ldid >/dev/null 2>&1 || return 0
    for h in $(ldid -h "$f" 2>/dev/null | sed -n 's/^CDHash=//p' | cut -c1-40); do
        if [ -n "$TC_CACHE" ] && printf '%s\n' "$TC_CACHE" | grep -iq "$h"; then
            continue
        fi
        "$JBCTL" trustcache add "$h" >/dev/null 2>&1 || true
        TC_CACHE="$TC_CACHE
$h"
    done
}

sync_file() {
    name="$1"
    mode="$2"
    src="$STORE_DIR/$name"
    dst="$BASEBIN/$name"
    [ -f "$src" ] || return 0
    if [ -f "$dst" ] && cmp -s "$src" "$dst" 2>/dev/null; then
        return 0
    fi
    if [ "$mode" = "755" ]; then
        add_trustcache_once "$src"
    fi
    rm -f "$dst.new"
    cp -p "$src" "$dst.new"
    chown 0:0 "$dst.new" 2>/dev/null || true
    chmod "$mode" "$dst.new" 2>/dev/null || true
    mv -f "$dst.new" "$dst"
}

if [ -d "$STORE_DIR" ]; then
    sync_file "CoreNext.dylib" "755"
    sync_file "antumbra_targets.default.txt" "644"
    sync_file "antumbra-systemhook.dylib" "755"
    sync_file "antumbra-blacklist" "755"
    sync_file "antumbra-lated" "755"
fi

if [ ! -f "$BASEBIN/corenext_targets.txt" ] && [ -f "$BASEBIN/antumbra_targets.default.txt" ]; then
    cp -p "$BASEBIN/antumbra_targets.default.txt" "$BASEBIN/corenext_targets.txt"
    chown 0:0 "$BASEBIN/corenext_targets.txt" 2>/dev/null || true
    chmod 644 "$BASEBIN/corenext_targets.txt"
fi

if [ -f "$BASEBIN/systemhook.dylib" ] && [ ! -f "$BASEBIN/systemhook.dylib.orig" ]; then
    if [ ! -f "$BASEBIN/antumbra-systemhook.dylib" ] || ! cmp -s "$BASEBIN/systemhook.dylib" "$BASEBIN/antumbra-systemhook.dylib" 2>/dev/null; then
        cp -p "$BASEBIN/systemhook.dylib" "$BASEBIN/systemhook.dylib.orig"
    fi
fi

if [ -f "$BASEBIN/antumbra-systemhook.dylib" ]; then
    if [ ! -f "$BASEBIN/systemhook.dylib" ] || ! cmp -s "$BASEBIN/antumbra-systemhook.dylib" "$BASEBIN/systemhook.dylib" 2>/dev/null; then
        add_trustcache_once "$BASEBIN/antumbra-systemhook.dylib"
        rm -f "$BASEBIN/systemhook.dylib.new"
        cp -p "$BASEBIN/antumbra-systemhook.dylib" "$BASEBIN/systemhook.dylib.new"
        chown 0:0 "$BASEBIN/systemhook.dylib.new" 2>/dev/null || true
        chmod 755 "$BASEBIN/systemhook.dylib.new"
        mv -f "$BASEBIN/systemhook.dylib.new" "$BASEBIN/systemhook.dylib"
    fi
fi

# Ensure key binaries remain trusted even when already present in basebin.
add_trustcache_once "$BASEBIN/CoreNext.dylib"
add_trustcache_once "$BASEBIN/systemhook.dylib"
add_trustcache_once "$STORE_DIR/antumbra-lated"
add_trustcache_once "$BASEBIN/antumbra-blacklist"
add_trustcache_once "$JBROOT_DIR/Library/PreferenceBundles/AntumbraPrefs.bundle/AntumbraPrefs"

if [ -x "$BASEBIN/antumbra-blacklist" ]; then
    "$BASEBIN/antumbra-blacklist" >/dev/null 2>&1 || true
fi

exit 0
