#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=${1:-5.1.19}
CORENEXT_DYLIB=${CORENEXT_DYLIB:-$ROOT/corenext/build/CoreNext.dylib}
SHIM_DYLIB=${SHIM_DYLIB:-$ROOT/systemhook-shim/build/antumbra-systemhook.dylib}
PREFS_BUNDLE=${PREFS_BUNDLE:-$ROOT/prefs/build/AntumbraPrefs.bundle}
BLACKLIST_BIN=${BLACKLIST_BIN:-$ROOT/packaging/build/antumbra-blacklist}
LATED_BIN=${LATED_BIN:-$ROOT/packaging/build/antumbra-lated}
OUT_DIR=${OUT_DIR:-$ROOT/dist}

[ -f "$CORENEXT_DYLIB" ] || { echo "missing CoreNext.dylib: $CORENEXT_DYLIB" >&2; exit 1; }
[ -f "$SHIM_DYLIB" ] || { echo "missing antumbra-systemhook.dylib: $SHIM_DYLIB" >&2; exit 1; }
[ -d "$PREFS_BUNDLE" ] || { echo "missing AntumbraPrefs.bundle: $PREFS_BUNDLE" >&2; exit 1; }
[ -f "$BLACKLIST_BIN" ] || { echo "missing antumbra-blacklist: $BLACKLIST_BIN" >&2; exit 1; }
[ -f "$LATED_BIN" ] || { echo "missing antumbra-lated: $LATED_BIN" >&2; exit 1; }

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/antumbra-deb.XXXXXX")
chmod 755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/var/jb/usr/libexec/antumbra" \
         "$STAGE/var/jb/Library/LaunchDaemons" \
         "$STAGE/var/jb/Library/PreferenceBundles" \
         "$STAGE/var/jb/Library/PreferenceLoader/Preferences" \
         "$STAGE/var/jb/usr/share/doc/me.fedorovskyi.antumbra" \
         "$OUT_DIR"

sed "s/@VERSION@/$VERSION/g" "$ROOT/packaging/rootless/DEBIAN/control.in" > "$STAGE/DEBIAN/control"
cp "$ROOT/packaging/rootless/DEBIAN/postinst" "$STAGE/DEBIAN/postinst"
cp "$ROOT/packaging/rootless/DEBIAN/prerm" "$STAGE/DEBIAN/prerm"
cp "$ROOT/packaging/rootless/DEBIAN/postrm" "$STAGE/DEBIAN/postrm"
chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"
chmod 644 "$STAGE/DEBIAN/control"

STORE="$STAGE/var/jb/usr/libexec/antumbra"
cp "$CORENEXT_DYLIB" "$STORE/CoreNext.dylib"
cp "$SHIM_DYLIB" "$STORE/antumbra-systemhook.dylib"
cp "$BLACKLIST_BIN" "$STORE/antumbra-blacklist"
cp "$LATED_BIN" "$STORE/antumbra-lated"
cp "$ROOT/packaging/rootless/antumbra_targets.default.txt" "$STORE/antumbra_targets.default.txt"
cp "$ROOT/packaging/rootless/antumbra-sync.sh" "$STORE/antumbra-sync.sh"
chmod 755 "$STORE/CoreNext.dylib" "$STORE/antumbra-systemhook.dylib" "$STORE/antumbra-blacklist" "$STORE/antumbra-lated" "$STORE/antumbra-sync.sh"
chmod 644 "$STORE/antumbra_targets.default.txt"

cp "$ROOT/packaging/rootless/com.antumbra.sync.plist" "$STAGE/var/jb/Library/LaunchDaemons/com.antumbra.sync.plist"
cp "$ROOT/packaging/rootless/com.antumbra.lated.plist" "$STAGE/var/jb/Library/LaunchDaemons/com.antumbra.lated.plist"
chmod 644 "$STAGE/var/jb/Library/LaunchDaemons/com.antumbra.sync.plist" \
          "$STAGE/var/jb/Library/LaunchDaemons/com.antumbra.lated.plist"

cp -R "$PREFS_BUNDLE" "$STAGE/var/jb/Library/PreferenceBundles/AntumbraPrefs.bundle"
chmod 755 "$STAGE/var/jb/Library/PreferenceBundles/AntumbraPrefs.bundle"
chmod 755 "$STAGE/var/jb/Library/PreferenceBundles/AntumbraPrefs.bundle/AntumbraPrefs"
chmod 644 "$STAGE/var/jb/Library/PreferenceBundles/AntumbraPrefs.bundle/Info.plist" \
          "$STAGE/var/jb/Library/PreferenceBundles/AntumbraPrefs.bundle/"icon*.png
cp "$ROOT/prefs/Preferences/AntumbraPrefs.plist" "$STAGE/var/jb/Library/PreferenceLoader/Preferences/AntumbraPrefs.plist"
chmod 644 "$STAGE/var/jb/Library/PreferenceLoader/Preferences/AntumbraPrefs.plist"

{ cat "$ROOT/LICENSE"; printf '\n'; cat "$ROOT/NOTICE"; } > "$STAGE/var/jb/usr/share/doc/me.fedorovskyi.antumbra/copyright"
chmod 644 "$STAGE/var/jb/usr/share/doc/me.fedorovskyi.antumbra/copyright"

DEB_PATH="$OUT_DIR/me.fedorovskyi.antumbra_${VERSION}_iphoneos-arm64.deb"
if dpkg-deb --help 2>/dev/null | grep -q -- '--root-owner-group'; then
    dpkg-deb --root-owner-group -Zxz -b "$STAGE" "$DEB_PATH"
else
    dpkg-deb -Zxz -b "$STAGE" "$DEB_PATH"
fi

dpkg-deb -I "$DEB_PATH"
dpkg-deb -c "$DEB_PATH"
ls -lh "$DEB_PATH"
