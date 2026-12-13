#!/usr/bin/env bash
set -euo pipefail

REPO_DIR=${1:?usage: gen_apt_repo.sh <repo-dir>}
cd "$REPO_DIR"

[ -d debs ] || { echo "missing debs/ in $REPO_DIR" >&2; exit 1; }

dpkg-scanpackages -m debs /dev/null | sed 's|^Filename: \./|Filename: |' > Packages
gzip -9c Packages > Packages.gz
bzip2 -c Packages > Packages.bz2
xz -c Packages > Packages.xz

FILES=(Packages Packages.gz Packages.bz2 Packages.xz)
{
    cat <<EOF
Origin: Antumbra
Label: Antumbra
Suite: stable
Version: 1.0
Codename: ios
Architectures: iphoneos-arm64
Components: main
Description: Antumbra Rootless Repository (iOS 15-18)
Date: $(LC_ALL=C date -Ru)
EOF
    echo "MD5Sum:"
    for f in "${FILES[@]}"; do
        printf " %s %16s %s\n" "$(md5sum "$f" | awk '{print $1}')" "$(wc -c < "$f" | tr -d ' ')" "$f"
    done
    echo "SHA256:"
    for f in "${FILES[@]}"; do
        printf " %s %16s %s\n" "$(sha256sum "$f" | awk '{print $1}')" "$(wc -c < "$f" | tr -d ' ')" "$f"
    done
} > Release
