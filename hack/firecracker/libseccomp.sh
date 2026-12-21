#!/usr/bin/env bash
# Firecracker's seccompiler links the host's libseccomp at build time and needs 2.6 or later
# (`seccomp_export_bpf_mem`); the runners' distribution has 2.5. Builds the pinned release into
# a prefix: nothing is installed system-wide.
#   hack/firecracker/libseccomp.sh <prefix>
set -euo pipefail
VERSION=2.6.0
SHA256=83b6085232d1588c379dc9b9cae47bb37407cf262e6e74993c61ba72d2a784dc
PREFIX=$(mkdir -p "${1:?prefix}" && cd "$1" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
curl -fsSL "https://github.com/seccomp/libseccomp/releases/download/v$VERSION/libseccomp-$VERSION.tar.gz" -o "$WORK/src.tar.gz"
echo "$SHA256  $WORK/src.tar.gz" | sha256sum -c --quiet -
tar -xzf "$WORK/src.tar.gz" -C "$WORK"
cd "$WORK/libseccomp-$VERSION"
./configure --prefix="$PREFIX" --libdir="$PREFIX/lib" --disable-static --disable-python >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
test -e "$PREFIX/lib/libseccomp.so.2"
echo "libseccomp $VERSION source sha256 $SHA256" > "$PREFIX/SOURCE"
cat "$PREFIX/SOURCE"
