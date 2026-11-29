#!/usr/bin/env bash
# Build the x86-64 Linux user-mode emulator with the Go linker.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "usage: $0 QEMU_SOURCE_ZIP NEW_BUILD_DIR" >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
archive=$(realpath -- "$1")
mkdir -- "$2"
work=$(cd -- "$2" && pwd)
build="$work/build"
mkdir "$build"
unzip -q "$archive" -d "$work"
source_dir="$work/qemu-11.1.4"
if [[ ! -x "$source_dir/configure" ]]; then
    echo "expected qemu-11.1.4/configure in $archive" >&2
    exit 2
fi

# The GitHub ZIP excludes these dependencies; Meson uses the pinned wrap revisions.
(cd "$source_dir" && meson subprojects download keycodemapdb berkeley-softfloat-3 berkeley-testfloat-3)
export GO_LINKER="$build/go-linker"
(cd "$repo" && go build -o "$GO_LINKER" ./cmd/linker)

cd "$build"
"$source_dir/configure" \
    --cc="$repo/test/qemu-cc.py" \
    --target-list=x86_64-linux-user --without-default-features \
    --disable-plugins --disable-docs --disable-pie --disable-download \
    --extra-cflags='-fPIC -ftls-model=local-exec -fno-lto'
ninja -j "${JOBS:-4}" qemu-x86_64

./qemu-x86_64 --version
[[ $(./qemu-x86_64 /bin/echo 'hello from QEMU') == 'hello from QEMU' ]]
echo "Linked and tested $build/qemu-x86_64"
