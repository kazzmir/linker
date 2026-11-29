#!/usr/bin/env bash
# Build binutils from source and replace the selected programs' final link steps.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "usage: $0 BINUTILS_SOURCE_DIR NEW_BUILD_DIR" >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
source_dir=$(cd -- "$1" && pwd)
if [[ ! -f "$source_dir/binutils/Makefile.am" ]]; then
    echo "not a binutils source tree: $source_dir" >&2
    exit 2
fi
mkdir -- "$2"
build_dir=$(cd -- "$2" && pwd)
export GO_LINKER="$build_dir/go-linker"
(cd "$repo" && go build -o "$GO_LINKER" ./cmd/linker)

cd "$build_dir"
"$source_dir/configure" \
    --disable-gdb --disable-gprof --disable-gprofng --disable-gas \
    --disable-ld --disable-gold --disable-nls --disable-sim --disable-werror \
    --disable-debuginfod --disable-shared --without-zstd --without-system-zlib \
    CFLAGS='-O2 -fPIC -fno-lto -ftls-model=local-exec' MAKEINFO=true

# Build the libraries and configure binutils, without linking its executables.
make -j"${JOBS:-4}" MAKEINFO=true all-bfd all-libiberty all-opcodes all-libctf configure-binutils
programs=(addr2line ar cxxfilt elfedit nm-new objcopy objdump ranlib readelf size strings strip-new)
make -C binutils -j"${JOBS:-4}" MAKEINFO=true \
    "LINK=\"$repo/test/binutils-link-step.sh\" \$@" "${programs[@]}"

cd binutils
for program in "${programs[@]}"; do
    "./$program" --version > /dev/null
done
[[ $(./cxxfilt _Z3foov) == 'foo()' ]]
./objcopy elfedit.o "$build_dir/smoke.o"
./strip-new -g "$build_dir/smoke.o"
./ar rcs "$build_dir/smoke.a" "$build_dir/smoke.o"
./ranlib "$build_dir/smoke.a"
[[ $(./ar t "$build_dir/smoke.a") == smoke.o ]]
./nm-new "$build_dir/smoke.a" > "$build_dir/smoke.nm"
grep -q ' T main$' "$build_dir/smoke.nm"
./readelf -h "$build_dir/smoke.o" > "$build_dir/smoke.elf"
grep -q 'REL (Relocatable file)' "$build_dir/smoke.elf"
echo "Linked and tested ${#programs[@]} programs in $PWD"
