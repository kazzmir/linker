#!/usr/bin/env bash
# Automake LINK override for the static build-tree libraries used by binutils.
set -euo pipefail

output=$1
shift
inputs=()
needs_bfd_deps=false
for input; do
    case "$input" in
        ../bfd/libbfd.la)
            inputs+=(../bfd/.libs/libbfd.a)
            needs_bfd_deps=true
            ;;
        ../opcodes/libopcodes.la|../libctf/libctf.la|../libctf/libctf-nobfd.la|../libsframe/libsframe.la)
            basename=${input##*/}
            inputs+=("${input%/*}/.libs/${basename%.la}.a")
            ;;
        -L./../zlib|-L../zlib) ;;
        -lz) inputs+=(../zlib/libz.a) ;;
        -lfl) inputs+=("$(gcc -print-file-name=libfl.a)") ;;
        *.o|*.a) inputs+=("$input") ;;
        *) echo "binutils link: unsupported input: $input" >&2; exit 1 ;;
    esac
done
if $needs_bfd_deps; then
    inputs+=(../zlib/libz.a ../libsframe/.libs/libsframe.a)
fi
# libctf also uses zlib. Repeat it after the explicit inputs.
case "$output" in
    readelf) inputs+=(../zlib/libz.a) ;;
esac
exec "${GO_LINKER:?set GO_LINKER to the built linker}" -libc -output "$output" "${inputs[@]}"
