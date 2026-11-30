# PostgreSQL 19.0 link check

On x86-64 Linux with GCC, glibc development files, GNU make, binutils, Go,
Python 3, Perl, Bison, and Flex, run from the linker repository root:

```sh
repo=$PWD
work=$(mktemp -d)
go build -o "$work/go-linker" ./cmd/linker
tar -xf test/postgresql-19.0.tar.bz2 -C "$work"
cd "$work/postgresql-19.0"
./configure --prefix="$work/install" --without-icu --without-readline --without-zlib \
    CFLAGS='-O2 -g -fPIC'
make -j"$(nproc)"
make install
python3 "$repo/test/postgres-link.py" "$PWD" "$work/go-linker" "$work/postgres"
"$work/postgres" --version
```

GCC builds PostgreSQL and links its tools and modules. The adapter replays
only the final backend executable link with the Go linker, without falling
back to GCC. Pass `--pie` to `postgres-link.py` to emit a position-independent
server using the PIE startup objects. For example:

```sh
python3 "$repo/test/postgres-link.py" --pie "$PWD" "$work/go-linker" "$work/postgres"
readelf -h -d "$work/postgres"  # ET_DYN and FLAGS_1: PIE
```

For a fixed-address non-PIC backend, configure a separate tree with
`CFLAGS='-O2 -g -fno-pie'`, then build the server with
`make -j"$(nproc)" -C src/backend LDFLAGS_EX_BE='-no-pie -Wl,--export-dynamic'`
and replay its link without `--pie`. The linker uses copy relocations for
imported data and canonical PLT stubs for direct function addresses such as
`memcmp`. Do not add `-no-pie` to the global build flags; that also affects
GCC's links of PostgreSQL shared modules.

The adapter forwards PostgreSQL's `--export-dynamic` as `-rdynamic`, so
loadable modules can resolve backend symbols. It also forwards `--as-needed`
and embeds the configured runtime library search path with `-rpath`.
The replay searches GCC's `libgcc.a` before `libgcc_s.so.1`, so the integer-
division helpers come from the archive and `--as-needed` can drop the unused
shared runtime. Check with `readelf -Wd "$work/postgres"`: with the build
above, the direct dependencies are `libm.so.6` and `libc.so.6`, matching GCC's
link. To smoke-test as a non-root
user, install the Go-linked server before running `initdb`:

```sh
bin="$work/install/bin"
mv "$bin/postgres" "$bin/postgres.gcc"
cp "$work/postgres" "$bin/postgres"
"$bin/initdb" -D "$work/data" --no-locale -A trust
mkdir "$work/socket"
"$bin/pg_ctl" -D "$work/data" -l "$work/server.log" \
    -o "-c listen_addresses='' -k $work/socket" -w start
"$bin/psql" -h "$work/socket" -d postgres -v ON_ERROR_STOP=1 \
    -c 'DO $$ BEGIN PERFORM 1; END $$;' \
    -c 'SELECT sum(n) FROM generate_series(1, 100) AS s(n);'
"$bin/pg_ctl" -D "$work/data" -w stop
```

Use `postgres-link.py --print-command` to capture a shell command for repeated
linker-only runs without paying for `make` or Python on every sample.

## Debug information

The linker now preserves and relocates DWARF from the `-g` inputs on x86-64,
including with `--pie`. Use `readelf --debug-dump=decodedline "$work/postgres"`
to inspect source lines, or `addr2line -f -e "$work/postgres" ADDRESS` to
resolve a link-time address (subtract the load bias from a PIE runtime address).
`nm "$work/postgres"` reads the full ELF symbol table, including local symbols.
`readelf -Wl "$work/postgres"` also shows `GNU_EH_FRAME`, the program header
that exposes the runtime unwind index, and `GNU_RELRO`, which marks pages the
loader makes read-only after relocation.

## Profiling with DWARF enabled

On x86-64 Linux (GCC 15.2, Go 1.27.3), we profiled the PostgreSQL 19.0 PIE
link with DWARF, a build ID, and `-z now` enabled. Across 12 baseline CPU
profiles, collecting DWARF accounted for about 28% of samples, including
repeated growth of the output buffers. The allocation profiles attributed
about 216 MiB per link to appending unmerged DWARF data alone.

The linker now reserves bounded capacity from uncompressed input section
sizes, reads directly into the reserved output buffers when possible, and
reuses a scratch buffer for ordinary DWARF relocation sections. String-offset
maps reserve one entry per input string. Compressed input and sections that
exceed the reservation still use the normal read-and-grow path.

| Linker-only metric | Baseline (`e72d105`) | Optimized |
| --- | ---: | ---: |
| Median wall time | 580 ms | 503 ms |
| Median process CPU (user + system) | 614 ms | 475 ms |
| Median peak RSS | 209.1 MiB | 155.9 MiB |
| Sampled allocation volume under `LinkExecutable`, per link | 490 MiB | 186 MiB |

Timings and RSS are from 30 uninstrumented runs per binary, after three
warmups, alternating which binary went first. Allocation volumes are samples
from 12 instrumented runs per binary. The linked files were byte-identical,
including their build IDs, when both linker builds used the same revision note.

## Historical profile results (without DWARF)

Both binaries in this comparison predate DWARF support and omit debug sections.

On x86-64 Linux (GCC 15, Go 1.27.3), we relinked the same objects with the
baseline (`4c4e373`) and optimized linkers. Timing and peak RSS are medians
of 40 uninstrumented runs per binary, with two warmups and rotating run order.
CPU and allocation profiles used 24 runs per binary with the temporary Go
profiling overlay described in [qemu-build.md](qemu-build.md).

| Linker-only metric | Baseline | Optimized |
| --- | ---: | ---: |
| Wall time | 312.8 ms | 210.4 ms |
| Process CPU (user + system) | 298.1 ms | 184.5 ms |
| Peak RSS | 64.0 MiB | 62.9 MiB |
| Sampled allocations under `LinkExecutable`, per link | 91.4 MiB | 68.9 MiB |

Repeated ELF section-name searches accounted for about a third of baseline
CPU samples. Searching once per distinct name in each pass preserved the
first matching offset (including suffix matches). Reusing decoded symbol
tables from input selection and keeping the null symbol implicit avoided
decoding the same tables twice and copying them to prepend a null entry.
After both changes, the backend binaries differed only in the linker revision
note. The optimized server started and returned `5050` in the SQL smoke test.
