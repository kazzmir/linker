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
back to GCC. PIC compilation allows imported data to use the GOT rather than
requiring copy relocations. Do not add `-no-pie` to the global build flags;
that also affects GCC's links of PostgreSQL shared modules.

The Go linker does not implement `--export-dynamic`, so the resulting server
cannot load modules that import backend symbols. In particular, use the
GCC-linked server for `initdb`, which installs PL/pgSQL. To smoke-test core SQL
as a non-root user, switch the installed server after initialization:

```sh
bin="$work/install/bin"
"$bin/initdb" -D "$work/data" --no-locale -A trust
mv "$bin/postgres" "$bin/postgres.gcc"
cp "$work/postgres" "$bin/postgres"
mkdir "$work/socket"
"$bin/pg_ctl" -D "$work/data" -l "$work/server.log" \
    -o "-c listen_addresses='' -k $work/socket" -w start
"$bin/psql" -h "$work/socket" -d postgres -v ON_ERROR_STOP=1 \
    -c 'SELECT sum(n) FROM generate_series(1, 100) AS s(n);'
"$bin/pg_ctl" -D "$work/data" -w stop
```

Use `postgres-link.py --print-command` to capture a shell command for repeated
linker-only runs without paying for `make` or Python on every sample.
