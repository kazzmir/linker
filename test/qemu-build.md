# QEMU 11.1.4 build check

On an x86-64 Linux host with glibc 2.34 or newer, install GCC and its
development files, GNU binutils (`ar`), Go, Git, unzip, pkg-config, Meson
(1.5 or newer), Ninja, Python 3 with venv, pip, setuptools and wheel, and
GLib development files. For example, on Debian or Ubuntu the additional
packages include `build-essential`, `libglib2.0-dev`, `meson`, `ninja-build`,
`pkg-config`, `python3-venv`, `python3-pip`, `python3-setuptools`, and
`python3-wheel`. QEMU's ZIP includes wheels for its Python build dependencies.

```sh
JOBS=12 ./test/build-qemu.sh test/v11.1.4.zip /tmp/qemu-go-build
```

Use a build directory that does not already exist. The script fetches the
subproject revisions pinned in QEMU's Meson wraps, builds `qemu-x86_64`, and
runs a guest command through it. The executable is written to
`/tmp/qemu-go-build/build/qemu-x86_64` in the example above.

The compiler adapter delegates compilation and configure probes to GCC and
uses the Go linker (without a system-linker fallback) for the final
`qemu-x86_64` link. It repacks Meson's thin archive as a regular archive and
supplies the compiler runtime and glibc inputs normally added by GCC. This
checks the x86-64 Linux **user-mode** emulator with optional features and
plugins disabled, not `qemu-system-x86_64` or other targets.

## Linker-only profiling

In an existing QEMU build directory, use `ninja -t commands qemu-x86_64` to
find the final link command. To measure the linker rather than compilation or
archive repacking, point `GO_LINKER` at a temporary capture wrapper and replay
that command. Save the wrapper's argument vector and copy the adapter's temporary
archive and `dso-handle.o` before the wrapper exits; the adapter deletes them.
Replay the captured arguments from the QEMU build directory, substituting the
saved paths and a scratch output. For this comparison, we alternated baseline
and optimized binaries over 40 measured runs each after two warmups per binary.

For profiles, a temporary Go build overlay around `LinkExecutable` started and
stopped `runtime/pprof` CPU profiling and wrote a heap profile after a GC. Set
`runtime.MemProfileRate` early (64 KiB for this run). Aggregate several runs with
`go tool pprof -top BINARY *.cpu` and `go tool pprof -top -alloc_space BINARY
*.heap`, using separate profile sets for each binary. Use uninstrumented runs
for timing and peak RSS: the post-link heap profile measures allocations, not
peak live memory.

On this x86-64 Linux host (Go 1.27.3), relinking the same QEMU 11.1.4 inputs:

| Metric | Baseline (`fae11cd`) | Optimized |
| --- | ---: | ---: |
| Median wall time | 98.1 ms | 72.1 ms |
| Median process CPU (user + system) | 107.2 ms | 73.1 ms |
| Median peak RSS | 30.9 MiB | 21.2 MiB |
| Sampled allocation volume under `LinkExecutable`, per link (24 runs) | 44.4 MiB | 28.6 MiB |

Growing the global relocation-plan slice accounted for about 19.3 MiB of
allocations per link. Reserving plans in batches by relocation section reduced
that to about 3.5 MiB without changing relocation order. Section-header writing
accounted for about 19% of baseline CPU samples; buffering the contiguous table
reduced sampled CPU there from 400 ms to 60 ms across 24 runs. Neither change
is QEMU-specific. The baseline and optimized outputs were byte-identical, and
QEMU ran a guest `/bin/echo` successfully.
