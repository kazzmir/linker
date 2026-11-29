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
