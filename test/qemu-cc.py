#!/usr/bin/env python3
"""Replace only the qemu-x86_64 executable link in QEMU's GCC build."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def gcc_file(name):
    path = subprocess.check_output(["gcc", f"-print-file-name={name}"], text=True).strip()
    if path == name or not Path(path).is_file():
        sys.exit(f"qemu link: GCC cannot find {name}")
    return path


def regular_archive(path, directory):
    with open(path, "rb") as archive:
        if archive.read(8) != b"!<thin>\n":
            return path
    members = subprocess.check_output(["ar", "t", path], text=True).splitlines()
    # GNU ar lists thin member paths relative to the current directory. Use q
    # rather than r so objects with the same basename are not replaced.
    output = str(Path(directory) / Path(path).name)
    subprocess.run(["ar", "qcs", output, *members], check=True)
    return output


def link(arguments, output, directory):
    handle = Path(directory) / "dso-handle.o"
    # Provide the executable's __dso_handle for glibc's nonshared atfork shim.
    # The optional GCC transactional-memory registration stubs are not needed.
    subprocess.run(
        ["gcc", "-x", "c", "-c", "-o", str(handle), "-"],
        input='__attribute__((visibility("hidden"))) void *__dso_handle;\n',
        text=True,
        check=True,
    )
    inputs = [str(handle)]
    mode = []
    in_group = False
    group_archives = 0
    for arg in arguments:
        if arg == "-Wl,--start-group" and not in_group:
            in_group = True
            group_archives = 0
        elif arg == "-Wl,--end-group" and in_group:
            if group_archives > 1:
                sys.exit("qemu link: groups with multiple static archives are not supported")
            in_group = False
        elif arg.endswith(".a"):
            group_archives += int(in_group)
            inputs.append(regular_archive(arg, directory))
        elif arg.endswith((".o", ".so")):
            inputs.append(arg)
        elif arg == "-lm":
            inputs.append(gcc_file("libm.so.6"))
        elif arg == "-Wl,--as-needed":
            mode.append("--as-needed")
        elif arg in ("-Wl,-z,relro", "-Wl,-z,norelro"):
            mode.extend(["-z", arg.rsplit(",", 1)[-1]])
        elif arg in {
            "-m64", "-fPIC", "-fno-lto", "-ftls-model=local-exec", "-pthread",
            "-Wl,--no-undefined", "-Wl,-z,now",
        }:
            # The Go linker eagerly resolves imports. pthread comes from glibc.
            continue
        else:
            sys.exit(f"qemu link: unsupported argument: {arg}")
    if in_group:
        sys.exit("qemu link: unterminated archive group")
    inputs.extend(gcc_file(name) for name in ("libgcc_s.so.1", "libc_nonshared.a"))
    print(f"Go linker: {output}", flush=True)
    subprocess.run([os.environ["GO_LINKER"], *mode, "-libc", "-output", output, *inputs], check=True)


def main():
    arguments = sys.argv[1:]
    output_index = arguments.index("-o") if "-o" in arguments else -1
    if output_index >= 0 and output_index + 1 < len(arguments):
        output = arguments[output_index + 1]
        if Path(output).name == "qemu-x86_64":
            inputs = arguments[:output_index] + arguments[output_index + 2:]
            with tempfile.TemporaryDirectory(prefix="qemu-go-link-") as directory:
                link(inputs, output, directory)
            return
    os.execvp("gcc", ["gcc", *arguments])


if __name__ == "__main__":
    main()
