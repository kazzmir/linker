#!/usr/bin/env python3
"""Replay the final PostgreSQL backend link from a completed GCC build."""

import argparse
import os
from pathlib import Path
import shlex
import subprocess


def toolchain_file(compiler, name):
    path = subprocess.check_output([compiler, f"-print-file-name={name}"], text=True).strip()
    if path == name or not Path(path).is_file():
        raise SystemExit(f"postgres link: {compiler} cannot find {name}")
    return str(Path(path).resolve())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="configured, built PostgreSQL tree")
    parser.add_argument("linker", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pie", action="store_true", help="link a position-independent server")
    parser.add_argument("--print-command", action="store_true", help="print a replayable shell command instead")
    options = parser.parse_args()
    backend = options.build.resolve() / "src/backend"
    listing = subprocess.check_output(
        ["make", "-n", "-W", "main/main.o", "postgres"], cwd=backend, text=True
    )
    commands = [shlex.split(line) for line in listing.splitlines() if line.endswith(" -o postgres")]
    if len(commands) != 1 or Path(commands[0][0]).name != "gcc":
        raise SystemExit("postgres link: expected one final GCC link command")
    compiler, *flags = commands[0][:-2]
    crt_suffix = "S" if options.pie else ""
    inputs = [toolchain_file(compiler, f"crtbegin{crt_suffix}.o")]
    mode = ["-pie"] if options.pie else []
    for flag in flags:
        if flag.endswith((".o", ".a")):
            inputs.append(str((backend / flag).resolve()))
        elif flag == "-no-pie" and not options.pie:
            continue  # Fixed-address output is already the linker's default.
        elif flag == "-lm":
            inputs.append(toolchain_file(compiler, "libm.so.6"))
        elif flag.startswith(("-Wno-", "-Werror=", "-W", "-f", "-O", "-g", "-L")) and not flag.startswith("-Wl,"):
            # Compiler diagnostics/codegen and search paths (archives are explicit).
            continue
        elif flag in ("-Wl,--export-dynamic", "-rdynamic"):
            mode.append("-rdynamic")
        elif flag == "-Wl,--as-needed":
            mode.append("--as-needed")
        elif flag in ("-Wl,-z,now", "-Wl,-z,relro", "-Wl,-z,norelro"):
            mode.extend(["-z", flag.rsplit(",", 1)[-1]])
        elif flag.startswith("-Wl,-rpath,"):
            _, _, path, *tags = flag.split(",")
            mode.append(f"-rpath={path}")
            for tag in tags:
                if tag == "--enable-new-dtags":
                    mode.append("--disable-new-dtags=false")
                elif tag == "--disable-new-dtags":
                    mode.append("--disable-new-dtags")
                else:
                    raise SystemExit(f"postgres link: unsupported rpath argument {tag}")
        else:
            raise SystemExit(f"postgres link: unsupported GCC argument {flag}")
    # atexit is in libc_nonshared.a and uses __dso_handle from crtbegin.
    # Like the GCC driver, look in the static runtime before the shared
    # runtime so --as-needed can drop libgcc_s when no imports remain.
    inputs.extend(toolchain_file(compiler, name) for name in
                  ("libc_nonshared.a", "libgcc.a", "libgcc_s.so.1", f"crtend{crt_suffix}.o"))
    command = [str(options.linker.resolve()), *mode, "-cc", compiler, "-libc",
               "-output", str(options.output.resolve()), *inputs]
    if options.print_command:
        print(shlex.join(command))
    else:
        os.execv(command[0], command)


if __name__ == "__main__":
    main()
