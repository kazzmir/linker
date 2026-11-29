package main

import (
	"flag"
	"fmt"
	"log"
	"os/exec"
	"strings"

	elf2 "github.com/kazzmir/linker/lib/elf"
)

func gccFile(compiler, name string) (string, error) {
	data, err := exec.Command(compiler, "-print-file-name="+name).Output()
	if err != nil {
		return "", fmt.Errorf("-libc: ask %s for %s: %w", compiler, name, err)
	}
	path := strings.TrimSpace(string(data))
	if path == "" || path == name {
		return "", fmt.Errorf("-libc: %s cannot find %s; install glibc development files or pass the paths explicitly without -libc", compiler, name)
	}
	return path, nil
}

func main() {
	output := flag.String("output", "", "filename of output executable")
	interpreter := flag.String("dynamic-linker", "", "absolute path to the ELF interpreter (defaults to the Linux loader for the target)")
	libc := flag.Bool("libc", false, "automatically link crt1.o and libc.so.6 from the GCC toolchain")
	compiler := flag.String("cc", "gcc", "GCC executable used to find target files for -libc")
	flag.Parse()
	if *output == "" || flag.NArg() == 0 {
		log.Fatal("usage: linker -output FILE [-libc] [-cc GCC] [-dynamic-linker PATH] INPUT... (.o, .a, .so)")
	}
	paths := flag.Args()
	if *libc {
		crt1Path, err := gccFile(*compiler, "crt1.o")
		if err != nil {
			log.Fatal(err)
		}
		libcPath, err := gccFile(*compiler, "libc.so.6")
		if err != nil {
			log.Fatal(err)
		}
		paths = append(append([]string{crt1Path}, paths...), libcPath)
	}
	if err := elf2.LinkExecutable(*output, paths, elf2.ExecutableOptions{Interpreter: *interpreter}); err != nil {
		log.Fatal(err)
	}
}
