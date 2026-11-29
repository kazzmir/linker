package main

import (
	"flag"
	"fmt"
	"log"
	"os/exec"
	"strings"

	elf2 "github.com/kazzmir/linker/lib/elf"
)

func gccFile(name string) (string, error) {
	data, err := exec.Command("gcc", "-print-file-name="+name).Output()
	if err != nil {
		return "", fmt.Errorf("-libc: ask gcc for %s: %w", name, err)
	}
	path := strings.TrimSpace(string(data))
	if path == "" || path == name {
		return "", fmt.Errorf("-libc: gcc cannot find %s; install glibc development files or pass the paths explicitly without -libc", name)
	}
	return path, nil
}

func main() {
	output := flag.String("output", "", "filename of output executable")
	interpreter := flag.String("dynamic-linker", "", "absolute path to the ELF interpreter (Linux x86-64 default if omitted)")
	libc := flag.Bool("libc", false, "automatically link crt1.o and libc.so.6 from the GCC toolchain")
	flag.Parse()
	if *output == "" || flag.NArg() == 0 {
		log.Fatal("usage: linker -output FILE [-libc] [-dynamic-linker PATH] INPUT... (.o, .a, .so)")
	}
	paths := flag.Args()
	if *libc {
		crt1Path, err := gccFile("crt1.o")
		if err != nil {
			log.Fatal(err)
		}
		libcPath, err := gccFile("libc.so.6")
		if err != nil {
			log.Fatal(err)
		}
		paths = append(append([]string{crt1Path}, paths...), libcPath)
	}
	if err := elf2.LinkExecutable(*output, paths, elf2.ExecutableOptions{Interpreter: *interpreter}); err != nil {
		log.Fatal(err)
	}
}
