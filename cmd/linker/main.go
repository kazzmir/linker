package main

import (
	"debug/elf"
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

func link(output, interpreter string, paths []string) error {
	options := elf2.ExecutableOptions{Interpreter: interpreter, LibraryPaths: make(map[*elf.File]string)}
	var inputs []*elf.File
	for _, path := range paths {
		input, err := elf.Open(path)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		defer input.Close()
		inputs = append(inputs, input)
		if input.Type == elf.ET_DYN {
			options.LibraryPaths[input] = path
		}
	}
	file, err := elf2.CreateExecutableWithOptions(inputs, options)
	if err != nil {
		return err
	}
	return elf2.WriteExecutable(output, file)
}

func main() {
	output := flag.String("output", "", "filename of output executable")
	interpreter := flag.String("dynamic-linker", "", "absolute path to the ELF interpreter (Linux x86-64 default if omitted)")
	libc := flag.Bool("libc", false, "automatically link crt1.o and libc.so.6 from the GCC toolchain")
	flag.Parse()
	if *output == "" || flag.NArg() == 0 {
		log.Fatal("usage: linker -output FILE [-libc] [-dynamic-linker PATH] OBJECT... [SHARED-OBJECT...]")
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
	if err := link(*output, *interpreter, paths); err != nil {
		log.Fatal(err)
	}
}
