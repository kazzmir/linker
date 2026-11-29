package main

import (
	"debug/elf"
	"flag"
	"fmt"
	"log"

	elf2 "github.com/kazzmir/linker/lib/elf"
)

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
	flag.Parse()
	if *output == "" || flag.NArg() == 0 {
		log.Fatal("usage: linker -output FILE [ -dynamic-linker PATH ] OBJECT... [ SHARED-OBJECT... ]")
	}
	if err := link(*output, *interpreter, flag.Args()); err != nil {
		log.Fatal(err)
	}
}
