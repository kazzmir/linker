package main

import (
    "log"
    "flag"
    "fmt"
    "os"
    "debug/elf"
)

type LinkerArguments struct {
    OutputBinary string
    ObjectFiles []string
}

func parseLinkerArguments() (LinkerArguments, error) {
    output := flag.String("output", "", "filename of output executable")

    flag.Parse()

    objectFiles := os.Args[len(os.Args) - flag.NArg():]

    var arguments LinkerArguments
    if *output == "" {
        return LinkerArguments{}, fmt.Errorf("Expected a -output argument")
    }

    arguments.OutputBinary = *output
    arguments.ObjectFiles = objectFiles

    return arguments, nil
}

func link(arguments LinkerArguments) error {
    log.Printf("Linking object files %v\n", arguments.ObjectFiles)

    for _, path := range arguments.ObjectFiles {
        elfFile, err := elf.Open(path)
        if err != nil {
            return fmt.Errorf("Unable to open object file '%v': %v", path, err)
        }

        log.Printf("%v:", path)
        log.Printf(" Class: %v", elfFile.Class)
        log.Printf(" Machine: %v", elfFile.Machine)
        log.Printf(" Type: %v", elfFile.Type)
        log.Printf(" Entry: 0x%x", elfFile.Entry)
        dynamicSymbols, err := elfFile.DynamicSymbols()
        if err != nil {
            log.Printf(" Could not get dynamic symbols: %v", err)
        } else {
			log.Printf(" Dynamic symbols:\n")
			for _, symbol := range dynamicSymbols {
                log.Printf("  name=%v section=%v size=%v value=%v", symbol.Name, symbol.Section, symbol.Size, symbol.Value)
			}
        }

        symbols, err := elfFile.Symbols()
        if err != nil {
            log.Printf(" Could not get symbols: %v", err)
        } else {
			log.Printf(" Symbols:")
            for _, symbol := range symbols {
                log.Printf("  name=%v section=%v size=%v value=%v", symbol.Name, symbol.Section, symbol.Size, symbol.Value)
            }
        }

		for _, section := range elfFile.Sections {
			log.Printf(" Section %v\n", section.Name)
			log.Printf("   type=%v flags=%v address=%v offset=%v size=%v link=%v info=%v align=%v\n",
				section.Type, section.Flags, section.Addr, section.Offset, section.Size, section.Link,
				section.Info, section.Addralign)
		}

		for _, program := range elfFile.Progs {
			log.Printf(" Program header:\n")
			log.Printf("   type=%v flags=%v offset=%v virtual address=%v physical address=%v file size=%v memory size=%v align=%v\n",
				program.Type, program.Flags, program.Off, program.Vaddr, program.Paddr, program.Filesz, program.Memsz, program.Align)
		}
    }

    return nil
}

func main(){
    log.SetFlags(log.Lshortfile | log.Ldate | log.Lmicroseconds)

    /* when invoked as 'linker' this program will use its own argument parsing,
     * but when invoked as 'ld' or 'gold' or any other popular existing linked
     * the argument parsing will be compatible with that other program.
     */

    arguments, err := parseLinkerArguments()
    if err != nil {
        log.Fatal(err)
    }

    link(arguments)
}
