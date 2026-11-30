package elf

import (
	goelf "debug/elf"
	"fmt"
	"os"
)

// LinkExecutable links object files, regular ar archives, and shared objects
// into output. An archive only satisfies references from preceding inputs;
// its members are rescanned until no more members are needed.
func LinkExecutable(output string, paths []string, options ExecutableOptions) error {
	libraryPaths := make(map[*goelf.File]string)
	options.LibraryPaths = libraryPaths
	var inputs []*goelf.File
	symbolTables := make(map[*goelf.File][]goelf.Symbol)
	defined, unresolved := make(map[string]bool), make(map[string]bool)
	define := func(name string) {
		defined[name] = true
		delete(unresolved, name)
	}
	addObject := func(file *goelf.File) error {
		symbols, err := objectSymbols(file)
		if err != nil {
			return err
		}
		for _, symbol := range symbols {
			if isObjectDefinition(file, symbol) {
				define(symbol.Name)
			} else if symbol.Section == goelf.SHN_UNDEF && goelf.ST_BIND(symbol.Info) == goelf.STB_GLOBAL && !defined[symbol.Name] {
				unresolved[symbol.Name] = true
			}
		}
		symbolTables[file] = symbols
		inputs = append(inputs, file)
		return nil
	}
	for _, path := range paths {
		reader, err := os.Open(path)
		if err != nil {
			return err
		}
		defer reader.Close()
		var magic [len(archiveMagic)]byte
		if _, err := reader.ReadAt(magic[:], 0); err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		switch string(magic[:]) {
		case thinArchiveMagic:
			return fmt.Errorf("%s: thin archives are not supported", path)
		case archiveMagic:
			info, err := reader.Stat()
			if err != nil {
				return err
			}
			members, err := readArchive(reader, info.Size())
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			for {
				changed := false
				for index := range members {
					member := &members[index]
					for _, name := range member.defs {
						if unresolved[name] {
							if err := addObject(member.file); err != nil {
								return fmt.Errorf("%s(%s): %w", path, member.name, err)
							}
							member.defs = nil
							changed = true
							break
						}
					}
				}
				if !changed {
					break
				}
			}
		default:
			file, err := goelf.NewFile(reader)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			if file.Type == goelf.ET_DYN {
				symbols, err := file.DynamicSymbols()
				if err != nil {
					return fmt.Errorf("read dynamic symbols from %s: %w", path, err)
				}
				for _, symbol := range symbols {
					if isLibraryExport(symbol) {
						define(symbol.Name)
					}
				}
				symbolTables[file] = symbols
				libraryPaths[file] = path
				inputs = append(inputs, file)
			} else if err := addObject(file); err != nil {
				return fmt.Errorf("read symbols from %s: %w", path, err)
			}
		}
	}
	file, err := createExecutableWithSymbols(inputs, options, symbolTables)
	if err != nil {
		return err
	}
	return WriteExecutable(output, file)
}
