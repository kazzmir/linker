package elf

import (
	goelf "debug/elf"
	"fmt"
	"os"
)

// inputReferences tracks strong undefined references from selected regular
// objects. Definitions from retained shared objects can satisfy them too.
type inputReferences struct {
	defined, unresolved map[string]bool
}

func newInputReferences() inputReferences {
	return inputReferences{make(map[string]bool), make(map[string]bool)}
}

func (references inputReferences) define(name string) {
	references.defined[name] = true
	delete(references.unresolved, name)
}

func (references inputReferences) addObject(file *goelf.File, symbols []goelf.Symbol) {
	for _, symbol := range symbols {
		if isObjectDefinition(file, symbol) {
			references.define(symbol.Name)
		} else if symbol.Section == goelf.SHN_UNDEF && goelf.ST_BIND(symbol.Info) == goelf.STB_GLOBAL && !references.defined[symbol.Name] {
			references.unresolved[symbol.Name] = true
		}
	}
}

func (references inputReferences) addLibrary(symbols []goelf.Symbol, asNeeded bool) bool {
	if asNeeded {
		needed := false
		for _, symbol := range symbols {
			if references.unresolved[symbol.Name] && isLibraryExport(symbol) {
				needed = true
				break
			}
		}
		if !needed {
			return false
		}
	}
	for _, symbol := range symbols {
		if isLibraryExport(symbol) {
			references.define(symbol.Name)
		}
	}
	return true
}

// LinkExecutable links object files, regular ar archives, and shared objects
// into output. An archive only satisfies references from preceding inputs;
// its members are rescanned until no more members are needed.
func LinkExecutable(output string, paths []string, options ExecutableOptions) error {
	libraryPaths := make(map[*goelf.File]string)
	options.LibraryPaths = libraryPaths
	var inputs []*goelf.File
	symbolTables := make(map[*goelf.File][]goelf.Symbol)
	references := newInputReferences()
	addObject := func(file *goelf.File) error {
		symbols, err := objectSymbols(file)
		if err != nil {
			return err
		}
		references.addObject(file, symbols)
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
						if references.unresolved[name] {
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
				if !references.addLibrary(symbols, options.AsNeeded) {
					continue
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
	return writeExecutable(output, file, options.BuildID)
}
