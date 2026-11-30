package elf

import (
	goelf "debug/elf"
	"fmt"
	"math"
)

// appendExecutableSymbols writes the link-time symbol table outside PT_LOAD.
// The dynamic table is unchanged; it is still the table used by the loader.
func appendExecutableSymbols(file *ElfFile, offset uint64, objects []dynamicObject, objectSymbols [][]*linkSymbol,
	definitions, imports map[string]*linkSymbol, importIndices map[*linkSymbol]uint32, dynsym []byte,
	indices map[*ElfSection]uint32, tls *ElfProg, pointerSize, symbolSize int) (uint64, error) {
	strtab := []byte{0}
	nameOffsets := make(map[string]uint32)
	symtab := make([]byte, symbolSize) // STN_UNDEF
	debugIndices := make(map[string]uint32)
	for index, section := range file.Sections {
		if section.Type == goelf.SHT_PROGBITS && section.Flags&goelf.SHF_ALLOC == 0 {
			debugIndices[section.Name] = uint32(index)
		}
	}
	add := func(symbol goelf.Symbol, sectionIndex uint32, value uint64) error {
		name := nameOffsets[symbol.Name]
		if name == 0 && symbol.Name != "" {
			if uint64(len(strtab))+uint64(len(symbol.Name))+1 > math.MaxUint32 {
				return fmt.Errorf("executable symbol string table exceeds 32-bit offsets")
			}
			name = uint32(len(strtab))
			nameOffsets[symbol.Name] = name
			strtab = append(append(strtab, symbol.Name...), 0)
		}
		if sectionIndex >= uint32(goelf.SHN_LORESERVE) && sectionIndex != uint32(goelf.SHN_ABS) {
			return fmt.Errorf("cannot encode section index %d for symbol %q", sectionIndex, symbol.Name)
		}
		start := len(symtab)
		symtab = append(symtab, make([]byte, symbolSize)...)
		entry := symtab[start:]
		little.PutUint32(entry, name)
		return writeSymbolFields(entry, symbol, uint16(sectionIndex), value, pointerSize == 4)
	}
	addDefinition := func(symbol goelf.Symbol, definition *linkSymbol) error {
		sectionIndex := uint32(goelf.SHN_ABS)
		value := definition.address()
		if definition.section != nil {
			sectionIndex = indices[definition.section]
			if goelf.ST_TYPE(symbol.Info) == goelf.STT_TLS {
				if tls == nil || definition.section.Flags&goelf.SHF_TLS == 0 {
					return fmt.Errorf("missing TLS section for symbol %q", symbol.Name)
				}
				value -= tls.Vaddr
			}
		}
		return add(symbol, sectionIndex, value)
	}
	for objectIndex, object := range objects {
		for index, symbol := range object.symbols {
			if goelf.ST_BIND(symbol.Info) != goelf.STB_LOCAL {
				continue
			}
			if definition := objectSymbols[objectIndex][index+1]; definition != nil {
				if err := addDefinition(symbol, definition); err != nil {
					return offset, err
				}
			} else if debug := object.dwarf[uint32(symbol.Section)]; debug.output != nil {
				value := debug.offset + symbol.Value
				if debug.strings != nil {
					var ok bool
					value, ok = debug.translateStringOffset(symbol.Value)
					if !ok {
						continue
					}
				}
				if err := add(symbol, debugIndices[debug.output.name], value); err != nil {
					return offset, err
				}
			}
		}
	}
	firstGlobal := uint32(len(symtab) / symbolSize)
	for objectIndex, object := range objects {
		for index, symbol := range object.symbols {
			definition := objectSymbols[objectIndex][index+1]
			if definition != nil && goelf.ST_BIND(symbol.Info) != goelf.STB_LOCAL && definitions[symbol.Name] == definition {
				if err := addDefinition(symbol, definition); err != nil {
					return offset, err
				}
			}
		}
	}
	// Copy the resolved metadata for runtime imports, including executable
	// copy definitions and canonical PLT values. Iterate in dynamic index order.
	orderedImports := make([]*linkSymbol, len(dynsym)/symbolSize)
	for symbol, index := range importIndices {
		orderedImports[index] = symbol
	}
	for index, symbol := range orderedImports {
		if symbol == nil {
			continue
		}
		input := *symbol.imported
		entry := dynsym[index*symbolSize:]
		var sectionIndex uint32
		var value uint64
		if pointerSize == 4 {
			input.Info, input.Other = entry[12], entry[13]
			sectionIndex = uint32(little.Uint16(entry[14:]))
			value, input.Size = uint64(little.Uint32(entry[4:])), uint64(little.Uint32(entry[8:]))
		} else {
			input.Info, input.Other = entry[4], entry[5]
			sectionIndex = uint32(little.Uint16(entry[6:]))
			value, input.Size = little.Uint64(entry[8:]), little.Uint64(entry[16:])
		}
		if err := add(input, sectionIndex, value); err != nil {
			return offset, err
		}
	}
	// Also retain unresolved weak symbols that did not produce loader entries.
	seen := make(map[string]bool)
	for _, object := range objects {
		for _, symbol := range object.symbols {
			if symbol.Section != goelf.SHN_UNDEF || goelf.ST_BIND(symbol.Info) != goelf.STB_WEAK ||
				definitions[symbol.Name] != nil || importIndices[imports[symbol.Name]] != 0 || seen[symbol.Name] {
				continue
			}
			seen[symbol.Name] = true
			if err := add(symbol, uint32(goelf.SHN_UNDEF), 0); err != nil {
				return offset, err
			}
		}
	}
	strings := newOutputSection(".strtab", goelf.SHT_STRTAB, 0, 1, 0, strtab)
	strings.Offset = offset
	symbols := newOutputSection(".symtab", goelf.SHT_SYMTAB, 0, uint64(pointerSize), uint64(symbolSize), symtab)
	symbols.Offset = align(strings.Offset+strings.Size, symbols.Addralign)
	symbols.Info = firstGlobal
	symbols.Link = uint32(len(file.Sections))
	file.Sections = append(file.Sections, strings, symbols)
	return symbols.Offset + symbols.Size, nil
}
