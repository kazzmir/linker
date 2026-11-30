package elf

import (
	goelf "debug/elf"
	"fmt"
	"math"
)

type executableExport struct {
	index uint32
	name  string
	input goelf.Symbol
}

// The loader looks up definitions and canonical PLT symbols through this hash
// table. Ordinary undefined imports are referenced directly by index.
func executableHash(symbolCount int, exports []executableExport) []byte {
	bucketCount := 1 + len(exports)/2
	data := make([]byte, 4*(2+bucketCount+symbolCount))
	little.PutUint32(data, uint32(bucketCount))
	little.PutUint32(data[4:], uint32(symbolCount))
	for _, export := range exports {
		bucket := data[4*(2+int(elfHash(export.name)%uint32(bucketCount))):]
		chain := data[4*(2+bucketCount+int(export.index)):]
		little.PutUint32(chain, little.Uint32(bucket))
		little.PutUint32(bucket, export.index)
	}
	return data
}

func writeExecutableExport(entry []byte, export executableExport, definition *linkSymbol, indices map[*ElfSection]uint32, tls *ElfProg, class goelf.Class) error {
	sectionIndex := uint32(goelf.SHN_ABS)
	value := definition.address()
	if section := definition.section; section != nil {
		sectionIndex = indices[section]
		if sectionIndex == 0 || sectionIndex >= uint32(goelf.SHN_LORESERVE) {
			return fmt.Errorf("cannot encode section index %d for dynamic export %s", sectionIndex, export.name)
		}
	}
	if goelf.ST_TYPE(export.input.Info) == goelf.STT_TLS {
		if tls == nil || definition.section == nil || definition.section.Flags&goelf.SHF_TLS == 0 {
			return fmt.Errorf("missing TLS section for dynamic export %s", export.name)
		}
		value -= tls.Vaddr // STT_TLS values are offsets in PT_TLS, even in a PIE.
	}
	return writeSymbolFields(entry, export.input, uint16(sectionIndex), value, class == goelf.ELFCLASS32)
}

// Write the class-specific fields common to .symtab and .dynsym after st_name.
func writeSymbolFields(entry []byte, symbol goelf.Symbol, sectionIndex uint16, value uint64, is32 bool) error {
	if is32 {
		if value > math.MaxUint32 || symbol.Size > math.MaxUint32 {
			return fmt.Errorf("symbol %q does not fit in ELF32", symbol.Name)
		}
		little.PutUint32(entry[4:], uint32(value))
		little.PutUint32(entry[8:], uint32(symbol.Size))
		entry[12], entry[13] = symbol.Info, symbol.Other
		little.PutUint16(entry[14:], sectionIndex)
	} else {
		entry[4], entry[5] = symbol.Info, symbol.Other
		little.PutUint16(entry[6:], sectionIndex)
		little.PutUint64(entry[8:], value)
		little.PutUint64(entry[16:], symbol.Size)
	}
	return nil
}
