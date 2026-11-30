package elf

import (
	goelf "debug/elf"
	"fmt"
	"math"
	"strings"
)

// Each input section contributes a range to the output section of the same
// name. DWARF references to another debug section use offsets, not file or
// virtual addresses.
type dwarfContribution struct {
	output       *dwarfSection
	offset, size uint64
}

type dwarfSection struct {
	name  string
	align uint64
	data  []byte
}

type dwarfSections struct {
	byName  map[string]*dwarfSection
	ordered []*dwarfSection
}

func (sections *dwarfSections) add(input *goelf.Section) (dwarfContribution, error) {
	name := input.Name
	if strings.HasPrefix(name, ".zdebug_") {
		name = ".debug_" + strings.TrimPrefix(name, ".zdebug_")
	}
	if input.Type != goelf.SHT_PROGBITS || !strings.HasPrefix(name, ".debug_") || strings.HasSuffix(name, ".dwo") {
		return dwarfContribution{}, nil
	}
	data, err := input.Data()
	if err != nil {
		return dwarfContribution{}, fmt.Errorf("read DWARF section %s: %w", input.Name, err)
	}
	if sections.byName == nil {
		sections.byName = make(map[string]*dwarfSection)
	}
	out := sections.byName[name]
	if out == nil {
		out = &dwarfSection{name: name}
		sections.byName[name] = out
		sections.ordered = append(sections.ordered, out)
	}
	alignment := max(uint64(1), input.Addralign)
	// A legacy .zdebug section has no saved uncompressed alignment.
	if input.Name != name {
		alignment = 1
	}
	if alignment > 0x10000 || alignment&(alignment-1) != 0 {
		return dwarfContribution{}, fmt.Errorf("unsupported alignment %d for %s", alignment, input.Name)
	}
	out.align = max(out.align, alignment)
	offset := align(uint64(len(out.data)), alignment)
	out.data = append(out.data, make([]byte, int(offset)-len(out.data))...)
	out.data = append(out.data, data...)
	return dwarfContribution{out, offset, uint64(len(data))}, nil
}

func (sections *dwarfSections) appendTo(file *ElfFile, offset uint64) uint64 {
	for _, section := range sections.ordered {
		out := newOutputSection(section.name, goelf.SHT_PROGBITS, 0, section.align, 0, section.data)
		out.Offset = align(offset, out.Addralign)
		offset = out.Offset + out.Size
		file.Sections = append(file.Sections, out)
	}
	return offset
}

// Unlike runtime relocations, these patch only file data. An address in a
// PIE's DWARF is image-relative; the debugger applies the process load bias.
func relocateDWARF(obj dynamicObject, definitions map[string]*linkSymbol, tls *ElfProg) error {
	if len(obj.dwarf) == 0 {
		return nil
	}
	for _, rel := range obj.file.Sections {
		if rel.Type != goelf.SHT_RELA && rel.Type != goelf.SHT_REL {
			continue
		}
		target := obj.dwarf[rel.Info]
		if target.output == nil {
			continue
		}
		if int(rel.Link) != obj.symtab {
			return fmt.Errorf("unexpected symbol table for %s", rel.Name)
		}
		data, err := rel.Data()
		if err != nil {
			return fmt.Errorf("read %s: %w", rel.Name, err)
		}
		if rel.Type != goelf.SHT_RELA || len(data)%24 != 0 {
			return fmt.Errorf("invalid DWARF relocation format for %s", rel.Name)
		}
		dst := target.output.data[target.offset : target.offset+target.size]
		for len(data) != 0 {
			offset, info, addend := little.Uint64(data), little.Uint64(data[8:]), little.Uint64(data[16:])
			data = data[24:]
			code := goelf.R_X86_64(goelf.R_TYPE64(info))
			index := goelf.R_SYM64(info)
			if code == goelf.R_X86_64_NONE {
				continue
			}
			if uint64(index) > uint64(len(obj.symbols)) {
				return fmt.Errorf("invalid symbol index in %s", rel.Name)
			}
			var address uint64
			var symbol goelf.Symbol
			if index != 0 {
				symbol = obj.symbols[index-1]
				bind := goelf.ST_BIND(symbol.Info)
				switch {
				case obj.dwarf[uint32(symbol.Section)].output != nil:
					address = obj.dwarf[uint32(symbol.Section)].offset + symbol.Value
				case (bind == goelf.STB_GLOBAL || bind == goelf.STB_WEAK) && definitions[symbol.Name] != nil:
					address = definitions[symbol.Name].address()
				case int(symbol.Section) < len(obj.sections) && obj.sections[symbol.Section] != nil:
					address = obj.sections[symbol.Section].Addr + symbol.Value
				case symbol.Section == goelf.SHN_ABS:
					address = symbol.Value
				case symbol.Section == goelf.SHN_UNDEF:
					// An imported symbol has no address in this image's DWARF.
				default:
					return fmt.Errorf("%s references unsupported section %v for %q", rel.Name, symbol.Section, symbol.Name)
				}
			}
			value := address + addend
			width := uint64(4)
			switch code {
			case goelf.R_X86_64_DTPOFF32, goelf.R_X86_64_DTPOFF64:
				if tls == nil || goelf.ST_TYPE(symbol.Info) != goelf.STT_TLS || address < tls.Vaddr || address-tls.Vaddr >= tls.Memsz {
					return fmt.Errorf("invalid TLS symbol %q in %s", symbol.Name, rel.Name)
				}
				value -= tls.Vaddr
				if code == goelf.R_X86_64_DTPOFF64 {
					width = 8
				}
			case goelf.R_X86_64_64:
				width = 8
			case goelf.R_X86_64_PC32:
				value -= target.offset + offset
			case goelf.R_X86_64_32, goelf.R_X86_64_32S:
			default:
				return fmt.Errorf("unsupported DWARF relocation %v in %s", code, rel.Name)
			}
			if offset > uint64(len(dst)) || width > uint64(len(dst))-offset {
				return fmt.Errorf("DWARF relocation %v outside %s", code, rel.Name)
			}
			if width == 8 {
				little.PutUint64(dst[offset:], value)
				continue
			}
			if code == goelf.R_X86_64_PC32 || code == goelf.R_X86_64_32S {
				if int64(value) != int64(int32(value)) {
					return fmt.Errorf("DWARF relocation %v overflows in %s", code, rel.Name)
				}
			} else if value > math.MaxUint32 {
				return fmt.Errorf("DWARF relocation %v overflows in %s", code, rel.Name)
			}
			little.PutUint32(dst[offset:], uint32(value))
		}
	}
	return nil
}
