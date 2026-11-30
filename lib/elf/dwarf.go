package elf

import (
	"bytes"
	goelf "debug/elf"
	"fmt"
	"math"
	"sort"
	"strings"
)

// An input section contributes either a contiguous range or a mapping of
// string offsets. DWARF section references use offsets, not addresses.
type dwarfContribution struct {
	output       *dwarfSection
	offset, size uint64
	strings      []dwarfStringOffset
}

type dwarfStringOffset struct {
	input, output uint64
}

func (contribution dwarfContribution) translateStringOffset(offset uint64) (uint64, bool) {
	if offset >= contribution.size {
		return 0, false
	}
	index := sort.Search(len(contribution.strings), func(index int) bool {
		return contribution.strings[index].input > offset
	}) - 1
	if index < 0 {
		return 0, false
	}
	entry := contribution.strings[index]
	return entry.output + (offset - entry.input), true
}

type dwarfSection struct {
	name     string
	align    uint64
	data     []byte
	interned map[string]uint64
}

type dwarfSections struct {
	byName   map[string]*dwarfSection
	ordered  []*dwarfSection
	capacity map[string]uint64
}

func dwarfSectionName(input *goelf.Section) string {
	name := input.Name
	if strings.HasPrefix(name, ".zdebug_") {
		name = ".debug_" + strings.TrimPrefix(name, ".zdebug_")
	}
	if input.Type != goelf.SHT_PROGBITS || !strings.HasPrefix(name, ".debug_") || strings.HasSuffix(name, ".dwo") {
		return ""
	}
	return name
}

func dwarfSectionAlignment(input *goelf.Section, name string) uint64 {
	if input.Name != name { // Legacy .zdebug has no saved uncompressed alignment.
		return 1
	}
	return max(uint64(1), input.Addralign)
}

func mergeableDWARFStrings(input *goelf.Section, name string, alignment uint64) bool {
	const flags = goelf.SHF_MERGE | goelf.SHF_STRINGS
	return (name == ".debug_str" || name == ".debug_line_str") && input.Flags&flags == flags && input.Entsize == 1 && alignment == 1
}

// Reserve space for concatenated sections up front, avoiding repeated copies of
// all preceding objects' DWARF. Bound the speculative allocation from headers;
// larger sections still grow as data is successfully read.
func (sections *dwarfSections) plan(inputs []*goelf.File) {
	remaining := uint64(64 << 20)
	sections.capacity = make(map[string]uint64)
	for _, input := range inputs {
		if input.Type != goelf.ET_REL {
			continue
		}
		for _, section := range input.Sections {
			name := dwarfSectionName(section)
			if name == "" || section.Name != name || section.Flags&(goelf.SHF_ALLOC|goelf.SHF_COMPRESSED) != 0 {
				continue
			}
			alignment := dwarfSectionAlignment(section, name)
			if alignment > 0x10000 || alignment&(alignment-1) != 0 || mergeableDWARFStrings(section, name, alignment) {
				continue
			}
			previous := sections.capacity[name]
			padding := align(previous, alignment) - previous
			if padding <= remaining && section.Size <= remaining-padding {
				growth := padding + section.Size
				sections.capacity[name] = previous + growth
				remaining -= growth
			}
		}
	}
}

func (sections *dwarfSections) add(input *goelf.Section) (dwarfContribution, error) {
	name := dwarfSectionName(input)
	if name == "" {
		return dwarfContribution{}, nil
	}
	if sections.byName == nil {
		sections.byName = make(map[string]*dwarfSection)
	}
	out := sections.byName[name]
	if out == nil {
		out = &dwarfSection{name: name, data: make([]byte, 0, sections.capacity[name])}
		sections.byName[name] = out
		sections.ordered = append(sections.ordered, out)
	}
	alignment := dwarfSectionAlignment(input, name)
	if alignment > 0x10000 || alignment&(alignment-1) != 0 {
		return dwarfContribution{}, fmt.Errorf("unsupported alignment %d for %s", alignment, input.Name)
	}
	out.align = max(out.align, alignment)
	merge := mergeableDWARFStrings(input, name, alignment)
	offset := align(uint64(len(out.data)), alignment)
	if !merge && input.Name == name && input.Flags&goelf.SHF_COMPRESSED == 0 && offset <= uint64(cap(out.data)) && input.Size <= uint64(cap(out.data))-offset {
		out.data = out.data[:offset+input.Size]
		if input.Size != 0 {
			if _, err := input.ReadAt(out.data[offset:], 0); err != nil {
				return dwarfContribution{}, fmt.Errorf("read DWARF section %s: %w", input.Name, err)
			}
		}
		return dwarfContribution{output: out, offset: offset, size: input.Size}, nil
	}
	data, err := input.Data()
	if err != nil {
		return dwarfContribution{}, fmt.Errorf("read DWARF section %s: %w", input.Name, err)
	}
	if merge {
		return out.mergeStrings(data)
	}
	out.data = append(out.data, make([]byte, int(offset)-len(out.data))...)
	out.data = append(out.data, data...)
	return dwarfContribution{output: out, offset: offset, size: uint64(len(data))}, nil
}

func (section *dwarfSection) mergeStrings(data []byte) (dwarfContribution, error) {
	contribution := dwarfContribution{output: section, size: uint64(len(data)), strings: make([]dwarfStringOffset, 0, bytes.Count(data, []byte{0}))}
	if section.interned == nil {
		section.interned = make(map[string]uint64)
	}
	for offset := 0; offset < len(data); {
		length := bytes.IndexByte(data[offset:], 0)
		if length < 0 {
			return dwarfContribution{}, fmt.Errorf("unterminated string in %s at %#x", section.name, offset)
		}
		text := data[offset : offset+length]
		out, found := section.interned[string(text)]
		if !found {
			out = uint64(len(section.data))
			section.interned[string(text)] = out
			section.data = append(section.data, data[offset:offset+length+1]...)
		}
		contribution.strings = append(contribution.strings, dwarfStringOffset{uint64(offset), out})
		offset += length + 1
	}
	return contribution, nil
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
func relocateDWARF(obj dynamicObject, definitions map[string]*linkSymbol, tls *ElfProg, scratch *[]byte) error {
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
		var data []byte
		var err error
		if rel.Flags&goelf.SHF_COMPRESSED == 0 && rel.Size <= 1<<20 {
			if uint64(cap(*scratch)) < rel.Size {
				*scratch = make([]byte, 0, rel.Size)
			}
			data = (*scratch)[:rel.Size]
			if len(data) != 0 {
				_, err = rel.ReadAt(data, 0)
			}
		} else {
			data, err = rel.Data()
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", rel.Name, err)
		}
		if rel.Type != goelf.SHT_RELA || len(data)%24 != 0 {
			return fmt.Errorf("invalid DWARF relocation format for %s", rel.Name)
		}
		if target.strings != nil && len(data) != 0 {
			return fmt.Errorf("cannot relocate string table contents in %s", rel.Name)
		}
		if len(data) == 0 {
			continue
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
					contribution := obj.dwarf[uint32(symbol.Section)]
					if contribution.strings == nil {
						address = contribution.offset + symbol.Value
					} else {
						// The addend is part of the input offset, often the
						// entire offset when the symbol denotes the section.
						var ok bool
						address, ok = contribution.translateStringOffset(symbol.Value + addend)
						if !ok {
							return fmt.Errorf("string offset outside %s in %s", contribution.output.name, rel.Name)
						}
						addend = 0
					}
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
