package elf

import (
	goelf "debug/elf"
	"encoding/binary"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	imageBase = 0x400000
)

var little = binary.LittleEndian

type dynamicObject struct {
	file     *goelf.File
	sections []*ElfSection  // indexed by the input section index
	symbols  []goelf.Symbol // includes the null symbol at index zero
	symtab   int
}

type linkSymbol struct {
	section  *ElfSection
	value    uint64
	imported *goelf.Symbol
	library  string
}

func (symbol *linkSymbol) address() uint64 {
	if symbol.section == nil {
		return symbol.value
	}
	return symbol.section.Addr + symbol.value
}

type executableRelocation struct {
	section  *ElfSection
	symbol   *linkSymbol
	rela     goelf.Rela64
	got, plt int // -1 means no slot
}

func newOutputSection(name string, typ goelf.SectionType, flags goelf.SectionFlag, alignment, entsize uint64, data []byte) *ElfSection {
	size := uint64(len(data))
	return &ElfSection{Name: name, Type: typ, Flags: flags, Addralign: alignment, Entsize: entsize, Size: size, FileSize: size, Data: wrapData(data)}
}

func isLibraryExport(symbol goelf.Symbol) bool {
	if symbol.HasVersion && (symbol.VersionIndex.IsHidden() || symbol.VersionIndex.Index() == 0) {
		return false
	}
	bind, vis := goelf.ST_BIND(symbol.Info), goelf.ST_VISIBILITY(symbol.Other)
	return symbol.Section != goelf.SHN_UNDEF && (bind == goelf.STB_GLOBAL || bind == goelf.STB_WEAK) &&
		(vis == goelf.STV_DEFAULT || vis == goelf.STV_PROTECTED)
}

func arrayPriority(section *ElfSection) int {
	_, suffix, found := strings.Cut(strings.TrimPrefix(section.Name, "."), ".")
	if found {
		if priority, err := strconv.Atoi(suffix); err == nil && priority >= 0 && priority <= 65535 {
			return priority
		}
	}
	return 65535
}

func createELF64Executable(inputs []*goelf.File, options ExecutableOptions, dynamicLink bool) (*ElfFile, error) {
	machine := inputs[0].Machine
	pageSize, pltEntrySize := uint64(0x1000), 8
	defaultInterpreter := "/lib64/ld-linux-x86-64.so.2"
	absolute, globDat := uint32(goelf.R_X86_64_64), uint32(goelf.R_X86_64_GLOB_DAT)
	switch machine {
	case goelf.EM_X86_64:
	case goelf.EM_AARCH64:
		// Keep LOADs disjoint even on Linux ARM64 kernels with 64 KiB pages.
		pageSize, pltEntrySize = 0x10000, 16
		defaultInterpreter = "/lib/ld-linux-aarch64.so.1"
		absolute, globDat = uint32(goelf.R_AARCH64_ABS64), uint32(goelf.R_AARCH64_GLOB_DAT)
	default:
		return nil, fmt.Errorf("unsupported ELF machine %v", machine)
	}
	const alloc = goelf.SHF_ALLOC
	const writable = alloc | goelf.SHF_WRITE
	const executable = alloc | goelf.SHF_EXECINSTR

	var ro, rx, rw, bss, tdata, tbss []*ElfSection
	var tlsAlign uint64
	var initArrays, finiArrays []*ElfSection
	var interp *ElfSection
	if dynamicLink {
		interpreter := options.Interpreter
		if interpreter == "" {
			interpreter = defaultInterpreter
		}
		if !filepath.IsAbs(interpreter) || strings.ContainsRune(interpreter, 0) {
			return nil, fmt.Errorf("interpreter must be an absolute path without NUL bytes")
		}
		interp = newOutputSection(".interp", goelf.SHT_PROGBITS, alloc, 1, 0, []byte(interpreter+"\x00"))
		ro = append(ro, interp)
	}
	var objects []dynamicObject
	var needed []string
	seen := make(map[string]bool)
	exports := make(map[string]*linkSymbol)
	for _, input := range inputs {
		if input.Class != goelf.ELFCLASS64 || input.Machine != machine || input.Data != goelf.ELFDATA2LSB {
			return nil, fmt.Errorf("expected a little-endian ELF64 input for %v, got %v/%v/%v", machine, input.Class, input.Data, input.Machine)
		}
		switch input.Type {
		case goelf.ET_DYN:
			flags, err := input.DynValue(goelf.DT_FLAGS_1)
			if err != nil {
				return nil, err
			}
			for _, flag := range flags {
				if goelf.DynFlag1(flag)&goelf.DF_1_PIE != 0 {
					return nil, fmt.Errorf("cannot link a PIE executable as a shared library")
				}
			}
			sonames, err := input.DynString(goelf.DT_SONAME)
			if err != nil {
				return nil, err
			}
			var name string
			if len(sonames) != 0 {
				name = sonames[0]
			}
			if name == "" {
				name = options.LibraryPaths[input]
			}
			if name == "" {
				return nil, fmt.Errorf("shared library has no DT_SONAME; provide its path in LibraryPaths")
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			needed = append(needed, name)
			symbols, err := input.DynamicSymbols()
			if err != nil {
				return nil, fmt.Errorf("read dynamic symbols from %s: %w", name, err)
			}
			for index := range symbols {
				symbol := &symbols[index]
				if isLibraryExport(*symbol) && exports[symbol.Name] == nil {
					exports[symbol.Name] = &linkSymbol{imported: symbol, library: name}
				}
			}
		case goelf.ET_REL:
			obj := dynamicObject{file: input, sections: make([]*ElfSection, len(input.Sections)), symtab: -1}
			for index, sec := range input.Sections {
				if sec.Type == goelf.SHT_SYMTAB && obj.symtab == -1 {
					obj.symtab = index
				}
				if sec.Flags&alloc == 0 {
					continue
				}
				isTLS := sec.Flags&goelf.SHF_TLS != 0
				if (isTLS && (machine != goelf.EM_X86_64 || !dynamicLink || sec.Flags&writable != writable)) || sec.Flags&goelf.SHF_WRITE != 0 && sec.Flags&goelf.SHF_EXECINSTR != 0 {
					return nil, fmt.Errorf("unsupported section flags for %s: %v", sec.Name, sec.Flags)
				}
				alignment := max(uint64(1), sec.Addralign)
				if alignment > pageSize || alignment&(alignment-1) != 0 {
					return nil, fmt.Errorf("unsupported section alignment for %s: %d", sec.Name, alignment)
				}
				flags := sec.Flags & (alloc | goelf.SHF_WRITE | goelf.SHF_EXECINSTR)
				var data []byte
				switch sec.Type {
				case goelf.SHT_INIT_ARRAY, goelf.SHT_FINI_ARRAY:
					if !dynamicLink || isTLS || flags != writable || alignment > 8 || sec.Size%8 != 0 {
						return nil, fmt.Errorf("unsupported function array %s", sec.Name)
					}
					alignment = 8
					fallthrough
				case goelf.SHT_PROGBITS, goelf.SHT_NOTE:
					var err error
					data, err = sec.Data()
					if err != nil {
						return nil, err
					}
				case goelf.SHT_NOBITS:
					if flags != writable {
						return nil, fmt.Errorf("unsupported non-writable NOBITS section %s", sec.Name)
					}
				default:
					return nil, fmt.Errorf("unsupported allocated section %s (%v)", sec.Name, sec.Type)
				}
				out := newOutputSection(sec.Name, sec.Type, flags, alignment, sec.Entsize, data)
				out.Size = sec.Size
				obj.sections[index] = out
				if isTLS {
					out.Flags |= goelf.SHF_TLS
					tlsAlign = max(tlsAlign, alignment)
					if sec.Type == goelf.SHT_NOBITS {
						tbss = append(tbss, out)
					} else {
						tdata = append(tdata, out)
					}
					continue
				}
				switch {
				case sec.Type == goelf.SHT_INIT_ARRAY:
					initArrays = append(initArrays, out)
				case sec.Type == goelf.SHT_FINI_ARRAY:
					finiArrays = append(finiArrays, out)
				case sec.Type == goelf.SHT_NOBITS:
					bss = append(bss, out)
				case flags == executable:
					rx = append(rx, out)
				case flags == writable:
					rw = append(rw, out)
				default:
					ro = append(ro, out)
				}
			}
			if obj.symtab != -1 {
				symbols, err := input.Symbols()
				if err != nil {
					return nil, err
				}
				obj.symbols = append([]goelf.Symbol{{}}, symbols...)
			}
			objects = append(objects, obj)
		default:
			return nil, fmt.Errorf("unsupported input ELF type %v", input.Type)
		}
	}

	// Keep local symbols indexed by their original object and symbol table.
	// Only global/weak definitions participate in cross-object resolution.
	definitions := make(map[string]*linkSymbol)
	weak := make(map[string]bool)
	symbolsByObject := make([][]*linkSymbol, len(objects))
	for objIndex, obj := range objects {
		syms := make([]*linkSymbol, len(obj.symbols))
		symbolsByObject[objIndex] = syms
		for symIndex, symbol := range obj.symbols {
			definition := &linkSymbol{value: symbol.Value}
			switch {
			case symbol.Section == goelf.SHN_ABS:
			case symbol.Section > goelf.SHN_UNDEF && int(symbol.Section) < len(obj.sections) && obj.sections[symbol.Section] != nil:
				definition.section = obj.sections[symbol.Section]
			default:
				continue
			}
			syms[symIndex] = definition
			bind := goelf.ST_BIND(symbol.Info)
			if bind != goelf.STB_GLOBAL && bind != goelf.STB_WEAK {
				continue
			}
			if definitions[symbol.Name] != nil {
				if bind == goelf.STB_WEAK {
					continue
				}
				if !weak[symbol.Name] {
					return nil, fmt.Errorf("multiple definitions of %s", symbol.Name)
				}
			}
			definitions[symbol.Name] = definition
			weak[symbol.Name] = bind == goelf.STB_WEAK
		}
	}
	entry := definitions["_start"]
	if entry == nil || entry.section == nil || entry.section.Flags != executable || entry.value >= entry.section.Size {
		return nil, fmt.Errorf("missing executable entry point _start (provide an object defining it)")
	}

	// Plan relocations before layout so we know how large the GOT, PLT, and
	// runtime relocation table will be. Only imported GOT slots need fixups
	// from the loader; the fixed executable base makes local slots constant.
	var relocations, runtimeRelocs []executableRelocation
	var gotSymbols []*linkSymbol
	var pltGOT []int
	gotSlots, pltSlots := make(map[*linkSymbol]int), make(map[*linkSymbol]int)
	zero := &linkSymbol{}
	for objIndex, obj := range objects {
		for _, sec := range obj.file.Sections {
			if sec.Type != goelf.SHT_RELA && sec.Type != goelf.SHT_REL {
				continue
			}
			if int(sec.Info) >= len(obj.sections) {
				return nil, fmt.Errorf("invalid relocation target in %s", sec.Name)
			}
			target := obj.sections[sec.Info]
			if target == nil {
				continue
			} // debug and other non-allocated sections
			if sec.Type != goelf.SHT_RELA || int(sec.Link) != obj.symtab || target.Type == goelf.SHT_NOBITS {
				return nil, fmt.Errorf("unsupported relocation section %s", sec.Name)
			}
			data, err := sec.Data()
			if err != nil {
				return nil, err
			}
			if len(data)%24 != 0 {
				return nil, fmt.Errorf("invalid RELA size in %s", sec.Name)
			}
			for len(data) != 0 {
				rela := goelf.Rela64{Off: little.Uint64(data), Info: little.Uint64(data[8:]), Addend: int64(little.Uint64(data[16:]))}
				data = data[24:]
				code := goelf.R_TYPE64(rela.Info)
				if code == 0 {
					continue
				}
				index := goelf.R_SYM64(rela.Info)
				if int(index) >= len(obj.symbols) {
					return nil, fmt.Errorf("invalid symbol index in %s", sec.Name)
				}
				symbol := obj.symbols[index]
				resolved := symbolsByObject[objIndex][index]
				if bind := goelf.ST_BIND(symbol.Info); bind == goelf.STB_GLOBAL || bind == goelf.STB_WEAK {
					resolved = definitions[symbol.Name]
					if resolved == nil && symbol.Section == goelf.SHN_UNDEF && goelf.ST_VISIBILITY(symbol.Other) == goelf.STV_DEFAULT {
						resolved = exports[symbol.Name]
					}
					if resolved == nil && symbol.Section == goelf.SHN_UNDEF && bind == goelf.STB_WEAK {
						resolved = zero
					}
				}
				if index == 0 {
					resolved = zero
				}
				if resolved == nil {
					return nil, fmt.Errorf("undefined or unsupported symbol %q in %s", symbol.Name, sec.Name)
				}
				var typ fmt.Stringer = goelf.R_X86_64(code)
				if machine == goelf.EM_AARCH64 {
					typ = goelf.R_AARCH64(code)
				}
				localTLS := resolved.section != nil && resolved.section.Flags&goelf.SHF_TLS != 0
				if (machine == goelf.EM_X86_64 && code == uint32(goelf.R_X86_64_TPOFF32)) != localTLS {
					return nil, fmt.Errorf("unsupported TLS relocation %v for %s", typ, symbol.Name)
				}
				usesGOT, branch, supported := false, false, true
				if machine == goelf.EM_AARCH64 {
					usesGOT, branch, supported = arm64Relocation(goelf.R_AARCH64(code))
				} else {
					switch goelf.R_X86_64(code) {
					case goelf.R_X86_64_GOTPCREL, goelf.R_X86_64_GOTPCRELX, goelf.R_X86_64_REX_GOTPCRELX:
						usesGOT = true
					case goelf.R_X86_64_PLT32:
						branch = true
					case goelf.R_X86_64_PC32, goelf.R_X86_64_64, goelf.R_X86_64_32, goelf.R_X86_64_32S, goelf.R_X86_64_TPOFF32:
					default:
						supported = false
					}
				}
				if !supported {
					return nil, fmt.Errorf("unsupported relocation %v for %s", typ, symbol.Name)
				}
				usesPLT := branch && resolved.imported != nil
				if usesPLT {
					kind := goelf.ST_TYPE(resolved.imported.Info)
					if kind != goelf.STT_FUNC && kind != goelf.STT_GNU_IFUNC && kind != goelf.STT_NOTYPE {
						return nil, fmt.Errorf("cannot call non-function import %s", symbol.Name)
					}
				}
				plan := executableRelocation{section: target, symbol: resolved, rela: rela, got: -1, plt: -1}
				if resolved.imported != nil {
					kind := goelf.ST_TYPE(resolved.imported.Info)
					if kind != goelf.STT_TLS && code == absolute && target.Flags&goelf.SHF_WRITE != 0 && target.Flags&goelf.SHF_TLS == 0 {
						if rela.Off > target.Size || target.Size-rela.Off < 8 {
							return nil, fmt.Errorf("relocation %v outside %s", typ, target.Name)
						}
						runtimeRelocs = append(runtimeRelocs, plan)
						continue
					}
					if kind == goelf.STT_TLS || !(usesGOT || usesPLT) {
						return nil, fmt.Errorf("unsupported relocation %v for import %s", typ, symbol.Name)
					}
				}
				if usesGOT || usesPLT {
					slot, ok := gotSlots[resolved]
					if !ok {
						slot = len(gotSymbols)
						gotSlots[resolved] = slot
						gotSymbols = append(gotSymbols, resolved)
					}
					if usesGOT {
						plan.got = slot
					}
					if usesPLT {
						plt, ok := pltSlots[resolved]
						if !ok {
							plt = len(pltGOT)
							pltSlots[resolved] = plt
							pltGOT = append(pltGOT, slot)
						}
						plan.plt = plt
					}
				}
				relocations = append(relocations, plan)
			}
		}
	}

	dynstr := []byte{0}
	addString := func(name string) uint64 {
		off := uint64(len(dynstr))
		dynstr = append(append(dynstr, name...), 0)
		return off
	}
	var neededOffsets []uint64
	libraryOffsets := make(map[string]uint64)
	for _, name := range needed {
		off := addString(name)
		neededOffsets = append(neededOffsets, off)
		libraryOffsets[name] = off
	}
	dynsym := make([]byte, 24) // STN_UNDEF
	versions := newImportVersions()
	var importSlots []int
	importIndices := make(map[*linkSymbol]uint32)
	addImport := func(symbol *linkSymbol) error {
		if importIndices[symbol] != 0 {
			return nil
		}
		importIndices[symbol] = uint32(len(dynsym) / 24)
		entry := make([]byte, 24)
		little.PutUint32(entry, uint32(addString(symbol.imported.Name)))
		kind := goelf.ST_TYPE(symbol.imported.Info)
		if kind == goelf.STT_GNU_IFUNC {
			kind = goelf.STT_FUNC
		}
		entry[4] = goelf.ST_INFO(goelf.STB_GLOBAL, kind)
		dynsym = append(dynsym, entry...)
		return versions.add(symbol.library, symbol.imported.Version)
	}
	for slot, symbol := range gotSymbols {
		if symbol.imported != nil {
			if err := addImport(symbol); err != nil {
				return nil, err
			}
			importSlots = append(importSlots, slot)
		}
	}
	for _, reloc := range runtimeRelocs {
		if err := addImport(reloc.symbol); err != nil {
			return nil, err
		}
	}
	// All dynamic symbols are undefined imports. The SysV hash table has one
	// empty bucket and a zero chain entry for each symbol, including STN_UNDEF.
	hash := make([]byte, 12+4*(len(dynsym)/24))
	little.PutUint32(hash, 1)
	little.PutUint32(hash[4:], uint32(len(dynsym)/24))
	hashSec := newOutputSection(".hash", goelf.SHT_HASH, alloc, 4, 4, hash)
	symSec := newOutputSection(".dynsym", goelf.SHT_DYNSYM, alloc, 8, 24, dynsym)
	symSec.Info = 1
	versionNeeds := versions.encodeNeeds(libraryOffsets, addString)
	versymSec := newOutputSection(".gnu.version", goelf.SHT_GNU_VERSYM, alloc, 2, 2, versions.symbols)
	verneedSec := newOutputSection(".gnu.version_r", goelf.SHT_GNU_VERNEED, alloc, 4, 0, versionNeeds)
	verneedSec.Info = uint32(len(versions.libraries))
	strSec := newOutputSection(".dynstr", goelf.SHT_STRTAB, alloc, 1, 0, dynstr)
	relaData := make([]byte, 24*(len(importSlots)+len(runtimeRelocs)))
	relaSec := newOutputSection(".rela.dyn", goelf.SHT_RELA, alloc, 8, 24, relaData)
	if dynamicLink {
		ro = append(ro, hashSec, symSec, strSec)
		if len(versionNeeds) != 0 {
			ro = append(ro, versymSec, verneedSec)
		}
		if len(relaData) != 0 {
			ro = append(ro, relaSec)
		}
	}
	gotData := make([]byte, 8*len(gotSymbols))
	gotSec := newOutputSection(".got", goelf.SHT_PROGBITS, writable, 8, 8, gotData)
	if len(gotData) != 0 {
		rw = append(rw, gotSec)
	}
	pltData := make([]byte, pltEntrySize*len(pltGOT))
	pltSec := newOutputSection(".plt", goelf.SHT_PROGBITS, executable, uint64(pltEntrySize), uint64(pltEntrySize), pltData)
	if len(pltData) != 0 {
		rx = append(rx, pltSec)
	}

	tags := []goelf.DynTag{goelf.DT_HASH, goelf.DT_SYMTAB, goelf.DT_SYMENT, goelf.DT_STRTAB, goelf.DT_STRSZ}
	if len(relaData) != 0 {
		tags = append(tags, goelf.DT_RELA, goelf.DT_RELASZ, goelf.DT_RELAENT)
	}
	appendArray := func(sections []*ElfSection, addrTag, sizeTag goelf.DynTag) {
		if len(sections) != 0 {
			sort.SliceStable(sections, func(left, right int) bool {
				return arrayPriority(sections[left]) < arrayPriority(sections[right])
			})
			rw = append(rw, sections...)
			tags = append(tags, addrTag, sizeTag)
		}
	}
	if len(versionNeeds) != 0 {
		tags = append(tags, goelf.DT_VERSYM, goelf.DT_VERNEED, goelf.DT_VERNEEDNUM)
	}
	appendArray(initArrays, goelf.DT_INIT_ARRAY, goelf.DT_INIT_ARRAYSZ)
	appendArray(finiArrays, goelf.DT_FINI_ARRAY, goelf.DT_FINI_ARRAYSZ)
	dynamicData := make([]byte, 16*(len(neededOffsets)+len(tags)+1))
	dynamic := newOutputSection(".dynamic", goelf.SHT_DYNAMIC, writable, 8, 16, dynamicData)
	if dynamicLink {
		rw = append(rw, dynamic)
	}

	// The first LOAD includes the ELF/program headers; subsequent LOADs start
	// on new pages so that executable and writable mappings never overlap.
	const headerSize, phSize = 64, 56
	phCount := uint64(4) // PHDR, read-only LOAD, executable LOAD, GNU_STACK
	hasWritable := len(rw) != 0 || len(bss) != 0
	if hasWritable {
		phCount++
	}
	if dynamicLink {
		phCount += 2 // INTERP and DYNAMIC
	}
	if tlsAlign != 0 {
		phCount++
	}
	out := &ElfFile{ElfFileHeader: ElfFileHeader{Class: goelf.ELFCLASS64, Data: goelf.ELFDATA2LSB, Version: goelf.EV_CURRENT, ByteOrder: little, Type: goelf.ET_EXEC, Machine: machine}}
	out.Sections = []*ElfSection{{}}
	indices := make(map[*ElfSection]uint32)
	off := uint64(headerSize + phSize*phCount)
	place := func(sections []*ElfSection) {
		for _, sec := range sections {
			off = align(off, sec.Addralign)
			sec.Offset, sec.Addr = off, imageBase+off
			off += sec.Size
			indices[sec] = uint32(len(out.Sections))
			out.Sections = append(out.Sections, sec)
		}
	}
	prog := func(typ goelf.ProgType, flags goelf.ProgFlag, off, filesz, memsz, alignment uint64) *ElfProg {
		return &ElfProg{Type: typ, Flags: flags, Off: off, Vaddr: imageBase + off, Paddr: imageBase + off, Filesz: filesz, Memsz: memsz, Align: alignment}
	}
	out.Progs = append(out.Progs, prog(goelf.PT_PHDR, goelf.PF_R, headerSize, phSize*phCount, phSize*phCount, 8))
	place(ro)
	if dynamicLink {
		out.Progs = append(out.Progs, prog(goelf.PT_INTERP, goelf.PF_R, interp.Offset, interp.Size, interp.Size, 1))
	}
	out.Progs = append(out.Progs, prog(goelf.PT_LOAD, goelf.PF_R, 0, off, off, pageSize))
	off = align(off, pageSize)
	rxStart := off
	place(rx)
	out.Progs = append(out.Progs, prog(goelf.PT_LOAD, goelf.PF_R|goelf.PF_X, rxStart, off-rxStart, off-rxStart, pageSize))
	fileEnd := off
	var tlsEndAddr uint64
	var tlsProg *ElfProg
	if hasWritable {
		off = align(off, pageSize)
		rwStart := off
		place(rw)
		if tlsAlign != 0 {
			off = align(off, tlsAlign)
			tlsStart := off
			place(tdata)
			fileEnd = off
			place(tbss)
			tlsProg = prog(goelf.PT_TLS, goelf.PF_R, tlsStart, fileEnd-tlsStart, off-tlsStart, tlsAlign)
			// x86-64 places the executable's initial TLS block before the
			// thread pointer, padded to the block's required alignment.
			tlsEndAddr = imageBase + align(off, tlsAlign)
		} else {
			fileEnd = off
		}
		place(bss)
		out.Progs = append(out.Progs, prog(goelf.PT_LOAD, goelf.PF_R|goelf.PF_W, rwStart, fileEnd-rwStart, off-rwStart, pageSize))
	}
	if dynamicLink {
		out.Progs = append(out.Progs, prog(goelf.PT_DYNAMIC, goelf.PF_R|goelf.PF_W, dynamic.Offset, dynamic.Size, dynamic.Size, 8))
	}
	if tlsProg != nil {
		out.Progs = append(out.Progs, tlsProg)
	}
	out.Progs = append(out.Progs, &ElfProg{Type: goelf.PT_GNU_STACK, Flags: goelf.PF_R | goelf.PF_W, Align: 16})
	out.Entry = entry.address()

	hashSec.Link, relaSec.Link = indices[symSec], indices[symSec]
	symSec.Link, dynamic.Link = indices[strSec], indices[strSec]
	versymSec.Link, verneedSec.Link = indices[symSec], indices[strSec]
	for slot, symbol := range gotSymbols {
		if symbol.imported == nil {
			little.PutUint64(gotData[slot*8:], symbol.address())
		}
	}
	writeRuntimeReloc := func(index int, addr uint64, symbol *linkSymbol, typ uint32, addend int64) {
		entry := relaData[index*24:]
		little.PutUint64(entry, addr)
		little.PutUint64(entry[8:], uint64(importIndices[symbol])<<32|uint64(typ))
		little.PutUint64(entry[16:], uint64(addend))
	}
	for index, slot := range importSlots {
		writeRuntimeReloc(index, gotSec.Addr+8*uint64(slot), gotSymbols[slot], globDat, 0)
	}
	for index, reloc := range runtimeRelocs {
		writeRuntimeReloc(len(importSlots)+index, reloc.section.Addr+reloc.rela.Off, reloc.symbol, absolute, reloc.rela.Addend)
	}
	for index, slot := range pltGOT {
		stub := pltData[index*pltEntrySize:]
		if machine == goelf.EM_AARCH64 {
			if err := writeARM64PLT(stub, pltSec.Addr+uint64(index*pltEntrySize), gotSec.Addr+8*uint64(slot)); err != nil {
				return nil, fmt.Errorf("ARM64 PLT: %w", err)
			}
			continue
		}
		// jmp *disp32(%rip); 2-byte nop. GLOB_DAT resolved the slot at startup.
		copy(stub, []byte{0xff, 0x25, 0, 0, 0, 0, 0x66, 0x90})
		disp := int64(gotSec.Addr+8*uint64(slot)) - int64(pltSec.Addr+uint64(index*pltEntrySize+6))
		if disp < math.MinInt32 || disp > math.MaxInt32 {
			return nil, fmt.Errorf("PLT displacement out of range")
		}
		little.PutUint32(stub[2:], uint32(disp))
	}
	for _, reloc := range relocations {
		addr := reloc.symbol.address()
		if machine == goelf.EM_X86_64 && goelf.R_X86_64(goelf.R_TYPE64(reloc.rela.Info)) == goelf.R_X86_64_TPOFF32 {
			addr -= tlsEndAddr
		}
		if reloc.got != -1 {
			addr = gotSec.Addr + 8*uint64(reloc.got)
		}
		if reloc.plt != -1 {
			addr = pltSec.Addr + uint64(pltEntrySize*reloc.plt)
		}
		if err := reloc.apply(machine, addr); err != nil {
			return nil, err
		}
	}

	writeTag := func(tag goelf.DynTag, val uint64) {
		little.PutUint64(dynamicData, uint64(tag))
		little.PutUint64(dynamicData[8:], val)
		dynamicData = dynamicData[16:]
	}
	for _, off := range neededOffsets {
		writeTag(goelf.DT_NEEDED, off)
	}
	values := []uint64{hashSec.Addr, symSec.Addr, symSec.Entsize, strSec.Addr, strSec.Size}
	if len(relaData) != 0 {
		values = append(values, relaSec.Addr, relaSec.Size, relaSec.Entsize)
	}
	if len(versionNeeds) != 0 {
		values = append(values, versymSec.Addr, verneedSec.Addr, uint64(verneedSec.Info))
	}
	for _, sections := range [][]*ElfSection{initArrays, finiArrays} {
		if len(sections) != 0 {
			first, last := sections[0], sections[len(sections)-1]
			values = append(values, first.Addr, last.Addr+last.Size-first.Addr)
		}
	}
	for index, tag := range tags {
		writeTag(tag, values[index])
	}
	writeTag(goelf.DT_NULL, 0)

	shstr := []byte{0}
	for _, sec := range out.Sections[1:] {
		shstr = append(append(shstr, sec.Name...), 0)
	}
	shstr = append(shstr, ".shstrtab\x00"...)
	names := newOutputSection(".shstrtab", goelf.SHT_STRTAB, 0, 1, 0, shstr)
	names.Offset = fileEnd
	out.Sections = append(out.Sections, names)
	return out, nil
}

func (reloc executableRelocation) apply(machine goelf.Machine, addr uint64) error {
	data, err := reloc.section.Data()
	if err != nil {
		return err
	}
	code := goelf.R_TYPE64(reloc.rela.Info)
	off := reloc.rela.Off
	if machine == goelf.EM_AARCH64 {
		typ := goelf.R_AARCH64(code)
		if off > uint64(len(data)) {
			return fmt.Errorf("relocation %v outside %s", typ, reloc.section.Name)
		}
		if err := patchARM64(data[off:], typ, addr+uint64(reloc.rela.Addend), reloc.section.Addr+off); err != nil {
			return fmt.Errorf("relocation %v in %s: %w", typ, reloc.section.Name, err)
		}
		return nil
	}
	typ := goelf.R_X86_64(code)
	width := uint64(4)
	if typ == goelf.R_X86_64_64 {
		width = 8
	}
	if off > uint64(len(data)) || width > uint64(len(data))-off {
		return fmt.Errorf("relocation %v outside %s", typ, reloc.section.Name)
	}
	value := int64(addr) + reloc.rela.Addend
	switch typ {
	case goelf.R_X86_64_64:
		little.PutUint64(data[off:], uint64(value))
		return nil
	case goelf.R_X86_64_PC32, goelf.R_X86_64_PLT32, goelf.R_X86_64_GOTPCREL, goelf.R_X86_64_GOTPCRELX, goelf.R_X86_64_REX_GOTPCRELX:
		value -= int64(reloc.section.Addr + off)
	}
	minValue, maxValue := int64(math.MinInt32), int64(math.MaxInt32)
	if typ == goelf.R_X86_64_32 {
		minValue, maxValue = 0, math.MaxUint32
	}
	if value < minValue || value > maxValue {
		return fmt.Errorf("relocation %v overflows in %s", typ, reloc.section.Name)
	}
	little.PutUint32(data[off:], uint32(value))
	return nil
}
