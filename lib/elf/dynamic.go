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

const fixedImageBase = 0x400000

var little = binary.LittleEndian

type dynamicObject struct {
	file     *goelf.File
	sections []*ElfSection  // indexed by the input section index
	symbols  []goelf.Symbol // debug/elf omits the null symbol at ELF index zero
	symtab   int
	dwarf    map[uint32]dwarfContribution
}

type linkSymbol struct {
	section  *ElfSection
	value    uint64
	imported *goelf.Symbol
	library  string
	provider *goelf.File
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

func createELFExecutable(inputs []*goelf.File, options ExecutableOptions, dynamicLink bool, symbolTables map[*goelf.File][]goelf.Symbol) (*ElfFile, error) {
	machine := inputs[0].Machine
	imageBase, outputType := uint64(fixedImageBase), goelf.ET_EXEC
	if options.PIE {
		imageBase, outputType = 0, goelf.ET_DYN
	}
	class := goelf.ELFCLASS64
	pointerSize, symSize, relocSize := 8, 24, 24
	headerSize, phSize := uint64(64), uint64(56)
	relocName, relocType := ".rela.dyn", goelf.SHT_RELA
	relocTags := []goelf.DynTag{goelf.DT_RELA, goelf.DT_RELASZ, goelf.DT_RELAENT}
	var elfFlags uint32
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
	case goelf.EM_ARM, goelf.EM_386:
		class = goelf.ELFCLASS32
		pointerSize, symSize, relocSize = 4, 16, 8
		headerSize, phSize = 52, 32
		relocName, relocType = ".rel.dyn", goelf.SHT_REL
		relocTags = []goelf.DynTag{goelf.DT_REL, goelf.DT_RELSZ, goelf.DT_RELENT}
		if machine == goelf.EM_ARM {
			pltEntrySize = 16
			defaultInterpreter = "/lib/ld-linux-armhf.so.3"
			absolute, globDat = uint32(goelf.R_ARM_ABS32), uint32(goelf.R_ARM_GLOB_DAT)
			elfFlags = armEABI5HardFloat
		} else {
			defaultInterpreter = "/lib/ld-linux.so.2"
			absolute, globDat = uint32(goelf.R_386_32), uint32(goelf.R_386_GLOB_DAT)
		}
	default:
		return nil, fmt.Errorf("unsupported ELF machine %v", machine)
	}
	const alloc = goelf.SHF_ALLOC
	const writable = alloc | goelf.SHF_WRITE
	const executable = alloc | goelf.SHF_EXECINSTR

	var ro, rx, rw, relro, bss, tdata, tbss []*ElfSection
	protectRelocations := dynamicLink && !options.NoRELRO
	addRelocatableReadOnly := func(sections ...*ElfSection) {
		if protectRelocations {
			relro = append(relro, sections...)
		} else {
			rw = append(rw, sections...)
		}
	}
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
	var debugSections dwarfSections
	keepDWARF := machine == goelf.EM_X86_64 && !options.StripDebug
	if keepDWARF {
		debugSections.plan(inputs)
	}
	var frames ehFrame
	var needed []string
	seen := make(map[string]bool)
	exports := make(map[string]*linkSymbol)
	for _, input := range inputs {
		if input.Class != class || input.Machine != machine || input.Data != goelf.ELFDATA2LSB {
			return nil, fmt.Errorf("expected a little-endian %v input for %v, got %v/%v/%v", class, machine, input.Class, input.Data, input.Machine)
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
			symbols, cached := symbolTables[input]
			if !cached {
				var err error
				symbols, err = input.DynamicSymbols()
				if err != nil {
					return nil, fmt.Errorf("read dynamic symbols from %s: %w", name, err)
				}
			}
			for index := range symbols {
				symbol := &symbols[index]
				if isLibraryExport(*symbol) && exports[symbol.Name] == nil {
					exports[symbol.Name] = &linkSymbol{imported: symbol, library: name, provider: input}
				}
			}
		case goelf.ET_REL:
			obj := dynamicObject{file: input, sections: make([]*ElfSection, len(input.Sections)), symtab: -1}
			for index, sec := range input.Sections {
				if sec.Type == goelf.SHT_SYMTAB && obj.symtab == -1 {
					obj.symtab = index
				}
				if sec.Flags&alloc == 0 {
					if keepDWARF {
						contribution, err := debugSections.add(sec)
						if err != nil {
							return nil, err
						}
						if contribution.output != nil {
							if obj.dwarf == nil {
								obj.dwarf = make(map[uint32]dwarfContribution)
							}
							obj.dwarf[uint32(index)] = contribution
						}
					}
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
					if !dynamicLink || isTLS || flags != writable || alignment > uint64(pointerSize) || sec.Size%uint64(pointerSize) != 0 {
						return nil, fmt.Errorf("unsupported function array %s", sec.Name)
					}
					alignment = uint64(pointerSize)
				case armExidx:
					if machine != goelf.EM_ARM {
						return nil, fmt.Errorf("unexpected ARM unwind section %s", sec.Name)
					}
				case goelf.SHT_PROGBITS, goelf.SHT_NOTE:
				case goelf.SHT_NOBITS:
					if flags != writable {
						return nil, fmt.Errorf("unsupported non-writable NOBITS section %s", sec.Name)
					}
				default:
					return nil, fmt.Errorf("unsupported allocated section %s (%v)", sec.Name, sec.Type)
				}
				if sec.Type != goelf.SHT_NOBITS {
					var err error
					data, err = sec.Data()
					if err != nil {
						return nil, err
					}
				}
				out := newOutputSection(sec.Name, sec.Type, flags, alignment, sec.Entsize, data)
				out.Size = sec.Size
				obj.sections[index] = out
				if sec.Name == ".eh_frame" && sec.Type == goelf.SHT_PROGBITS && flags == alloc && !isTLS {
					if err := frames.add(out, data); err != nil {
						return nil, err
					}
					continue
				}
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
					if sec.Type == goelf.SHT_PROGBITS && (sec.Name == ".data.rel.ro" || strings.HasPrefix(sec.Name, ".data.rel.ro.")) {
						addRelocatableReadOnly(out)
					} else {
						rw = append(rw, out)
					}
				default:
					ro = append(ro, out)
				}
			}
			if obj.symtab != -1 {
				symbols, cached := symbolTables[input]
				if !cached {
					var err error
					symbols, err = input.Symbols()
					if err != nil {
						return nil, err
					}
				}
				obj.symbols = symbols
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
	var exportCandidates map[string]goelf.Symbol
	if options.ExportDynamic {
		exportCandidates = make(map[string]goelf.Symbol)
	}
	symbolsByObject := make([][]*linkSymbol, len(objects))
	for objIndex, obj := range objects {
		syms := make([]*linkSymbol, len(obj.symbols)+1)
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
			syms[symIndex+1] = definition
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
			if exportCandidates != nil {
				exportCandidates[symbol.Name] = symbol
			}
		}
	}
	entry := definitions["_start"]
	if entry == nil || entry.section == nil || entry.section.Flags != executable || entry.value >= entry.section.Size {
		return nil, fmt.Errorf("missing executable entry point _start (provide an object defining it)")
	}

	// Plan relocations before layout so we know how large the GOT, PLT, and
	// runtime relocation table will be. In a PIE, pointers to local sections
	// also need the loader to add the image's load bias.
	var relocationBatches [][]executableRelocation
	var runtimeRelocs, relativeRelocs []executableRelocation
	var copies, copyDefinitions []*linkSymbol
	var gotSymbols []*linkSymbol
	type stubKey struct {
		symbol *linkSymbol
		thumb  bool
	}
	type callStub struct {
		slot  int
		thumb bool
	}
	var pltGOT []callStub
	gotSlots := make(map[*linkSymbol]int)
	pltSlots := make(map[stubKey]int)
	canonicalPLT := make(map[*linkSymbol]int)
	var canonicalSymbols []*linkSymbol
	zero := &linkSymbol{}
	var needsGOTBase bool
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
			} // DWARF fixups are applied separately after layout.
			if sec.Type != relocType || int(sec.Link) != obj.symtab || target.Type == goelf.SHT_NOBITS {
				return nil, fmt.Errorf("unsupported relocation section %s", sec.Name)
			}
			data, err := sec.Data()
			if err != nil {
				return nil, err
			}
			if len(data)%relocSize != 0 {
				return nil, fmt.Errorf("invalid relocation size in %s", sec.Name)
			}
			// Reserve at most one plan per entry in this section. Keeping the
			// batches separate avoids repeatedly copying all earlier plans.
			var plans []executableRelocation
			var targetData []byte
			if class == goelf.ELFCLASS32 {
				targetData, err = target.Data()
				if err != nil {
					return nil, err
				}
			}
			for len(data) != 0 {
				var rela goelf.Rela64
				if class == goelf.ELFCLASS32 {
					rela.Off = uint64(little.Uint32(data))
					info := little.Uint32(data[4:])
					code := info & 0xff
					rela.Info = uint64(info>>8)<<32 | uint64(code)
					if code != 0 {
						if rela.Off > uint64(len(targetData)) || uint64(len(targetData))-rela.Off < 4 {
							return nil, fmt.Errorf("relocation outside %s", target.Name)
						}
						if machine == goelf.EM_ARM {
							rela.Addend = arm32Addend(targetData[rela.Off:], goelf.R_ARM(code))
						} else {
							rela.Addend = int64(int32(little.Uint32(targetData[rela.Off:])))
						}
					}
				} else {
					rela = goelf.Rela64{Off: little.Uint64(data), Info: little.Uint64(data[8:]), Addend: int64(little.Uint64(data[16:]))}
				}
				data = data[relocSize:]
				code := goelf.R_TYPE64(rela.Info)
				if code == 0 {
					continue
				}
				index := goelf.R_SYM64(rela.Info)
				if obj.symtab == -1 || uint64(index) > uint64(len(obj.symbols)) {
					return nil, fmt.Errorf("invalid symbol index in %s", sec.Name)
				}
				var symbol goelf.Symbol
				if index != 0 {
					symbol = obj.symbols[index-1]
				}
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
				if machine == goelf.EM_ARM && goelf.R_ARM(code) == goelf.R_ARM_GOTPC || machine == goelf.EM_386 && goelf.R_386(code) == goelf.R_386_GOTPC {
					needsGOTBase = true
					resolved = zero
				}
				if resolved == nil {
					return nil, fmt.Errorf("undefined or unsupported symbol %q in %s", symbol.Name, sec.Name)
				}
				var typ fmt.Stringer = goelf.R_X86_64(code)
				switch machine {
				case goelf.EM_AARCH64:
					typ = goelf.R_AARCH64(code)
				case goelf.EM_ARM:
					typ = goelf.R_ARM(code)
				case goelf.EM_386:
					typ = goelf.R_386(code)
				}
				localTLS := resolved.section != nil && resolved.section.Flags&goelf.SHF_TLS != 0
				if (machine == goelf.EM_X86_64 && code == uint32(goelf.R_X86_64_TPOFF32)) != localTLS {
					return nil, fmt.Errorf("unsupported TLS relocation %v for %s", typ, symbol.Name)
				}
				usesGOT, branch, supported := false, false, true
				thumb := false
				switch machine {
				case goelf.EM_AARCH64:
					usesGOT, branch, supported = arm64Relocation(goelf.R_AARCH64(code))
				case goelf.EM_ARM:
					usesGOT, branch, supported = arm32Relocation(goelf.R_ARM(code))
					_, thumb = arm32Branch(goelf.R_ARM(code))
					needsGOTBase = needsGOTBase || goelf.R_ARM(code) == goelf.R_ARM_GOTOFF
				case goelf.EM_386:
					usesGOT, branch, supported = x86Relocation(goelf.R_386(code))
					needsGOTBase = needsGOTBase || goelf.R_386(code) == goelf.R_386_GOTOFF
				default:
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
				canonical := false
				if machine == goelf.EM_X86_64 && !options.PIE && resolved.imported != nil {
					kind := goelf.ST_TYPE(resolved.imported.Info)
					if kind == goelf.STT_FUNC || kind == goelf.STT_GNU_IFUNC {
						switch goelf.R_X86_64(code) {
						case goelf.R_X86_64_PC32, goelf.R_X86_64_32, goelf.R_X86_64_32S:
							canonical = true
						case goelf.R_X86_64_64:
							canonical = target.Flags&goelf.SHF_WRITE == 0
						}
					}
				}
				if canonical && goelf.ST_VISIBILITY(resolved.imported.Other) != goelf.STV_DEFAULT {
					return nil, fmt.Errorf("cannot create a canonical PLT address for non-preemptible import %s", symbol.Name)
				}
				usesPLT := canonical || branch && (resolved.imported != nil || machine == goelf.EM_ARM && thumb != (resolved.value&1 != 0))
				if usesPLT && machine == goelf.EM_ARM {
					bias := int64(-8)
					if thumb {
						bias = -4
					}
					if rela.Addend != bias {
						return nil, fmt.Errorf("unsupported ARM call stub addend %d for %s", rela.Addend, symbol.Name)
					}
				}
				if usesPLT && resolved.imported != nil {
					kind := goelf.ST_TYPE(resolved.imported.Info)
					if kind != goelf.STT_FUNC && kind != goelf.STT_GNU_IFUNC && kind != goelf.STT_NOTYPE {
						return nil, fmt.Errorf("cannot call non-function import %s", symbol.Name)
					}
				}
				// A fixed-address non-PIC reference can require storage in the
				// executable. Reuse that storage for every reference to the import.
				if machine == goelf.EM_X86_64 && !options.PIE && resolved.imported != nil && resolved.section == nil {
					direct := code == uint32(goelf.R_X86_64_PC32) || code == uint32(goelf.R_X86_64_32) || code == uint32(goelf.R_X86_64_32S) ||
						code == absolute && target.Flags&goelf.SHF_WRITE == 0
					if direct && goelf.ST_TYPE(resolved.imported.Info) == goelf.STT_OBJECT {
						storage, err := copyStorage(resolved, pageSize)
						if err != nil {
							return nil, err
						}
						resolved.section = storage
						bss = append(bss, storage)
						copies = append(copies, resolved)
						copyDefinitions = append(copyDefinitions, resolved)
						// The provider can refer to the same object under a
						// different name (for example libc's __environ).
						for _, alias := range copyAliases(resolved, exports, definitions) {
							alias.section = storage
							copyDefinitions = append(copyDefinitions, alias)
						}
					}
				}
				plan := executableRelocation{section: target, symbol: resolved, rela: rela, got: -1, plt: -1}
				if resolved.imported != nil && resolved.section == nil {
					kind := goelf.ST_TYPE(resolved.imported.Info)
					if kind != goelf.STT_TLS && (code == absolute || machine == goelf.EM_ARM && goelf.R_ARM(code) == goelf.R_ARM_TARGET1) && target.Flags&goelf.SHF_WRITE != 0 && target.Flags&goelf.SHF_TLS == 0 {
						if rela.Off > target.Size || target.Size-rela.Off < uint64(pointerSize) {
							return nil, fmt.Errorf("relocation %v outside %s", typ, target.Name)
						}
						runtimeRelocs = append(runtimeRelocs, plan)
						continue
					}
					if kind == goelf.STT_TLS || !(usesGOT || usesPLT) {
						return nil, fmt.Errorf("unsupported relocation %v for import %s", typ, symbol.Name)
					}
				}
				if options.PIE && !usesGOT && !usesPLT && !localTLS {
					switch goelf.R_X86_64(code) {
					case goelf.R_X86_64_64:
						if resolved.section != nil {
							if target.Flags&goelf.SHF_WRITE == 0 {
								return nil, fmt.Errorf("PIE relocation %v against %s would modify read-only section %s", typ, symbol.Name, target.Name)
							}
							if rela.Off > target.Size || target.Size-rela.Off < uint64(pointerSize) {
								return nil, fmt.Errorf("relocation %v outside %s", typ, target.Name)
							}
							relativeRelocs = append(relativeRelocs, plan)
							continue
						}
					case goelf.R_X86_64_32, goelf.R_X86_64_32S:
						if resolved.section != nil {
							return nil, fmt.Errorf("PIE cannot use %v against %s: recompile with -fPIE or -fPIC", typ, symbol.Name)
						}
					case goelf.R_X86_64_PC32, goelf.R_X86_64_PLT32:
						if resolved.section == nil {
							return nil, fmt.Errorf("PIE cannot use %v against an absolute address (%s)", typ, symbol.Name)
						}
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
						key := stubKey{resolved, thumb}
						plt, ok := pltSlots[key]
						if !ok {
							plt = len(pltGOT)
							pltSlots[key] = plt
							pltGOT = append(pltGOT, callStub{slot, thumb})
						}
						plan.plt = plt
						if canonical {
							if _, exists := canonicalPLT[resolved]; !exists {
								canonicalSymbols = append(canonicalSymbols, resolved)
								canonicalPLT[resolved] = plt
							}
						}
					}
				}
				if plans == nil {
					plans = make([]executableRelocation, 0, 1+len(data)/relocSize)
				}
				plans = append(plans, plan)
			}
			if len(plans) != 0 {
				relocationBatches = append(relocationBatches, plans)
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
	dynsym := make([]byte, symSize) // STN_UNDEF
	infoOffset := 4
	if class == goelf.ELFCLASS32 {
		infoOffset = 12
	}
	versions := newImportVersions()
	var importSlots []int
	importIndices := make(map[*linkSymbol]uint32)
	addImport := func(symbol *linkSymbol) error {
		if importIndices[symbol] != 0 {
			return nil
		}
		index := len(dynsym) / symSize
		if class == goelf.ELFCLASS32 && index > 0xffffff {
			return fmt.Errorf("too many ELF32 dynamic symbols")
		}
		importIndices[symbol] = uint32(index)
		entry := make([]byte, symSize)
		little.PutUint32(entry, uint32(addString(symbol.imported.Name)))
		kind := goelf.ST_TYPE(symbol.imported.Info)
		if kind == goelf.STT_GNU_IFUNC {
			kind = goelf.STT_FUNC
		}
		entry[infoOffset] = goelf.ST_INFO(goelf.STB_GLOBAL, kind)
		dynsym = append(dynsym, entry...)
		return versions.add(symbol.library, symbol.imported.Version)
	}
	var relativeSlots, jumpSlots []int
	for slot, symbol := range gotSymbols {
		if symbol.imported != nil && symbol.section == nil {
			if err := addImport(symbol); err != nil {
				return nil, err
			}
			if _, canonical := canonicalPLT[symbol]; canonical {
				jumpSlots = append(jumpSlots, slot)
			} else {
				importSlots = append(importSlots, slot)
			}
		} else if options.PIE && symbol.section != nil {
			relativeSlots = append(relativeSlots, slot)
		}
	}
	// Direct references may have selected copies or canonical PLT addresses
	// after earlier relocations were planned. Resolve those pointers locally.
	imports := runtimeRelocs[:0]
	var localPointers []executableRelocation
	for _, reloc := range runtimeRelocs {
		_, canonical := canonicalPLT[reloc.symbol]
		if reloc.symbol.section != nil || canonical {
			localPointers = append(localPointers, reloc)
			continue
		}
		if err := addImport(reloc.symbol); err != nil {
			return nil, err
		}
		imports = append(imports, reloc)
	}
	runtimeRelocs = imports
	var dynamicExports []executableExport
	for _, symbol := range copyDefinitions {
		if err := addImport(symbol); err != nil {
			return nil, err
		}
		// The copy is both a versioned import (for COPY lookup) and a
		// definition that must interpose references in other objects.
		input := *symbol.imported
		dynamicExports = append(dynamicExports, executableExport{index: importIndices[symbol], name: input.Name, input: input})
	}
	for name, symbol := range exportCandidates {
		visibility := goelf.ST_VISIBILITY(symbol.Other)
		if name != "" && (visibility == goelf.STV_DEFAULT || visibility == goelf.STV_PROTECTED) {
			dynamicExports = append(dynamicExports, executableExport{name: name, input: symbol})
		}
	}
	sort.Slice(dynamicExports, func(left, right int) bool { return dynamicExports[left].name < dynamicExports[right].name })
	for index := range dynamicExports {
		export := &dynamicExports[index]
		if export.index != 0 {
			continue // already assigned by addImport for a copy
		}
		export.index = uint32(len(dynsym) / symSize)
		dynsym = little.AppendUint32(dynsym, uint32(addString(export.name)))
		dynsym = append(dynsym, make([]byte, symSize-4)...)
		// Defined exports have the unversioned global index (VER_NDX_GLOBAL).
		versions.symbols = little.AppendUint16(versions.symbols, 1)
	}
	// A canonical PLT symbol is undefined but has a nonzero value. Hash
	// it so external non-call references can resolve to the same address.
	lookupSymbols := dynamicExports
	for _, symbol := range canonicalSymbols {
		lookupSymbols = append(lookupSymbols, executableExport{index: importIndices[symbol], name: symbol.imported.Name})
	}
	hash := executableHash(len(dynsym)/symSize, lookupSymbols)
	hashSec := newOutputSection(".hash", goelf.SHT_HASH, alloc, 4, 4, hash)
	symSec := newOutputSection(".dynsym", goelf.SHT_DYNSYM, alloc, uint64(pointerSize), uint64(symSize), dynsym)
	symSec.Info = 1
	versionNeeds := versions.encodeNeeds(libraryOffsets, addString)
	var pathOffset uint64
	if len(options.RPaths) != 0 {
		path := strings.Join(options.RPaths, ":")
		if strings.ContainsRune(path, 0) {
			return nil, fmt.Errorf("runtime library path contains a NUL byte")
		}
		pathOffset = addString(path)
	}
	versymSec := newOutputSection(".gnu.version", goelf.SHT_GNU_VERSYM, alloc, 2, 2, versions.symbols)
	verneedSec := newOutputSection(".gnu.version_r", goelf.SHT_GNU_VERNEED, alloc, 4, 0, versionNeeds)
	verneedSec.Info = uint32(len(versions.libraries))
	strSec := newOutputSection(".dynstr", goelf.SHT_STRTAB, alloc, 1, 0, dynstr)
	relaData := make([]byte, relocSize*(len(importSlots)+len(runtimeRelocs)+len(relativeSlots)+len(relativeRelocs)+len(copies)))
	relaSec := newOutputSection(relocName, relocType, alloc, uint64(pointerSize), uint64(relocSize), relaData)
	jumpData := make([]byte, relocSize*len(jumpSlots))
	jumpSec := newOutputSection(".rela.plt", goelf.SHT_RELA, alloc, uint64(pointerSize), uint64(relocSize), jumpData)
	if dynamicLink {
		ro = append(ro, hashSec, symSec, strSec)
		if len(versionNeeds) != 0 {
			ro = append(ro, versymSec, verneedSec)
		}
		if len(relaData) != 0 {
			ro = append(ro, relaSec)
		}
	}
	if len(jumpSlots) != 0 {
		ro = append(ro, jumpSec)
	}
	// The call slot must hold the provider address, not the canonical PLT
	// address. Keep a separate slot for GOT-based address-taking code.
	canonicalGOT := make(map[*linkSymbol]int)
	gotCount := len(gotSymbols)
	for _, symbol := range canonicalSymbols {
		canonicalGOT[symbol] = gotCount
		gotCount++
	}
	if needsGOTBase && gotCount == 0 {
		gotCount = 1
	}
	gotData := make([]byte, pointerSize*gotCount)
	gotSec := newOutputSection(".got", goelf.SHT_PROGBITS, writable, uint64(pointerSize), uint64(pointerSize), gotData)
	if len(gotData) != 0 {
		addRelocatableReadOnly(gotSec)
	}
	pltData := make([]byte, pltEntrySize*len(pltGOT))
	pltSec := newOutputSection(".plt", goelf.SHT_PROGBITS, executable, uint64(pltEntrySize), uint64(pltEntrySize), pltData)
	if len(pltData) != 0 {
		rx = append(rx, pltSec)
	}

	tags := []goelf.DynTag{goelf.DT_HASH, goelf.DT_SYMTAB, goelf.DT_SYMENT, goelf.DT_STRTAB, goelf.DT_STRSZ}
	if len(relaData) != 0 {
		tags = append(tags, relocTags...)
	}
	if len(jumpSlots) != 0 {
		tags = append(tags, goelf.DT_JMPREL, goelf.DT_PLTRELSZ, goelf.DT_PLTREL, goelf.DT_BIND_NOW)
	}
	appendArray := func(sections []*ElfSection, addrTag, sizeTag goelf.DynTag) {
		if len(sections) != 0 {
			sort.SliceStable(sections, func(left, right int) bool {
				return arrayPriority(sections[left]) < arrayPriority(sections[right])
			})
			addRelocatableReadOnly(sections...)
			tags = append(tags, addrTag, sizeTag)
		}
	}
	if len(versionNeeds) != 0 {
		tags = append(tags, goelf.DT_VERSYM, goelf.DT_VERNEED, goelf.DT_VERNEEDNUM)
	}
	appendArray(initArrays, goelf.DT_INIT_ARRAY, goelf.DT_INIT_ARRAYSZ)
	appendArray(finiArrays, goelf.DT_FINI_ARRAY, goelf.DT_FINI_ARRAYSZ)
	var flags1 goelf.DynFlag1
	if options.BindNow {
		tags = append(tags, goelf.DT_FLAGS)
		flags1 |= goelf.DF_1_NOW
	}
	if options.PIE {
		flags1 |= goelf.DF_1_PIE
	}
	if flags1 != 0 {
		tags = append(tags, goelf.DT_FLAGS_1)
	}
	if len(options.RPaths) != 0 {
		tag := goelf.DT_RUNPATH
		if options.DisableNewDTags {
			tag = goelf.DT_RPATH
		}
		tags = append(tags, tag)
	}
	dynSize := 2 * pointerSize
	dynamicData := make([]byte, dynSize*(len(neededOffsets)+len(tags)+1))
	dynamic := newOutputSection(".dynamic", goelf.SHT_DYNAMIC, writable, uint64(pointerSize), uint64(dynSize), dynamicData)
	if dynamicLink {
		addRelocatableReadOnly(dynamic)
	}

	// The first LOAD includes the ELF/program headers; subsequent LOADs start
	// on new pages so that executable and writable mappings never overlap.
	phCount := uint64(4) // PHDR, read-only LOAD, executable LOAD, GNU_STACK
	var frameSection, frameHeader *ElfSection
	var frameHeaderData []byte
	if len(frames.parts) != 0 {
		frameSection = newOutputSection(".eh_frame", goelf.SHT_PROGBITS, alloc, max(4, frames.alignment), 0, frames.finish())
		ro = append(ro, frameSection)
		if frames.count != 0 {
			frameHeaderData = make([]byte, 12+8*frames.count)
			frameHeader = newOutputSection(".eh_frame_hdr", goelf.SHT_PROGBITS, alloc, 4, 0, frameHeaderData)
			ro = append(ro, frameHeader)
			phCount++
		}
	}
	hasWritable := len(rw) != 0 || len(relro) != 0 || len(bss) != 0
	if len(relro) != 0 {
		phCount++
	}
	if hasWritable {
		phCount++
	}
	if dynamicLink {
		phCount += 2 // INTERP and DYNAMIC
	}
	if tlsAlign != 0 {
		phCount++
	}
	out := &ElfFile{ElfFileHeader: ElfFileHeader{Class: class, Data: goelf.ELFDATA2LSB, Version: goelf.EV_CURRENT, ByteOrder: little, Type: outputType, Machine: machine, Flags: elfFlags}}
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
	out.Progs = append(out.Progs, prog(goelf.PT_PHDR, goelf.PF_R, headerSize, phSize*phCount, phSize*phCount, uint64(pointerSize)))
	place(ro)
	if frameSection != nil {
		for _, part := range frames.parts {
			offset := uint64(part.offset)
			if part.offset < 0 {
				offset = frameSection.Size - 4
			}
			part.section.Offset = frameSection.Offset + offset
			part.section.Addr = frameSection.Addr + offset
			indices[part.section] = indices[frameSection]
		}
	}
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
	var tlsProg, relroProg *ElfProg
	if hasWritable {
		off = align(off, pageSize)
		rwStart := off
		if len(relro) != 0 {
			place(relro)
			// The loader protects whole pages. Include the padding so it
			// can protect the final page without touching mutable data.
			off = align(off, pageSize)
			relroProg = prog(goelf.PT_GNU_RELRO, goelf.PF_R, rwStart, off-rwStart, off-rwStart, 1)
		}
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
		out.Progs = append(out.Progs, prog(goelf.PT_DYNAMIC, goelf.PF_R|goelf.PF_W, dynamic.Offset, dynamic.Size, dynamic.Size, uint64(pointerSize)))
	}
	if tlsProg != nil {
		out.Progs = append(out.Progs, tlsProg)
	}
	if relroProg != nil {
		out.Progs = append(out.Progs, relroProg)
	}
	if frameHeader != nil {
		out.Progs = append(out.Progs, prog(goelf.PT_GNU_EH_FRAME, goelf.PF_R, frameHeader.Offset, frameHeader.Size, frameHeader.Size, frameHeader.Addralign))
	}
	out.Progs = append(out.Progs, &ElfProg{Type: goelf.PT_GNU_STACK, Flags: goelf.PF_R | goelf.PF_W, Align: 16})
	out.Entry = entry.address()
	if class == goelf.ELFCLASS32 && imageBase+off > math.MaxUint32 {
		return nil, fmt.Errorf("executable does not fit in the ELF32 address space")
	}
	putPointer := func(data []byte, value uint64) {
		if pointerSize == 4 {
			little.PutUint32(data, uint32(value))
		} else {
			little.PutUint64(data, value)
		}
	}
	gotAddress := func(slot int) uint64 { return gotSec.Addr + uint64(pointerSize*slot) }

	hashSec.Link, relaSec.Link = indices[symSec], indices[symSec]
	symSec.Link, dynamic.Link = indices[strSec], indices[strSec]
	versymSec.Link, verneedSec.Link = indices[symSec], indices[strSec]
	jumpSec.Link = indices[symSec]
	pltAddress := func(slot int) uint64 { return pltSec.Addr + uint64(pltEntrySize*slot) }
	for _, symbol := range canonicalSymbols {
		address := pltAddress(canonicalPLT[symbol])
		little.PutUint64(dynsym[int(importIndices[symbol])*symSize+8:], address)
		putPointer(gotData[canonicalGOT[symbol]*pointerSize:], address)
	}
	for _, export := range dynamicExports {
		entry := dynsym[int(export.index)*symSize:]
		definition := definitions[export.name]
		if definition == nil {
			definition = exports[export.name] // copy of a shared-library definition
		}
		if err := writeExecutableExport(entry, export, definition, indices, tlsProg, class); err != nil {
			return nil, err
		}
	}
	for slot, symbol := range gotSymbols {
		if symbol.imported == nil || symbol.section != nil {
			putPointer(gotData[slot*pointerSize:], symbol.address())
		}
	}
	writeRuntimeReloc := func(index int, addr uint64, symIndex, typ uint32, addend int64) {
		entry := relaData[index*relocSize:]
		if class == goelf.ELFCLASS32 {
			little.PutUint32(entry, uint32(addr))
			little.PutUint32(entry[4:], symIndex<<8|typ)
			return // REL takes its addend from the original field.
		}
		little.PutUint64(entry, addr)
		little.PutUint64(entry[8:], uint64(symIndex)<<32|uint64(typ))
		little.PutUint64(entry[16:], uint64(addend))
	}
	// Emit symbol-free RELATIVE entries before symbol-based relocations.
	relative := uint32(goelf.R_X86_64_RELATIVE)
	nextReloc := 0
	for _, slot := range relativeSlots {
		writeRuntimeReloc(nextReloc, gotAddress(slot), 0, relative, int64(gotSymbols[slot].address()))
		nextReloc++
	}
	for _, reloc := range relativeRelocs {
		writeRuntimeReloc(nextReloc, reloc.section.Addr+reloc.rela.Off, 0, relative, int64(reloc.symbol.address())+reloc.rela.Addend)
		nextReloc++
	}
	for _, slot := range importSlots {
		writeRuntimeReloc(nextReloc, gotAddress(slot), importIndices[gotSymbols[slot]], globDat, 0)
		nextReloc++
	}
	for _, reloc := range runtimeRelocs {
		writeRuntimeReloc(nextReloc, reloc.section.Addr+reloc.rela.Off, importIndices[reloc.symbol], absolute, reloc.rela.Addend)
		nextReloc++
	}
	for _, symbol := range copies {
		writeRuntimeReloc(nextReloc, symbol.address(), importIndices[symbol], uint32(goelf.R_X86_64_COPY), 0)
		nextReloc++
	}
	for index, slot := range jumpSlots {
		entry := jumpData[index*relocSize:]
		little.PutUint64(entry, gotAddress(slot))
		little.PutUint64(entry[8:], uint64(importIndices[gotSymbols[slot]])<<32|uint64(goelf.R_X86_64_JMP_SLOT))
	}
	for _, reloc := range localPointers {
		address := reloc.symbol.address()
		if plt, canonical := canonicalPLT[reloc.symbol]; canonical {
			address = pltAddress(plt)
		}
		if err := reloc.apply(machine, address, gotSec.Addr); err != nil {
			return nil, err
		}
	}
	for index, call := range pltGOT {
		stub := pltData[index*pltEntrySize:]
		if machine == goelf.EM_ARM {
			writeARM32Stub(stub, pltSec.Addr+uint64(index*pltEntrySize), gotAddress(call.slot), call.thumb)
			continue
		}
		if machine == goelf.EM_AARCH64 {
			if err := writeARM64PLT(stub, pltSec.Addr+uint64(index*pltEntrySize), gotAddress(call.slot)); err != nil {
				return nil, fmt.Errorf("ARM64 PLT: %w", err)
			}
			continue
		}
		if machine == goelf.EM_386 {
			writeX86Stub(stub, gotAddress(call.slot))
			continue
		}
		// jmp *disp32(%rip); 2-byte nop. GLOB_DAT resolved the slot at startup.
		copy(stub, []byte{0xff, 0x25, 0, 0, 0, 0, 0x66, 0x90})
		disp := int64(gotAddress(call.slot)) - int64(pltSec.Addr+uint64(index*pltEntrySize+6))
		if disp < math.MinInt32 || disp > math.MaxInt32 {
			return nil, fmt.Errorf("PLT displacement out of range")
		}
		little.PutUint32(stub[2:], uint32(disp))
	}
	for _, plans := range relocationBatches {
		for _, reloc := range plans {
			addr := reloc.symbol.address()
			if machine == goelf.EM_X86_64 && goelf.R_X86_64(goelf.R_TYPE64(reloc.rela.Info)) == goelf.R_X86_64_TPOFF32 {
				addr -= tlsEndAddr
			}
			if reloc.got != -1 {
				slot := reloc.got
				if canonical, ok := canonicalGOT[reloc.symbol]; ok {
					slot = canonical
				}
				addr = gotAddress(slot)
			}
			if reloc.plt != -1 {
				addr = pltAddress(reloc.plt)
			}
			if err := reloc.apply(machine, addr, gotSec.Addr); err != nil {
				return nil, err
			}
		}
	}

	if frameHeader != nil {
		if err := frames.writeHeader(frameHeaderData, frameSection.Addr, frameHeader.Addr, pointerSize, options.PIE); err != nil {
			return nil, err
		}
	}

	writeTag := func(tag goelf.DynTag, val uint64) {
		putPointer(dynamicData, uint64(tag))
		putPointer(dynamicData[pointerSize:], val)
		dynamicData = dynamicData[dynSize:]
	}
	for _, off := range neededOffsets {
		writeTag(goelf.DT_NEEDED, off)
	}
	values := []uint64{hashSec.Addr, symSec.Addr, symSec.Entsize, strSec.Addr, strSec.Size}
	if len(relaData) != 0 {
		values = append(values, relaSec.Addr, relaSec.Size, relaSec.Entsize)
	}
	if len(jumpSlots) != 0 {
		values = append(values, jumpSec.Addr, jumpSec.Size, uint64(goelf.DT_RELA), 0)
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
	if options.BindNow {
		values = append(values, uint64(goelf.DF_BIND_NOW))
	}
	if flags1 != 0 {
		values = append(values, uint64(flags1))
	}
	if len(options.RPaths) != 0 {
		values = append(values, pathOffset)
	}
	for index, tag := range tags {
		writeTag(tag, values[index])
	}
	writeTag(goelf.DT_NULL, 0)

	var debugRelocScratch []byte
	for _, obj := range objects {
		if err := relocateDWARF(obj, definitions, tlsProg, &debugRelocScratch); err != nil {
			return nil, err
		}
	}
	fileEnd = debugSections.appendTo(out, fileEnd)
	fileEnd, err := appendExecutableSymbols(out, fileEnd, objects, symbolsByObject, definitions, exports, importIndices, dynsym, indices, tlsProg, pointerSize, symSize)
	if err != nil {
		return nil, err
	}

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

func (reloc executableRelocation) apply(machine goelf.Machine, addr, gotBase uint64) error {
	data, err := reloc.section.Data()
	if err != nil {
		return err
	}
	code := goelf.R_TYPE64(reloc.rela.Info)
	off := reloc.rela.Off
	if machine == goelf.EM_386 {
		if err := patchX86(data, off, goelf.R_386(code), addr, reloc.section.Addr+off, gotBase, reloc.rela.Addend); err != nil {
			return fmt.Errorf("relocation %v in %s: %w", goelf.R_386(code), reloc.section.Name, err)
		}
		return nil
	}
	if machine == goelf.EM_ARM {
		typ := goelf.R_ARM(code)
		if err := patchARM32(data[off:], typ, addr, reloc.section.Addr+off, gotBase, reloc.rela.Addend); err != nil {
			return fmt.Errorf("relocation %v in %s: %w", typ, reloc.section.Name, err)
		}
		return nil
	}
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
