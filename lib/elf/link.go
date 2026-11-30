package elf

import (
    goelf "debug/elf"
    "bytes"
    "io"
    "fmt"
    "encoding/binary"
    "sort"
)

type MemorySection struct {
    goelf.Section
    data *bytes.Buffer
}

func (section *MemorySection) Open() io.ReadSeeker {
    return bytes.NewReader(section.data.Bytes())
}

func endianness(file *goelf.File) binary.ByteOrder {
    switch file.Data {
        case goelf.ELFDATA2LSB:
            return &binary.LittleEndian
        case goelf.ELFDATA2MSB:
            return &binary.BigEndian
    }

    return &binary.LittleEndian
}

func wrapData(data []byte) DataOpener {
    return func() ([]byte, error) {
        return data, nil
    }
}

/* a string table is just a series of null terminated strings
 *   abc0xyz0
 * ["abc", "xyz"]
 */
func readNamesFromStringTable(data []byte) []string {
    parts := bytes.Split(data, []byte{0})
    var out []string

    for _, part := range parts {
        out = append(out, string(part))
    }
    return out
}

func writeNamesToStringTable(names []string) []byte {
    var out bytes.Buffer

    for i, name := range names {
        out.WriteString(name)
        if i < len(names) - 1 {
            out.WriteByte(0)
        }
    }

    return out.Bytes()
}

func nameIndex(names []string) uint32 {
    /* FIXME: not particularly efficient */
    return uint32(len(writeNamesToStringTable(names)))
}

func symbolName(symbol *ElfSymbol, names []string) string {
    data := writeNamesToStringTable(names)
    end := bytes.Index(data[symbol.NameIndex:], []byte{0})
    if end == -1 {
        return string(data[symbol.NameIndex:])
    }
    return string(data[symbol.NameIndex:symbol.NameIndex+uint32(end)])
}

type SymbolTable struct {
    Symbols []ElfSymbolName
}

func (table *SymbolTable) AddSymbol(symbol *ElfSymbol, name string){
    /* filter duplicates. FIXME: this is very slow, O(N) */
    for _, existing := range table.Symbols {
        if existing.Name == name && existing.Symbol.Type == symbol.Type {
            return
        }
    }

    table.Symbols = append(table.Symbols, ElfSymbolName{Symbol: symbol, Name: name})
}

type SortSymbolName []ElfSymbolName

func (by SortSymbolName) Len() int {
    return len(by)
}

func (by SortSymbolName) Swap(i, j int) {
    by[i], by[j] = by[j], by[i]
}

func (by SortSymbolName) Less(i, j int) bool {
    return len(by[i].Name) < len(by[j].Name)
}

func sortSymbolsByName(sections []ElfSymbolName) []ElfSymbolName {
    var out []ElfSymbolName
    for _, section := range sections {
        out = append(out, section)
    }

    sort.Sort(sort.Reverse(SortSymbolName(out)))

    return out
}

func (table *SymbolTable) LocalSymbols() []ElfSymbolName {
    var out []ElfSymbolName

    for _, symbol := range table.Symbols {
        if goelf.ST_BIND(symbol.Symbol.Type) == goelf.STB_LOCAL {
            out = append(out, symbol)
        }
    }

    return out
}

func (table *SymbolTable) GlobalSymbols() []ElfSymbolName {
    var out []ElfSymbolName

    for _, symbol := range table.Symbols {
        if goelf.ST_BIND(symbol.Symbol.Type) == goelf.STB_GLOBAL {
            out = append(out, symbol)
        }
    }

    return out
}

/* produces the .symtab and .strtab sections */
func (table *SymbolTable) MakeSymbolSections(endian binary.ByteOrder, dynamic bool) (*ElfSection, *ElfSection, error) {
    var data bytes.Buffer
    var name bytes.Buffer

    locals := 0
    for _, symbol := range sortSymbolsByName(table.LocalSymbols()) {
        locals += 1
        outSymbol := *symbol.Symbol

        index := bytes.Index(name.Bytes(), append([]byte(symbol.Name), 0))
        if index != -1 {
            outSymbol.NameIndex = uint32(index)
        } else {
            outSymbol.NameIndex = uint32(name.Len())
            name.WriteString(symbol.Name)
            name.WriteByte(0)
        }

        err := binary.Write(&data, endian, &outSymbol)
        if err != nil {
            return nil, nil, err
        }
    }

    for _, symbol := range sortSymbolsByName(table.GlobalSymbols()) {
        outSymbol := *symbol.Symbol

        index := bytes.Index(name.Bytes(), append([]byte(symbol.Name), 0))
        if index != -1 {
            outSymbol.NameIndex = uint32(index)
        } else {
            outSymbol.NameIndex = uint32(name.Len())
            name.WriteString(symbol.Name)
            name.WriteByte(0)
        }

        err := binary.Write(&data, endian, &outSymbol)
        if err != nil {
            return nil, nil, err
        }
    }

    symbolSectionName := ".symtab"
    if dynamic {
        symbolSectionName = ".dynsym"
    }

    sectionType := goelf.SHT_SYMTAB
    if dynamic {
        sectionType = goelf.SHT_DYNSYM
    }

    symbolSection := &ElfSection{
        Name: symbolSectionName,
        Type: sectionType,
        Flags: 0,
        Addr: 0,
        Offset: 0,
        Size: uint64(data.Len()),
        Link: 0,
        Info: uint32(locals),
        Addralign: 8, // FIXME: take from original symtab section
        Entsize: 0x18, // FIXME: take from the original symtab section
        FileSize: uint64(data.Len()),
        Data: func () ([]byte, error){
            return data.Bytes(), nil
        },
    }

    nameSectionName := ".strtab"
    if dynamic {
        nameSectionName = ".dynstr"
    }

    nameData := name.Bytes()
    nameSection := &ElfSection{
        Name: nameSectionName,
        Type: goelf.SHT_STRTAB,
        Flags: 0,
        Addr: 0,
        Offset: 0,
        Size: uint64(len(nameData)),
        Link: 0,
        Info: 0,
        Addralign: 1,
        Entsize: 0,
        FileSize: uint64(len(nameData)),
        Data: func() ([]byte, error){
            return nameData, nil
        },
    }

    return symbolSection, nameSection, nil
}

func (table *SymbolTable) GetSymbol(index int) *ElfSymbolName {
    if index < 0 || index >= len(table.Symbols) {
        return nil
    }

    return &table.Symbols[index]
}

func (table *SymbolTable) FindSymbol(name string) *ElfSymbolName {
    for _, symbol := range table.Symbols {
        if symbol.Name == name {
            return &symbol
        }
    }

    return nil
}

func loadSymbolStringTable(input *goelf.File) ([]byte, error) {
    nameSection, err := findNameSection(convertElfFile(input))
    if err != nil {
        fmt.Printf("Warning: could not find a name section\n")
        nameSection = -1
    }

    for i, section := range input.Sections {
        switch section.Type {
            case goelf.SHT_STRTAB:
                if i != nameSection {
                    data, err := section.Data()
                    if err != nil {
                        return nil, err
                    }

                    return data, nil
                }
        }
    }

    return nil, fmt.Errorf("Could not find a string table")
}

func getSymbolName(index uint32, data []byte) string {
    if index >= uint32(len(data)) {
        return ""
    }

    null := bytes.Index(data[index:], []byte{0})
    if null == -1 {
        return string(data[index:])
    }
    return string(data[index:index+uint32(null)])
}

func loadSymbolTable(input *goelf.File) (SymbolTable, error) {
    symbolNameData, err := loadSymbolStringTable(input)
    if err != nil {
        return SymbolTable{}, err
    }

    var symbolTable SymbolTable

    for _, section := range input.Sections {
        switch section.Type {
            case goelf.SHT_SYMTAB:
                    data, err := section.Data()
                    if err != nil {
                        return SymbolTable{}, err
                    }

                    symbols := parseSymbols(data, endianness(input))

                    for _, symbol := range symbols {
                        symbolTable.AddSymbol(symbol, getSymbolName(symbol.NameIndex, symbolNameData))
                    }
        }
    }

    return symbolTable, nil
}

const X86_64_NOP = 0x90

// ExecutableOptions controls dynamic executable linking. LibraryPaths supplies
// the original path for shared objects that do not declare a DT_SONAME.
// PIE requests a dynamically loaded position-independent x86-64 executable.
// StripDebug omits DWARF, which is otherwise preserved for x86-64 executables.
// ExportDynamic adds visible global and weak definitions to the dynamic symbol table.
// AsNeeded keeps a shared input only if it satisfies a preceding unresolved
// strong reference from a regular object.
// RPaths are joined with colons and emitted as DT_RUNPATH, or as DT_RPATH
// when DisableNewDTags is set. NoRELRO disables read-only-after-relocation
// protection for dynamically loaded executables. BuildID asks LinkExecutable
// to include a GNU build ID note when writing the executable.
type ExecutableOptions struct {
    Interpreter     string
    LibraryPaths    map[*goelf.File]string
    PIE             bool
    StripDebug      bool
    ExportDynamic   bool
    AsNeeded        bool
    RPaths          []string
    DisableNewDTags bool
    NoRELRO         bool
    BindNow         bool // Request immediate binding in the dynamic flags.
    BuildID         bool
}

func CreateExecutable(inputs []*goelf.File) (*ElfFile, error) {
    return CreateExecutableWithOptions(inputs, ExecutableOptions{})
}

func CreateExecutableWithOptions(inputs []*goelf.File, options ExecutableOptions) (*ElfFile, error) {
    if !options.AsNeeded {
        return createExecutableWithSymbols(inputs, options, nil)
    }
    references := newInputReferences()
    tables := make(map[*goelf.File][]goelf.Symbol)
    var selected []*goelf.File
    for _, input := range inputs {
        var symbols []goelf.Symbol
        var err error
        switch input.Type {
        case goelf.ET_DYN:
            symbols, err = input.DynamicSymbols()
            if err == nil && !references.addLibrary(symbols, true) {
                continue
            }
        case goelf.ET_REL:
            symbols, err = objectSymbols(input)
            if err == nil {
                references.addObject(input, symbols)
            }
        }
        if err != nil {
            return nil, err
        }
        selected = append(selected, input)
        tables[input] = symbols
    }
    return createExecutableWithSymbols(selected, options, tables)
}

// symbolTables optionally supplies tables already decoded during input selection.
func createExecutableWithSymbols(inputs []*goelf.File, options ExecutableOptions, symbolTables map[*goelf.File][]goelf.Symbol) (*ElfFile, error) {
    if len(inputs) == 0 {
        return nil, fmt.Errorf("need at least one elf file to link")
    }
    first := inputs[0]
    if options.PIE && (first.Machine != goelf.EM_X86_64 || first.Class != goelf.ELFCLASS64 || first.Data != goelf.ELFDATA2LSB) {
        return nil, fmt.Errorf("PIE is currently supported only for little-endian x86-64 ELF inputs")
    }
    dynamic := options.PIE || options.ExportDynamic || len(options.RPaths) != 0
    for _, input := range inputs {
        dynamic = dynamic || input.Type == goelf.ET_DYN
    }
    if dynamic || first.Machine == goelf.EM_ARM || first.Machine == goelf.EM_386 || first.Class == goelf.ELFCLASS64 && (first.Machine == goelf.EM_X86_64 || first.Machine == goelf.EM_AARCH64) && first.Data == goelf.ELFDATA2LSB {
        return createELFExecutable(inputs, options, dynamic, symbolTables)
    }
    return createStaticExecutable(inputs)
}

func createStaticExecutable(inputs []*goelf.File) (*ElfFile, error) {
    if len(inputs) == 0 {
        return nil, fmt.Errorf("need at least one elf file to link")
    }

    var output ElfFile

    input1 := inputs[0]

    output.Class = input1.Class
    output.Data = input1.Data
    output.Version = input1.Version
    output.OSABI = input1.OSABI
    output.ABIVersion = input1.ABIVersion
    output.ByteOrder = input1.ByteOrder
    output.Type = goelf.ET_EXEC
    output.Machine = input1.Machine

    endian := endianness(input1)

    /* TODO: gnu ld chooses this address for the base of the .text section but it
     * is not yet clear why
     */
    baseAddress := uint64(0x400000)
    /* find the _start symbol in the .text section */
    // start := uint64(0x1001)
    // output.Entry = baseAddress + start

    /*
    nameSection, err := findNameSection(convertElfFile(input))
    if err != nil {
        fmt.Printf("Warning: could not find a name section\n")
        nameSection = -1
    }
    */

    offsetStart := uint64(0)
    // textAddress := uint64(0)

    /* each elf file contains a symbol table and may have a relation table (.rela.text)
     * The .rela.text contains relocation entries that specify how statically linked symbols
     * should be updated in other elf files. For example, x.s contains
     *   extern foobar
     *   _start
     *     call foobar
     *
     * In x.s the symbol 'foobar' is not defined. To produce an executable some other .o elf file
     * must contain a definition for 'foobar'. In x.o's symbol table will be an undefined entry
     * for 'foobar':
     *
     *  3: 0000000000000000     0 NOTYPE  GLOBAL DEFAULT  UND foobar
     *
     * The actual assembly code for 'call foobar' will translate the address to jump to as all 0's.
     * These 0's must be filled in by the linker based on the relocation type in the .rela.text
     * relocation section.
     *
     *  5:	e8 00 00 00 00       	callq  a <_start+0xa>
     *
     * The .rela.text section will contain a relocation for 'foobar'
     *
     *    Offset          Info           Type           Sym. Value    Sym. Name + Addend
     * 000000000006  000300000002 R_X86_64_PC32     0000000000000000 foobar - 4
     *
     * Which means that 6 bytes (offset) after the start of x.o's .text section, the symbol at index 3 should
     * be updated given the semantics of R_X86_64_PC32 (type=2). The index and type are derived from the 'info' field.
     *
     * The final linked code should look like
     *
     *  0000000000401000 <_start>:
     *   401000:  b8 04 00 00 00          mov    $0x4,%eax
     *   401005:  e8 06 00 00 00          callq  401010 <foobar>
     *   40100a:  66 0f 1f 44 00 00       nopw   0x0(%rax,%rax,1)
     *
     *  0000000000401010 <foobar>:
     *   401010:  bb 04 00 00 00          mov    $0x4,%ebx
     *   401015:  b8 01 00 00 00          mov    $0x1,%eax
     *   40101a:  cd 80                   int    $0x80
     *   40101c:  c3                      retq
     *
     * Where the call to foobar uses a value of '6' because it is 6 bytes after the call instruction.
     */

    var outputSymbolTable SymbolTable

    var textSection ElfSection
    textSection.Data = wrapData([]byte{})
    textSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
    textSection.Name = ".text"
    textSection.Type = goelf.SHT_PROGBITS
    textSection.Addralign = 16

    offsetStart += 0x1000
    textSectionStart := baseAddress + 0x1000

    textSection.Addr = baseAddress + offsetStart
    textSection.Offset = offsetStart

    nullSection := ElfSection{
        Name: "",
        Addr: 0,
        Flags: 0,
        Offset: 0,
        Addralign: 0,
    }

    output.Sections = append(output.Sections, &nullSection)

    var allRelocations []ElfRelocation

    for _, input := range inputs {
        textSectionAddress := textSectionStart
        symbolTable, err := loadSymbolTable(input)
        if err != nil {
            return nil, err
        }

        currentTextAddress := uint64(0)
        currentTextOffset := uint64(0)
        for _, section := range input.Sections {
            if section.Addralign != 1 {
                offsetStart = align(offsetStart, section.Addralign)
            }
            switch section.Type {
            case goelf.SHT_NULL:
                /*
                newSection := convertElfSection(section)
                newSection.Name = ""
                newSection.Addr = 0
                newSection.Flags = 0
                newSection.Offset = offsetStart
                newSection.Addralign = 0
                offsetStart += 0x1000 // FIXME: are null sections always 4k?
                textSectionStart += 0x1000
                output.Sections = append(output.Sections, newSection)
                */
            case goelf.SHT_PROGBITS:
                newSection := convertElfSection(section)
                data, err := newSection.Data()
                if err != nil {
                    return nil, err
                }
                currentTextAddress = textSectionAddress
                length := textSection.Length()
                if length % 16 != 0 {
                    newLength := length + 16 - (length % 16)
                    fmt.Printf("Write an extra %d bytes into the text section\n", newLength - length)
                    // textSection.Write(make([]byte, newLength - length))
                    textSection.Write(bytes.Repeat([]byte{X86_64_NOP}, int(newLength - length)))
                }
                textSectionAddress = textSectionStart + textSection.Length()
                currentTextOffset = textSection.Length()
                textSection.Write(data)
                /*
                newSection.Addr = baseAddress + offsetStart
                newSection.Offset = offsetStart
                textAddress = baseAddress + offsetStart
                newSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
                // output.Sections = append(output.Sections, newSection)
                offsetStart += newSection.Size
                */
            /* relocation section */
            case goelf.SHT_RELA:
                relocations, err := readRelocations(convertElfSection(section), endian)
                if err != nil {
                    return nil, err
                }
                _ = relocations
                for _, relocation := range relocations {
                    fmt.Printf("Relocation. Type: %x Symbol %x Offset %x Addend %x\n", relocation.Elf64.Info & 0xffffffff, (relocation.Elf64.Info >> 32) & 0xffffffff, relocation.Elf64.Off, relocation.Elf64.Addend)

                    relocation.TextOffset = currentTextOffset
                    relocation.TextAddress = currentTextAddress
                    relocation.SymbolName = symbolTable.GetSymbol(int(relocation.Elf64.Info >> 32)).Name

                    allRelocations = append(allRelocations, relocation)
                }
            case goelf.SHT_SYMTAB:
                break
            case goelf.SHT_STRTAB:
                break
            }
        }

        for _, symbol := range symbolTable.Symbols {
            bind := goelf.ST_BIND(symbol.Symbol.Type)
            type_ := goelf.ST_TYPE(symbol.Symbol.Type)

            /* FIXME: these conditions are just hacked in to make some of the test cases work,
             * but there is probably a more general solution that works properly for all symbols.
             */
            if type_ == goelf.STT_NOTYPE && bind == goelf.STB_GLOBAL {
                symbol.Symbol.Value += textSectionAddress
            }

            if type_ == goelf.STT_NOTYPE && bind == goelf.STB_LOCAL && goelf.SectionIndex(symbol.Symbol.SectionIndex) != goelf.SHN_UNDEF {
                symbol.Symbol.Value += textSectionAddress
            }

            if type_ == goelf.STT_SECTION && bind == goelf.STB_LOCAL {
                symbol.Symbol.Value += textSectionAddress
            }

            if bind != goelf.STB_GLOBAL || goelf.SectionIndex(symbol.Symbol.SectionIndex) != goelf.SHN_UNDEF {
                outputSymbolTable.AddSymbol(symbol.Symbol, symbol.Name)
            }
        }
    }

    /*
     * S: The value of the symbol whose index resides in the relocation entry.
     * A: The addend used to compute the value of the relocatable field.
     * P: The section offset or address of the storage unit being relocated
     */
    for _, relocation := range allRelocations {
        switch goelf.R_X86_64(relocation.Type()) {
            case goelf.R_X86_64_PC32: {
                /* S + A - P */

                symbol := outputSymbolTable.FindSymbol(relocation.SymbolName)
                if symbol == nil {
                    fmt.Printf("Could not find symbol for relocation '%v'\n", relocation.SymbolName)
                } else {
                    value := int64(symbol.Symbol.Value) + relocation.Elf64.Addend - int64(relocation.TextAddress + relocation.Elf64.Off)
                    fmt.Printf("Apply x86-64 pc32 relocation to S:0x%x A:%v P:0x%x 0x%x\n", symbol.Symbol.Value, relocation.Elf64.Addend, relocation.TextAddress + relocation.Elf64.Off, value)
                    fmt.Printf("  write at %v value=0x%x\n", relocation.TextOffset + relocation.Elf64.Off, value)
                    textSection.WriteInt32(int(relocation.TextOffset + relocation.Elf64.Off), int32(value), endian)
                }
            }
            default: {
                fmt.Printf("Unknown relocation type: 0x%x\n", relocation.Type())
            }
        }
    }

    output.Sections = append(output.Sections, &textSection)

    textSection.Size = textSection.Length()
    offsetStart += textSection.Size

    outputSymbolTable.AddSymbol(&ElfSymbol{
        NameIndex: 0,
        Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
        Visibility: uint8(goelf.STV_DEFAULT),
        SectionIndex: 1, // FIXME: get this from the other symbols, it probably points at the .text section
        Value: textSectionStart + 0x1000,
        Size: 0,
    }, "__bss_start")

    outputSymbolTable.AddSymbol(&ElfSymbol{
        NameIndex: 0,
        Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
        Visibility: uint8(goelf.STV_DEFAULT),
        SectionIndex: 1, // FIXME: get this from the other symbols, it probably points at the .text section
        Value: textSectionStart + 0x1000,
        Size: 0,
    }, "_edata")

    outputSymbolTable.AddSymbol(&ElfSymbol{
        NameIndex: 0,
        Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
        Visibility: uint8(goelf.STV_DEFAULT),
        SectionIndex: 1, // FIXME: get this from the other symbols, it probably points at the .text section
        Value: textSectionStart + 0x1000,
        Size: 0,
    }, "_end")

    start := outputSymbolTable.FindSymbol("_start")
    if start == nil {
        return nil, fmt.Errorf("missing entry point _start")
    }
    output.Entry = start.Symbol.Value

    symbolSection, symbolNameSection, err := outputSymbolTable.MakeSymbolSections(endian, false)
    if err != nil {
        return nil, err
    }
    offsetStart = align(offsetStart, symbolSection.Addralign)
    symbolSection.Offset = offsetStart
    offsetStart += symbolSection.Size
    output.Sections = append(output.Sections, symbolSection)
    /*
    symbolNameSection, err := symbolTable.MakeSymbolNameSection()
    if err != nil {
        return nil, err
    }
    */
    symbolNameSection.Offset = offsetStart
    offsetStart += symbolSection.Size
    output.Sections = append(output.Sections, symbolNameSection)

    // link the symbol section to the string table section
    symbolSection.Link = uint32(len(output.Sections) - 1)

    /* put the string table section at the end like gnu ld */
    var stringSection ElfSection
    // lastSection := output.Sections[len(output.Sections)-1]
    output.Sections = append(output.Sections, &stringSection)
    stringSection.Type = goelf.SHT_STRTAB
    stringSection.Name = ".shstrtab"
    stringSection.Addr = 0
    stringSection.Addralign = 1
    stringSection.Link = 0
    stringSection.Offset = offsetStart
    stringSection.Entsize = 0

    var stringData bytes.Buffer

    /* Fill name section with the names of all other sections */
    for _, section := range output.Sections {
        stringData.Write([]byte(section.Name))
        stringData.WriteByte(0)
    }

    stringSection.Data = wrapData(stringData.Bytes())

    stringSection.Size = uint64(stringData.Len())

    /* FIXME: does this only exist if there is a null section? */
    nullProgramLoad := ElfProg{
        Type: goelf.PT_LOAD,
        Flags: goelf.PF_R,
        Off: 0,
        Vaddr: baseAddress,
        Paddr: baseAddress,
        Filesz: 0xb0, // FIXME: how does this get computed?
        Memsz: 0xb0,
        Align: 0x1000,
    }

    output.Progs = append(output.Progs, &nullProgramLoad)

    for _, codeSection := range output.Sections {
        if codeSection.Type == goelf.SHT_PROGBITS {
            codeProgramLoad := ElfProg{
                Type: goelf.PT_LOAD,
                Flags: goelf.PF_R | goelf.PF_X,
                Off: codeSection.Offset,
                Vaddr: baseAddress + codeSection.Offset,
                Paddr: baseAddress + codeSection.Offset,
                Filesz: codeSection.Size,
                Memsz: codeSection.Size,
                Align: 0x1000,
            }
            output.Progs = append(output.Progs, &codeProgramLoad)
        }
    }


    return &output, nil
}

func CreateSharedLibrary(inputs []*goelf.File) (*ElfFile, error) {
    if len(inputs) == 0 {
        return nil, fmt.Errorf("need at least one elf file to link")
    }
    for _, input := range inputs {
        if input.Type != goelf.ET_REL || input.Class != goelf.ELFCLASS64 || input.Machine != goelf.EM_X86_64 || input.Data != goelf.ELFDATA2LSB {
            return nil, fmt.Errorf("shared library creation requires little-endian x86-64 ELF objects")
        }
    }

    var output ElfFile

    input1 := inputs[0]

    output.Class = input1.Class
    output.Data = input1.Data
    output.Version = input1.Version
    output.OSABI = input1.OSABI
    output.ABIVersion = input1.ABIVersion
    output.ByteOrder = input1.ByteOrder
    output.Type = goelf.ET_DYN
    output.Machine = input1.Machine

    endian := endianness(input1)

    /* TODO: gnu ld chooses this address for the base of the .text section but it
     * is not yet clear why
     */
    // baseAddress := uint64(0x400000)
    baseAddress := uint64(0)
    /* find the _start symbol in the .text section */
    // start := uint64(0x1001)
    // output.Entry = baseAddress + start

    /*
    nameSection, err := findNameSection(convertElfFile(input))
    if err != nil {
        fmt.Printf("Warning: could not find a name section\n")
        nameSection = -1
    }
    */

    offsetStart := uint64(0)
    // textAddress := uint64(0)

    /* each elf file contains a symbol table and may have a relation table (.rela.text)
     * The .rela.text contains relocation entries that specify how statically linked symbols
     * should be updated in other elf files. For example, x.s contains
     *   extern foobar
     *   _start
     *     call foobar
     *
     * In x.s the symbol 'foobar' is not defined. To produce an executable some other .o elf file
     * must contain a definition for 'foobar'. In x.o's symbol table will be an undefined entry
     * for 'foobar':
     *
     *  3: 0000000000000000     0 NOTYPE  GLOBAL DEFAULT  UND foobar
     *
     * The actual assembly code for 'call foobar' will translate the address to jump to as all 0's.
     * These 0's must be filled in by the linker based on the relocation type in the .rela.text
     * relocation section.
     *
     *  5:	e8 00 00 00 00       	callq  a <_start+0xa>
     *
     * The .rela.text section will contain a relocation for 'foobar'
     *
     *    Offset          Info           Type           Sym. Value    Sym. Name + Addend
     * 000000000006  000300000002 R_X86_64_PC32     0000000000000000 foobar - 4
     *
     * Which means that 6 bytes (offset) after the start of x.o's .text section, the symbol at index 3 should
     * be updated given the semantics of R_X86_64_PC32 (type=2). The index and type are derived from the 'info' field.
     *
     * The final linked code should look like
     *
     *  0000000000401000 <_start>:
     *   401000:  b8 04 00 00 00          mov    $0x4,%eax
     *   401005:  e8 06 00 00 00          callq  401010 <foobar>
     *   40100a:  66 0f 1f 44 00 00       nopw   0x0(%rax,%rax,1)
     *
     *  0000000000401010 <foobar>:
     *   401010:  bb 04 00 00 00          mov    $0x4,%ebx
     *   401015:  b8 01 00 00 00          mov    $0x1,%eax
     *   40101a:  cd 80                   int    $0x80
     *   40101c:  c3                      retq
     *
     * Where the call to foobar uses a value of '6' because it is 6 bytes after the call instruction.
     */

    var outputDynamicSymbolTable SymbolTable
    // ELF reserves dynamic symbol index zero as STN_UNDEF.
    outputDynamicSymbolTable.AddSymbol(&ElfSymbol{}, "")

    var outputSymbolTable SymbolTable

    var textSection ElfSection
    textSection.Data = wrapData([]byte{})
    textSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
    textSection.Name = ".text"
    textSection.Type = goelf.SHT_PROGBITS
    textSection.Addralign = 16

    offsetStart += 0x1000
    textSectionStart := baseAddress + 0x1000

    textSection.Addr = baseAddress + offsetStart
    textSection.Offset = offsetStart

    nullSection := ElfSection{
        Name: "",
        Addr: 0,
        Flags: 0,
        Offset: 0,
        Addralign: 0,
    }

    output.Sections = append(output.Sections, &nullSection)

    var allRelocations []ElfRelocation

    for _, input := range inputs {
        textSectionAddress := textSectionStart
        symbolTable, err := loadSymbolTable(input)
        if err != nil {
            return nil, err
        }

        currentTextAddress := uint64(0)
        currentTextOffset := uint64(0)
        for _, section := range input.Sections {
            if section.Addralign != 1 {
                offsetStart = align(offsetStart, section.Addralign)
            }
            switch section.Type {
            case goelf.SHT_NULL:
                /*
                newSection := convertElfSection(section)
                newSection.Name = ""
                newSection.Addr = 0
                newSection.Flags = 0
                newSection.Offset = offsetStart
                newSection.Addralign = 0
                offsetStart += 0x1000 // FIXME: are null sections always 4k?
                textSectionStart += 0x1000
                output.Sections = append(output.Sections, newSection)
                */
            case goelf.SHT_PROGBITS:
                newSection := convertElfSection(section)
                data, err := newSection.Data()
                if err != nil {
                    return nil, err
                }
                currentTextAddress = textSectionAddress
                length := textSection.Length()
                if length % 16 != 0 {
                    newLength := length + 16 - (length % 16)
                    fmt.Printf("Write an extra %d bytes into the text section\n", newLength - length)
                    // textSection.Write(make([]byte, newLength - length))
                    textSection.Write(bytes.Repeat([]byte{X86_64_NOP}, int(newLength - length)))
                }
                textSectionAddress = textSectionStart + textSection.Length()
                currentTextOffset = textSection.Length()
                textSection.Write(data)
                /*
                newSection.Addr = baseAddress + offsetStart
                newSection.Offset = offsetStart
                textAddress = baseAddress + offsetStart
                newSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
                // output.Sections = append(output.Sections, newSection)
                offsetStart += newSection.Size
                */
            /* relocation section */
            case goelf.SHT_RELA:
                relocations, err := readRelocations(convertElfSection(section), endian)
                if err != nil {
                    return nil, err
                }
                _ = relocations
                for _, relocation := range relocations {
                    fmt.Printf("Relocation. Type: %x Symbol %x Offset %x Addend %x\n", relocation.Elf64.Info & 0xffffffff, (relocation.Elf64.Info >> 32) & 0xffffffff, relocation.Elf64.Off, relocation.Elf64.Addend)

                    relocation.TextOffset = currentTextOffset
                    relocation.TextAddress = currentTextAddress
                    relocation.SymbolName = symbolTable.GetSymbol(int(relocation.Elf64.Info >> 32)).Name

                    allRelocations = append(allRelocations, relocation)
                }
            case goelf.SHT_SYMTAB:
                break
            case goelf.SHT_STRTAB:
                break
            }
        }

        for _, symbol := range symbolTable.Symbols {
            bind := goelf.ST_BIND(symbol.Symbol.Type)
            type_ := goelf.ST_TYPE(symbol.Symbol.Type)

            /* FIXME: these conditions are just hacked in to make some of the test cases work,
             * but there is probably a more general solution that works properly for all symbols.
             */
            if type_ == goelf.STT_NOTYPE && bind == goelf.STB_GLOBAL {
                symbol.Symbol.Value += textSectionAddress
            }

            if type_ == goelf.STT_NOTYPE && bind == goelf.STB_LOCAL && goelf.SectionIndex(symbol.Symbol.SectionIndex) != goelf.SHN_UNDEF {
                symbol.Symbol.Value += textSectionAddress
            }

            if type_ == goelf.STT_SECTION && bind == goelf.STB_LOCAL {
                symbol.Symbol.Value += textSectionAddress
            }

            if bind == goelf.STB_GLOBAL && type_ == goelf.STT_NOTYPE && goelf.SectionIndex(symbol.Symbol.SectionIndex) != goelf.SHN_UNDEF {
                exported := *symbol.Symbol
                exported.SectionIndex = 3 // .text follows .dynsym and .dynstr
                outputDynamicSymbolTable.AddSymbol(&exported, symbol.Name)
            }

            if bind != goelf.STB_GLOBAL || goelf.SectionIndex(symbol.Symbol.SectionIndex) != goelf.SHN_UNDEF {
                outputSymbolTable.AddSymbol(symbol.Symbol, symbol.Name)
            }
        }
    }

    /*
     * S: The value of the symbol whose index resides in the relocation entry.
     * A: The addend used to compute the value of the relocatable field.
     * P: The section offset or address of the storage unit being relocated
     */
    for _, relocation := range allRelocations {
        switch goelf.R_X86_64(relocation.Type()) {
            case goelf.R_X86_64_PC32: {
                /* S + A - P */

                symbol := outputSymbolTable.FindSymbol(relocation.SymbolName)
                if symbol == nil {
                    fmt.Printf("Could not find symbol for relocation '%v'\n", relocation.SymbolName)
                } else {
                    value := int64(symbol.Symbol.Value) + relocation.Elf64.Addend - int64(relocation.TextAddress + relocation.Elf64.Off)
                    fmt.Printf("Apply x86-64 pc32 relocation to S:0x%x A:%v P:0x%x 0x%x\n", symbol.Symbol.Value, relocation.Elf64.Addend, relocation.TextAddress + relocation.Elf64.Off, value)
                    fmt.Printf("  write at %v value=0x%x\n", relocation.TextOffset + relocation.Elf64.Off, value)
                    textSection.WriteInt32(int(relocation.TextOffset + relocation.Elf64.Off), int32(value), endian)
                }
            }
            default: {
                fmt.Printf("Unknown relocation type: 0x%x\n", relocation.Type())
            }
        }
    }

    const programCount = 5 // three LOADs, DYNAMIC, and GNU_STACK
    preTextOffset := uint64(64 + 56*programCount)

    dynamicSymbolSection, dynamicNameSection, err := outputDynamicSymbolTable.MakeSymbolSections(endian, true)
    if err != nil {
        return nil, err
    }

    preTextOffset = align(preTextOffset, dynamicSymbolSection.Addralign)
    dynamicSymbolSection.Offset = preTextOffset
    dynamicSymbolSection.Addr = preTextOffset
    dynamicSymbolSection.Flags = goelf.SHF_ALLOC
    preTextOffset += dynamicSymbolSection.Size
    output.Sections = append(output.Sections, dynamicSymbolSection)
    dynamicSymbolSection.Link = uint32(len(output.Sections))

    preTextOffset = align(preTextOffset, dynamicNameSection.Addralign)
    dynamicNameSection.Offset = preTextOffset
    dynamicNameSection.Addr = preTextOffset
    dynamicNameSection.Flags = goelf.SHF_ALLOC
    output.Sections = append(output.Sections, dynamicNameSection, &textSection)

    textSection.Size = textSection.Length()
    hash, dynamic, err := sharedMetadata(endian, dynamicSymbolSection, dynamicNameSection, &textSection)
    if err != nil {
        return nil, err
    }
    output.Sections = append(output.Sections, hash, dynamic)
    offsetStart = dynamic.Offset + dynamic.Size

    symbolSection, symbolNameSection, err := outputSymbolTable.MakeSymbolSections(endian, false)
    if err != nil {
        return nil, err
    }
    offsetStart = align(offsetStart, symbolSection.Addralign)
    symbolSection.Offset = offsetStart
    offsetStart += symbolSection.Size
    output.Sections = append(output.Sections, symbolSection)
    /*
    symbolNameSection, err := symbolTable.MakeSymbolNameSection()
    if err != nil {
        return nil, err
    }
    */
    symbolNameSection.Offset = offsetStart
    offsetStart += symbolSection.Size
    output.Sections = append(output.Sections, symbolNameSection)

    // link the symbol section to the string table section
    symbolSection.Link = uint32(len(output.Sections) - 1)

    /* put the string table section at the end like gnu ld */
    var stringSection ElfSection
    // lastSection := output.Sections[len(output.Sections)-1]
    output.Sections = append(output.Sections, &stringSection)
    stringSection.Type = goelf.SHT_STRTAB
    stringSection.Name = ".shstrtab"
    stringSection.Addr = 0
    stringSection.Addralign = 1
    stringSection.Link = 0
    stringSection.Offset = offsetStart
    stringSection.Entsize = 0

    var stringData bytes.Buffer

    /* Fill name section with the names of all other sections */
    for _, section := range output.Sections {
        stringData.Write([]byte(section.Name))
        stringData.WriteByte(0)
    }

    stringSection.Data = wrapData(stringData.Bytes())

    stringSection.Size = uint64(stringData.Len())

    /* FIXME: does this only exist if there is a null section? */
    nullProgramLoad := ElfProg{
        Type: goelf.PT_LOAD,
        Flags: goelf.PF_R,
        Off: 0,
        Vaddr: baseAddress,
        Paddr: baseAddress,
        Filesz: 0xb0, // FIXME: how does this get computed?
        Memsz: 0xb0,
        Align: 0x1000,
    }

    output.Progs = append(output.Progs, &nullProgramLoad)

    for _, codeSection := range output.Sections {
        if codeSection.Type == goelf.SHT_PROGBITS {
            codeProgramLoad := ElfProg{
                Type: goelf.PT_LOAD,
                Flags: goelf.PF_R | goelf.PF_X,
                Off: codeSection.Offset,
                Vaddr: baseAddress + codeSection.Offset,
                Paddr: baseAddress + codeSection.Offset,
                Filesz: codeSection.Size,
                Memsz: codeSection.Size,
                Align: 0x1000,
            }
            output.Progs = append(output.Progs, &codeProgramLoad)
        }
    }


    output.Progs[0].Filesz = hash.Offset + hash.Size
    output.Progs[0].Memsz = output.Progs[0].Filesz
    output.Progs = append(output.Progs, sharedDynamicPrograms(dynamic)...)
    return &output, nil

}
