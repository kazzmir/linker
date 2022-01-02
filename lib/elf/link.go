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

type ElfSymbolName struct {
    Symbol *ElfSymbol
    Name string
}

type SymbolTable struct {
    Symbols []ElfSymbolName
}

func (table *SymbolTable) AddSymbol(symbol *ElfSymbol, name string){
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
func (table *SymbolTable) MakeSymbolSections(endian binary.ByteOrder) (*ElfSection, *ElfSection, error) {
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

    symbolSection := &ElfSection{
        Name: ".symtab",
        Type: goelf.SHT_SYMTAB,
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

    nameData := name.Bytes()
    nameSection := &ElfSection{
        Name: ".strtab",
        Type: goelf.SHT_STRTAB,
        Flags: 0,
        Addr: 0,
        Offset: 0,
        Size: uint64(len(nameData)-1),
        Link: 0,
        Info: 0,
        Addralign: 1,
        Entsize: 0,
        FileSize: uint64(len(nameData)-1),
        Data: func() ([]byte, error){
            return nameData[:len(nameData)-1], nil
        },
    }

    return symbolSection, nameSection, nil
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

func CreateExecutable(input *goelf.File) (*ElfFile, error) {
    var output ElfFile

    output.Class = input.Class
    output.Data = input.Data
    output.Version = input.Version
    output.OSABI = input.OSABI
    output.ABIVersion = input.ABIVersion
    output.ByteOrder = input.ByteOrder
    output.Type = goelf.ET_EXEC
    output.Machine = input.Machine

    endian := endianness(input)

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

    symbolTable, err := loadSymbolTable(input)
    if err != nil {
        return nil, err
    }
    
    // startingOffset := 0

    offsetStart := uint64(0)

    /* parse out symbol names from the .strtab */
    /*
    var symbolNames []string
    for i, section := range input.Sections {
        switch section.Type {
            case goelf.SHT_STRTAB:
                if i != nameSection {
                    data, err := section.Data()
                    if err != nil {
                        return nil, err
                    }

                    symbolNames = readNamesFromStringTable(data)
                }
        }
    }
    */

    textAddress := uint64(0)
    for _, section := range input.Sections {
        if section.Addralign != 1 {
            offsetStart = align(offsetStart, section.Addralign)
        }
        switch section.Type {
            case goelf.SHT_NULL:
                newSection := convertElfSection(section)
                newSection.Name = ""
                newSection.Addr = 0
                newSection.Flags = 0
                newSection.Offset = offsetStart
                newSection.Addralign = 0
                offsetStart += 0x1000 // FIXME: are null sections always 4k?
                output.Sections = append(output.Sections, newSection)
            case goelf.SHT_PROGBITS:
                newSection := convertElfSection(section)
                newSection.Addr = baseAddress + offsetStart
                newSection.Offset = offsetStart
                textAddress = baseAddress + offsetStart
                newSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
                output.Sections = append(output.Sections, newSection)
                offsetStart += newSection.Size
            case goelf.SHT_SYMTAB:
                break
            case goelf.SHT_STRTAB:
                break
        }
    }

    for _, symbol := range symbolTable.Symbols {
        if goelf.ST_TYPE(symbol.Symbol.Type) == goelf.STT_NOTYPE {
            symbol.Symbol.Value += textAddress
        }
    }

    symbolTable.AddSymbol(&ElfSymbol{
        NameIndex: 0,
        Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
        Visibility: uint8(goelf.STV_DEFAULT),
        SectionIndex: 1, // FIXME: get this from the other symbols, it probably points at the .text section
        Value: 0x402000, // FIXME: compute this. maybe its 0x1000 higher than the .text address?
        Size: 0,
    }, "__bss_start")

    symbolTable.AddSymbol(&ElfSymbol{
        NameIndex: 0,
        Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
        Visibility: uint8(goelf.STV_DEFAULT),
        SectionIndex: 1, // FIXME: get this from the other symbols, it probably points at the .text section
        Value: 0x402000, // FIXME: compute this. maybe its 0x1000 higher than the .text address?
        Size: 0,
    }, "_edata")

    symbolTable.AddSymbol(&ElfSymbol{
        NameIndex: 0,
        Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
        Visibility: uint8(goelf.STV_DEFAULT),
        SectionIndex: 1, // FIXME: get this from the other symbols, it probably points at the .text section
        Value: 0x402000, // FIXME: compute this. maybe its 0x1000 higher than the .text address?
        Size: 0,
    }, "_end")

    output.Entry = symbolTable.FindSymbol("_start").Symbol.Value

    symbolSection, symbolNameSection, err := symbolTable.MakeSymbolSections(endian)
    if err != nil {
        return nil, err
    }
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
