package elf

import (
    goelf "debug/elf"
    "encoding/binary"
    "bytes"
    "fmt"
    "io"
)

func symbolType(binding goelf.SymBind, type_ goelf.SymType) uint8 {
    return (uint8(binding) << 4) | uint8(type_)
}

/* Mirrors the structures in 'debug/elf', but the underlying data
 * can be easily changed.
 */

type ElfFile struct {
    ElfFileHeader
    Sections []*ElfSection
    Progs []*ElfProg
}

type ElfFileHeader struct {
    Class      goelf.Class
    Data       goelf.Data
    Version    goelf.Version
    OSABI      goelf.OSABI
    ABIVersion uint8
    ByteOrder  binary.ByteOrder
    Type       goelf.Type
    Machine    goelf.Machine
    Entry      uint64
    Flags      uint32
}

type DataOpener func() ([]byte, error)

type ElfSection struct {
    Name      string
    Type      goelf.SectionType
    Flags     goelf.SectionFlag
    Addr      uint64
    Offset    uint64
    Size      uint64
    Link      uint32
    Info      uint32
    Addralign uint64
    Entsize   uint64
    FileSize  uint64

    /* added in this module */
    Data DataOpener
}

func (section *ElfSection) Length() uint64 {
    data, err := section.Data()
    if err != nil {
        return 0
    }
    return uint64(len(data))
}

func (section *ElfSection) Write(data []byte) uint64 {
    old := section.Data
    section.Data = func() ([]byte, error) {
        oldData, err := old()
        if err != nil {
            return nil, err
        }
        
        buffer := bytes.NewBuffer(oldData)
        buffer.Write(data)

        return buffer.Bytes(), nil
    }

    return uint64(len(data))
}

func (section *ElfSection) WriteInt32(offset int, value int32, endian binary.ByteOrder){
    old := section.Data

    section.Data = func() ([]byte, error) {
        oldData, err := old()
        if err != nil {
            return nil, err
        }

        endian.PutUint32(oldData[offset:offset+4], uint32(value))

        return oldData, nil
    }
}

type ElfProg struct {
    Type   goelf.ProgType
    Flags  goelf.ProgFlag
    Off    uint64
    Vaddr  uint64
    Paddr  uint64
    Filesz uint64
    Memsz  uint64
    Align  uint64
}

/* convert goelf.Section to our ElfSection representation */
func convertElfSection(section *goelf.Section) *ElfSection {
    return &ElfSection{
        Name: section.Name,
        Type: section.Type,
        Flags: section.Flags,
        Addr: section.Addr,
        Offset: section.Offset,
        Size: section.Size,
        Link: section.Link,
        Info: section.Info,
        Addralign: section.Addralign,
        Entsize: section.Entsize,
        FileSize: section.FileSize,
        Data: func () ([]byte, error){
            return section.Data()
        },
    }
}

func convertSections(sections []*goelf.Section) []*ElfSection {
    var out []*ElfSection

    for _, section := range sections {
        out = append(out, convertElfSection(section))
    }

    return out
}

/* convert goelf.Prog to our ElfProg representation */
func convertElfProg(prog *goelf.Prog) *ElfProg {
    return &ElfProg{
        Type: prog.Type,
        Flags: prog.Flags,
        Off: prog.Off,
        Vaddr: prog.Vaddr,
        Paddr: prog.Paddr,
        Filesz: prog.Filesz,
        Memsz: prog.Memsz,
        Align: prog.Align,
    }
}

func convertProgs(programs []*goelf.Prog) []*ElfProg {
    var out []*ElfProg

    for _, program := range programs {
        out = append(out, convertElfProg(program))
    }

    return out
}

/* convert from a goelf.File to our local ElfFile representation */
func convertElfFile(file *goelf.File) *ElfFile {
    return &ElfFile {
        ElfFileHeader: ElfFileHeader{
            Class: file.Class,
            Data: file.Data,
            Version: file.Version,
            OSABI: file.OSABI,
            ABIVersion: file.ABIVersion,
            ByteOrder: file.ByteOrder,
            Type: file.Type,
            Machine: file.Machine,
            Entry: file.Entry, 
        },
        Sections: convertSections(file.Sections),
        Progs: convertProgs(file.Progs),
    }
}

/* 24 (0x18) bytes worth of data */
type ElfSymbol struct {
    NameIndex uint32
    Type uint8
    Visibility uint8
    SectionIndex uint16 // points at the section that contains this symbol
    Value uint64
    Size uint64
}

/* read symbols out of the given bytes */
func parseSymbols(data []byte, endian binary.ByteOrder) []*ElfSymbol {
    var out []*ElfSymbol
    reader := bytes.NewReader(data)
    for {
        var symbol ElfSymbol
        err := binary.Read(reader, endian, &symbol)
        if err != nil {
            break
        }

        out = append(out, &symbol)
    }

    return out
}

/* convert symbols back to a byte stream. this is basically what a .symtab is */
func writeSymbols(symbols []*ElfSymbol, endian binary.ByteOrder, out io.Writer) error {
    for _, symbol := range symbols {
        err := binary.Write(out, endian, symbol)
        if err != nil {
            return err
        }
    }

    return nil
}

func DumpSymbols(file string) error {
    elfFile, err := goelf.Open(file)
    if err != nil {
        return err
    }

    converted := convertElfFile(elfFile)

    for _, section := range converted.Sections {
        switch section.Type {
            case goelf.SHT_SYMTAB:
                data, err := section.Data()
                if err != nil {
                    return err
                }
                symbols := parseSymbols(data, &binary.LittleEndian)
                for _, symbol := range symbols {
                    fmt.Printf("Symbol: %+v\n", *symbol)
                }
        }
    }

    return nil
}

type ElfSymbolName struct {
    Symbol *ElfSymbol
    Name string
}

type ElfRelocation struct {
    Elf64 goelf.Rela64
    TextOffset uint64
    TextAddress uint64
    SymbolName string
}

func (relocation *ElfRelocation) Type() int {
    return int(relocation.Elf64.Info & 0xffffffff)
}

func readRelocations(section *ElfSection, endian binary.ByteOrder) ([]ElfRelocation, error) {
    var out []ElfRelocation
    data, err := section.Data()
    if err != nil {
        return nil, err
    }
    reader := bytes.NewReader(data)
    for {
        var relocation ElfRelocation
        err := binary.Read(reader, endian, &relocation.Elf64)
        if err != nil {
            break
        }

        out = append(out, relocation)
    }

    return out, nil
}
