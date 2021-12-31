package elf

import (
    goelf "debug/elf"
    "encoding/binary"
    "bytes"
)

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

/* 0x18 bytes worth of data */
type ElfSymbol struct {
    NameIndex uint32
    Type uint8
    Visibility uint8
    SectionIndex uint16
    Value uint64
    Size uint64
}

/* read symbols out of the given bytes */
func parseSymbols(data []byte, endian binary.ByteOrder) []ElfSymbol {
    var out []ElfSymbol
    reader := bytes.NewReader(data)
    for {
        var symbol ElfSymbol
        err := binary.Read(reader, endian, &symbol)
        if err != nil {
            break
        }

        out = append(out, symbol)
    }

    return out
}

func writeSymbols(symbols []ElfSymbol, endian binary.ByteOrder) ([]byte, error) {
    var out bytes.Buffer

    for _, symbol := range symbols {
        err := binary.Write(&out, endian, &symbol)
        if err != nil {
            return nil, err
        }
    }

    return out.Bytes(), nil
}
