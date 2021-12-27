package elf

import (
    goelf "debug/elf"
    "bytes"
    "io"
    _ "fmt"
)

type MemorySection struct {
    goelf.Section
    data *bytes.Buffer
}

func (section *MemorySection) Open() io.ReadSeeker {
    return bytes.NewReader(section.data.Bytes())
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

    /* TODO: gnu ld chooses this address for the base of the .text section but it
     * is not yet clear why
     */
    baseAddress := uint64(0x400000)
    /* find the _start symbol in the .text section */
    start := uint64(0)
    output.Entry = baseAddress + start
    
    // startingOffset := 0
    
    for _, section := range input.Sections {
        switch section.Type {
            case goelf.SHT_NULL:
                newSection := convertElfSection(section)
                newSection.Name = ""
                newSection.Addr = 0
                newSection.Flags = 0
                newSection.Offset = 0
                newSection.Addralign = 0
                output.Sections = append(output.Sections, newSection)
            case goelf.SHT_PROGBITS:
                newSection := convertElfSection(section)
                newSection.Name = section.Name
                newSection.Addr = baseAddress + 0x1000
                newSection.Offset = 0x1000
                newSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
                output.Sections = append(output.Sections, newSection)
        }
    }

    var stringSection ElfSection
    stringSection.Type = goelf.SHT_STRTAB
    stringSection.Name = ".shstrtab"
    lastSection := output.Sections[len(output.Sections)-1]
    stringSection.Addr = lastSection.Offset + lastSection.Size
    stringSection.Addralign = 1
    stringSection.Link = 0
    stringSection.Entsize = 0

    var stringData bytes.Buffer
    stringSection.Data = func () ([]byte, error) {
        return stringData.Bytes(), nil
    }

    stringSection.Size = uint64(stringData.Len())

    output.Sections = append(output.Sections, &stringSection)

    return &output, nil
}
