package elf

import (
    goelf "debug/elf"
    "bytes"
    "io"
    "fmt"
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
    start := uint64(0x1001)
    output.Entry = baseAddress + start

    nameSection, err := findNameSection(convertElfFile(input))
    if err != nil {
        fmt.Printf("Warning: could not find a name section\n")
        nameSection = -1
    }
    
    // startingOffset := 0

    offsetStart := uint64(0)

    for i, section := range input.Sections {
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
                newSection.Flags = goelf.SHF_EXECINSTR | goelf.SHF_ALLOC
                output.Sections = append(output.Sections, newSection)
                offsetStart += newSection.Size
            case goelf.SHT_SYMTAB:
                newSection := convertElfSection(section)
                newSection.Offset = offsetStart
                output.Sections = append(output.Sections, newSection)
                newSection.Link = uint32(len(output.Sections))
                offsetStart += newSection.Size
            case goelf.SHT_STRTAB:
                if i != nameSection {
                    newSection := convertElfSection(section)
                    newSection.Offset = offsetStart
                    output.Sections = append(output.Sections, newSection)
                    offsetStart += newSection.Size
                }
        }
    }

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

    stringSection.Data = func () ([]byte, error) {
        return stringData.Bytes(), nil
    }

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
