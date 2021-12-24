package elf

/* https://en.wikipedia.org/wiki/Executable_and_Linkable_Format
 *
 * Writes an ELF struct to a file.
 * Uses ELF definition from debug/elf
 */

import (
    "io"
    "errors"
    "sort"
    "fmt"
    "bytes"
    goelf "debug/elf"
    "encoding/binary"
)

func write16(writer io.Writer, endian binary.ByteOrder, value uint16) error {
    data := make([]byte, 2)
    endian.PutUint16(data, value)
    _, err := writer.Write(data)
    return err
}

func write32(writer io.Writer, endian binary.ByteOrder, value uint32) error {
    data := make([]byte, 4)
    endian.PutUint32(data, value)
    _, err := writer.Write(data)
    return err
}

/* writes either a 32-bit or 64-bit value depending on the class
 * if is64 is true then write a 64-bit value, otherwise write 32-bit
 */
func writePointer(writer io.Writer, endian binary.ByteOrder, is64 bool, value uint64) error {
    var data []byte
    if is64 {
        data = make([]byte, 8)
        endian.PutUint64(data, value)
    } else {
        data = make([]byte, 4)
        endian.PutUint32(data, uint32(value))
    }

    _, err := writer.Write(data)
    return err
}

func is64BitElf(file *goelf.File) bool {
    return file.Class == goelf.ELFCLASS64
}

/* Find the section that contains the names of the other sections.
 * Given section names S1, S2, ... Sn, there is one section that contains
 * the null-terminated strings S1, S2, ... Sn in it. This function searches
 * through all the sections for such strings and returns the section
 * that contians all of S1, S2, ... Sn.
 *
 * This feels kind of hacky, there must be a more straight forward way than just searching.
 */
func findNameSection(file *goelf.File) (int, error) {
    var names []string

    for _, section := range file.Sections {
        names = append(names, section.Name)
    }


    for i, section := range file.Sections {
        /* only consider sections that contain strings in them */
        if section.Type == goelf.SHT_STRTAB {
            data, err := section.Data()
            if err != nil {
                return -1, fmt.Errorf("Error while getting name section: %v", err)
            }

            ok := true

            for _, name := range names {
                if !bytes.Contains(data, []byte(name)) {
                    ok = false
                    break
                }
            }

            if ok {
                return i, nil
            }
        }
    }

    return -1, errors.New("Could not find the name section")
}

/* byte offset immediately after the last section */
func lastSection(file *goelf.File) uint64 {
    var last uint64

    for _, section := range file.Sections {
        end := section.Size + section.Offset + section.Addralign
        if end > last {
            last = end
        }
    }

    return last
}

func writeElfHeader(file *goelf.File, endian binary.ByteOrder, writer io.Writer) error {
    _, err := writer.Write([]byte(goelf.ELFMAG))
    if err != nil {
        return err
    }

    switch file.Class {
        case goelf.ELFCLASSNONE:
            _, err = writer.Write([]byte{0})
            if err != nil {
                return err
            }
        case goelf.ELFCLASS32:
            _, err = writer.Write([]byte{1})
            if err != nil {
                return err
            }
        case goelf.ELFCLASS64:
            _, err = writer.Write([]byte{2})
            if err != nil {
                return err
            }
    }

    switch file.Data {
        case goelf.ELFDATANONE:
            _, err = writer.Write([]byte{0})
            if err != nil {
                return err
            }
        case goelf.ELFDATA2LSB:
            _, err = writer.Write([]byte{1})
            if err != nil {
                return err
            }
        case goelf.ELFDATA2MSB:
            _, err = writer.Write([]byte{2})
            if err != nil {
                return err
            }
    }

    switch file.Version {
        case goelf.EV_NONE:
            _, err = writer.Write([]byte{0})
            if err != nil {
                return err
            }
        case goelf.EV_CURRENT:
            _, err = writer.Write([]byte{1})
            if err != nil {
                return err
            }
    }

    /* being lazy here.. just use the value directly */
    _, err = writer.Write([]byte{byte(file.OSABI)})
    if err != nil {
        return err
    }

    _, err = writer.Write([]byte{byte(file.ABIVersion)})
    if err != nil {
        return err
    }

    /* at 0x9 write 7 bytes of zero */
    _, err = writer.Write(make([]byte, 7))
    if err != nil {
        return err
    }

    err = write16(writer, endian, uint16(file.Type))
    if err != nil {
        return err
    }

    err = write16(writer, endian, uint16(file.Machine))
    if err != nil {
        return err
    }

    /* 1 as a 4 byte value */
    err = write32(writer, endian, 1)
    if err != nil {
        return err
    }

    /* entry point */
    err = writePointer(writer, endian, is64BitElf(file), file.Entry)
    if err != nil {
        return err
    }

    /* FIXME: ugly hack, compute the offset instead */
    var headerStart uint64 = 0x40
    if !is64BitElf(file) {
        headerStart = 0x34
    }


    /* if there are no programs then write offset 0 for the start of the program headers */
    if len(file.Progs) == 0 {
        err = writePointer(writer, endian, is64BitElf(file), 0)
        if err != nil {
            return err
        }
    } else {
        err = writePointer(writer, endian, is64BitElf(file), headerStart)
        if err != nil {
            return err
        }
    }

    var programHeaderSize byte
    /* the size of a single program header. these sizes come from the wikipedia article */
    if is64BitElf(file) {
        programHeaderSize = 0x38
    } else{
        programHeaderSize = 0x20
    }

    sectionHeaderSize := 0x40
    if !is64BitElf(file) {
        sectionHeaderSize = 0x28
    }

    // programHeaderTotalSize := len(file.Progs) * int(programHeaderSize)
    /* put the section table after the start of all the other sections */
    var sectionStart uint64 = lastSection(file)

    err = writePointer(writer, endian, is64BitElf(file), sectionStart)
    if err != nil {
        return err
    }

    /* FIXME: e_flags, 0 for x86. Can be other stuff like on SPARC
     * https://docs.oracle.com/cd/E19120-01/open.solaris/819-0690/chapter6-43405/index.html
     */
    err = write32(writer, endian, 0)
    if err != nil{
        return err
    }

    /* e_ehsize */
    var headerSize uint16 = 64
    if !is64BitElf(file) {
        headerSize = 52
    }

    err = write16(writer, endian, headerSize)
    if err != nil {
        return err
    }


    /* e_phentsize. if there are no programs then set the size to 0 */
    if len(file.Progs) == 0 {
        err = write16(writer, endian, uint16(0))
        if err != nil {
            return err
        }
    } else {
        err = write16(writer, endian, uint16(programHeaderSize))
        if err != nil {
            return err
        }
    }

    /* e_phnum */
    err = write16(writer, endian, uint16(len(file.Progs)))
    if err != nil {
        return err
    }

    /* e_shentsize */
    err = write16(writer, endian, uint16(sectionHeaderSize))
    if err != nil {
        return err
    }

    /* e_shnum */
    err = write16(writer, endian, uint16(len(file.Sections)))
    if err != nil {
        return err
    }

    /* e_shstrndx */
    nameSection, err := findNameSection(file)
    if err != nil {
        return err
    }
    err = write16(writer, endian, uint16(nameSection))
    if err != nil {
        return err
    }

    return nil

}

func writeProgramHeader(file *goelf.File, endian binary.ByteOrder, writer io.Writer) error {
    for _, program := range file.Progs {
        err := write32(writer, endian, uint32(program.Type))
        if err != nil {
            return err
        }

        if is64BitElf(file) {
            err = write32(writer, endian, uint32(program.Flags))
            if err != nil {
                return err
            }
        }

        // TODO: write rest of program header
    }

    return nil
}

type ByOffset []*goelf.Section

func (by ByOffset) Len() int {
    return len(by)
}

func (by ByOffset) Swap(i, j int) {
    by[i], by[j] = by[j], by[i]
}

func (by ByOffset) Less(i, j int) bool {
    return by[i].Offset < by[j].Offset
}

func sortedByOffset(sections []*goelf.Section) []*goelf.Section {
    var out []*goelf.Section
    for _, section := range sections {
        out = append(out, section)
    }

    sort.Sort(ByOffset(out))

    return out
}

/* write all the sections sorted by their offset */
func writeSections(file *goelf.File, endian binary.ByteOrder, writer io.Writer) error {
    var previousSection *goelf.Section
    for _, section := range sortedByOffset(file.Sections) {
        data, err := section.Data()
        if err != nil {
            return err
        }

        /* kind of hacky but we have to write some zeros into the file based on the offset of the section.
         * if the previous section ended at byte 0x25 and the next section has an 8-byte alignment (.Alignaddr) then
         * the new section will start at byte 0x30, so we need 0x30-0x25=0xb bytes of zeros to pad the end of the
         * previous section.
         */
        if section.Addralign != 1 && previousSection != nil {
            zeros := section.Offset - (previousSection.Offset + previousSection.Size)
            // fmt.Printf("Make previous %x current %x %v zeros\n", previousSection.Offset + previousSection.Size, section.Offset, zeros)
            if zeros > 0 {
                writer.Write(make([]byte, zeros))
            }
        }

        writer.Write(data)
        // writer.Write(make([]byte, section.Addralign))

        previousSection = section
    }

    /*
    nameSection, err := findNameSection(file)
    if err != nil {
        return err
    }

    for _, section := range file.Sections {
        nullName := []byte(section.Name[:])
        / * add the null terminator * /
        nullName = append(nullName, 0)

        data, err := file.Sections[nameSection].Data()
        if err != nil {
            return err
        }

        index := bytes.Index(data, nullName)
        if index == -1 {
            return fmt.Errorf("Could not find name index of section '%v'", section.Name)
        }

        err = write32(writer, endian, uint32(index))
        if err != nil {
            return err
        }
    }
    */

    return nil
}

func writeSectionHeader(file *goelf.File, endian binary.ByteOrder, writer io.Writer) error {
    nameSection, err := findNameSection(file)
    if err != nil {
        return err
    }

    /* FIXME: write empty space after the last section but before the program header/section header */
    writer.Write(make([]byte, 1))

    nameData, err := file.Sections[nameSection].Data()
    if err != nil {
        return err
    }

    for _, section := range file.Sections {
        /* sh_name */
        nullName := []byte(section.Name[:])
        /* add the null terminator */
        nullName = append(nullName, 0)

        index := bytes.Index(nameData, nullName)
        if index == -1 {
            return fmt.Errorf("Could not find name index of section '%v'", section.Name)
        }

        err = write32(writer, endian, uint32(index))
        if err != nil {
            return err
        }

        /* sh_type */
        err = write32(writer, endian, uint32(section.Type))
        if err != nil {
            return err
        }

        /* sh_flags */
        err = writePointer(writer, endian, is64BitElf(file), uint64(section.Flags))
        if err != nil {
            return err
        }

        /* sh_addr */
        err = writePointer(writer, endian, is64BitElf(file), uint64(section.Addr))
        if err != nil {
            return err
        }

        /* sh_offset */
        err = writePointer(writer, endian, is64BitElf(file), uint64(section.Offset))
        if err != nil {
            return err
        }

        /* sh_size */
        err = writePointer(writer, endian, is64BitElf(file), uint64(section.Size))
        if err != nil {
            return err
        }

        /* sh_link */
        err = write32(writer, endian, section.Link)
        if err != nil {
            return err
        }

        /* sh_info */
        err = write32(writer, endian, section.Info)
        if err != nil {
            return err
        }

        /* sh_addralign */
        err = writePointer(writer, endian, is64BitElf(file), section.Addralign)
        if err != nil {
            return err
        }

        /* sh_entsize */
        err = writePointer(writer, endian, is64BitElf(file), section.Entsize)
        if err != nil {
            return err
        }
    }

    return nil
}

func Write(file *goelf.File, writer io.Writer) error {
    var endian binary.ByteOrder
    endian = &binary.LittleEndian

    switch file.Data {
        case goelf.ELFDATA2LSB:
            endian = &binary.LittleEndian
        case goelf.ELFDATA2MSB:
            endian = &binary.BigEndian
    }


    err := writeElfHeader(file, endian, writer)
    if err != nil {
        return err
    }

    err = writeSections(file, endian, writer)
    if err != nil {
        return err
    }

    err = writeProgramHeader(file, endian, writer)
    if err != nil {
        return err
    }

    err = writeSectionHeader(file, endian, writer)
    if err != nil {
        return err
    }

    return nil
}
