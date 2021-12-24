package elf

/* https://en.wikipedia.org/wiki/Executable_and_Linkable_Format
 *
 * Writes an ELF struct to a file.
 * Uses ELF definition from debug/elf
 */

import (
    "io"
    "errors"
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
        endian.PutUint32(data, uint32(value))
    } else {
        data = make([]byte, 4)
        endian.PutUint64(data, uint64(value))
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
        data, err := section.Data()
        if err != nil {
            return 0, fmt.Errorf("Error while getting name section: %v", err)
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

    return 0, errors.New("Could not find the name section")
}

func Write(file *goelf.File, writer io.Writer) error {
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

    var endian binary.ByteOrder
    endian = &binary.LittleEndian

    switch file.Data {
        case goelf.ELFDATA2LSB:
            endian = &binary.LittleEndian
        case goelf.ELFDATA2MSB:
            endian = &binary.BigEndian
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

    err = writePointer(writer, endian, is64BitElf(file), headerStart)
    if err != nil {
        return err
    }

    var programHeaderSize byte
    /* the size of a single program header. these sizes come from the wikipedia article */
    if is64BitElf(file) {
        programHeaderSize = 0x38
    } else{
        programHeaderSize = 0x20
    }

    programHeaderTotalSize := len(file.Progs) * int(programHeaderSize)
    var sectionStart uint64 = headerStart + uint64(programHeaderTotalSize)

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

    /* e_phentsize */
    err = write16(writer, endian, uint16(programHeaderSize))
    if err != nil {
        return err
    }

    /* e_phnum */
    err = write16(writer, endian, uint16(len(file.Progs)))
    if err != nil {
        return err
    }

    sectionHeaderSize := 0x40
    if !is64BitElf(file) {
        sectionHeaderSize = 0x28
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
