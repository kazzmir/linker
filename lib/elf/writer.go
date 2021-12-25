package elf

/* https://en.wikipedia.org/wiki/Executable_and_Linkable_Format
 *
 * Writes an ELF struct to a file.
 * Uses ELF definition from debug/elf
 */

import (
    "io"
    "sync/atomic"
    "errors"
    "sort"
    "fmt"
    "bytes"
    goelf "debug/elf"
    "encoding/binary"
)

// WriterCounter is counter for io.Writer
type WriterCounter struct {
    io.Writer
    count uint64
}

// NewWriterCounter function create new WriterCounter
func NewWriterCounter(writer io.Writer) *WriterCounter {
    return &WriterCounter{
        Writer: writer,
    }
}

func (counter *WriterCounter) Write(data []byte) (int, error) {
    n, err := counter.Writer.Write(data)
    atomic.AddUint64(&counter.count, uint64(n))
    return n, err
}

// Count function return counted bytes
func (counter *WriterCounter) Count() uint64 {
    return atomic.LoadUint64(&counter.count)
}

/* computed info about an elf thats convenient to keep around during writing
 */
type ElfInfo struct {
    SectionHeaderStart uint64 // offset within the elf file where the section header should start
    NameSection int // index within the elf.Sections array that contains the names of other sections
}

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
        /* FIXME: not sure if the address align should be included in the computation here */
        end := section.Size + section.Offset + section.Addralign
        if end > last {
            last = end
        }
    }

    return last
}

func writeElfHeader(file *goelf.File, info ElfInfo, endian binary.ByteOrder, writer io.Writer) error {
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

    err = writePointer(writer, endian, is64BitElf(file), info.SectionHeaderStart)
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
    err = write16(writer, endian, uint16(info.NameSection))
    if err != nil {
        return err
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

/* align a value to some alignment boundary, such as 8 or 16 */
func align(value uint64, alignment uint64) uint64 {
    offset := alignment - (value & (alignment-1))
    if offset < alignment {
        return value + offset
    }

    return value
}

/* write all the sections sorted by their offset */
func writeSections(file *goelf.File, endian binary.ByteOrder, writer *WriterCounter) error {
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
        /*
        if section.Addralign != 1 && previousSection != nil {
            zeros := section.Offset - (previousSection.Offset + previousSection.Size)
            // fmt.Printf("Make previous %x current %x %v zeros\n", previousSection.Offset + previousSection.Size, section.Offset, zeros)
            if zeros > 0 {
                writer.Write(make([]byte, zeros))
            }
        }
        */

        start := uint64(0)

        if previousSection != nil {
            endOfLastSection := previousSection.Offset + previousSection.Size

            newSection := section.Offset
            if newSection >= writer.Count() {
                zeros := newSection - writer.Count()
                if zeros > 0 {
                    writer.Write(make([]byte, zeros))
                }
            } else {
                /* one section can overlap another, in which case we just avoid writing the overlapping bytes. For example
                 * $ readelf -a test/x
                 *   [24] .bss              NOBITS           0000000000004010  00003010
                 *   0000000000000008  0000000000000000  WA       0     0     1
                 *   [25] .comment          PROGBITS         0000000000000000  00003010
                 *   000000000000002a  0000000000000001  MS       0     0     1
                 *
                 * Both of these sections start at offset 0x3010 with bss having a size of 0x8 and comment
                 * has a size of 0x2a. The first 8 bytes overlap. xxd output:
                 *
                 *  00003010: 4743 433a 2028 5562 756e 7475 2039 2e33  GCC: (Ubuntu 9.3
                 *            \-----------------/
                 *              overlapping bytes
                 *
                 * Its kind of weird for bss to have data in it, but the OS should initialize the bss section
                 * to all zeros anyway, so I guess it doesn't matter whats on the actual disk.
                 */
                start += endOfLastSection - newSection
            }
        }

        // fmt.Printf("Write section %v offset at %v\n", section.Name, start)

        writer.Write(data[start:])
        // writer.Write(make([]byte, section.Addralign))

        previousSection = section
    }

    return nil
}

func writeSectionHeader(file *goelf.File, info ElfInfo, endian binary.ByteOrder, writer *WriterCounter) error {
    nameSection := info.NameSection

    /* Write empty space after the last section and the start of the section header. Actually this
     * empty space should go before the program header, but we might also need some extra space
     * between the program header and the section header.
     */
    if info.SectionHeaderStart < writer.Count() {
        return fmt.Errorf("Section start 0x%x was earlier than bytes written 0x%x", info.SectionHeaderStart, writer.Count())
    }
    writer.Write(make([]byte, info.SectionHeaderStart - writer.Count()))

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

func writeProgramHeader(file *goelf.File, endian binary.ByteOrder, writer io.Writer) error {
    for _, program := range file.Progs {
        /* p_type */
        err := write32(writer, endian, uint32(program.Type))
        if err != nil {
            return err
        }

        /* p_flags 64 */
        if is64BitElf(file) {
            err = write32(writer, endian, uint32(program.Flags))
            if err != nil {
                return err
            }
        }

        /* p_offset */
        err = writePointer(writer, endian, is64BitElf(file), program.Off)
        if err != nil {
            return err
        }

        /* p_vaddr */
        err = writePointer(writer, endian, is64BitElf(file), program.Vaddr)
        if err != nil {
            return err
        }

        /* p_paddr */
        err = writePointer(writer, endian, is64BitElf(file), program.Paddr)
        if err != nil {
            return err
        }

        /* p_filesz */
        err = writePointer(writer, endian, is64BitElf(file), program.Filesz)
        if err != nil {
            return err
        }

        /* p_memsz */
        err = writePointer(writer, endian, is64BitElf(file), program.Memsz)
        if err != nil {
            return err
        }

        /* p_flags 32 */
        if !is64BitElf(file) {
            err = write32(writer, endian, uint32(program.Flags))
            if err != nil {
                return err
            }
        }

        /* p_align */
        err = writePointer(writer, endian, is64BitElf(file), program.Align)
        if err != nil {
            return err
        }
    }

    return nil
}

func computeElfInfo(file *goelf.File) (ElfInfo, error) {
    var info ElfInfo
    var err error

    info.NameSection, err = findNameSection(file)
    if err != nil {
        return info, err
    }

    info.SectionHeaderStart = align(lastSection(file), uint64(8))

    return info, nil
}

func Write(file *goelf.File, writer io.Writer) error {
    var endian binary.ByteOrder
    endian = &binary.LittleEndian

    writerCounter := NewWriterCounter(writer)

    switch file.Data {
        case goelf.ELFDATA2LSB:
            endian = &binary.LittleEndian
        case goelf.ELFDATA2MSB:
            endian = &binary.BigEndian
    }

    info, err := computeElfInfo(file)
    if err != nil {
        return err
    }

    err = writeElfHeader(file, info, endian, writerCounter)
    if err != nil {
        return err
    }

    err = writeProgramHeader(file, endian, writerCounter)
    if err != nil {
        return err
    }

    err = writeSections(file, endian, writerCounter)
    if err != nil {
        return err
    }

    err = writeSectionHeader(file, info, endian, writerCounter)
    if err != nil {
        return err
    }

    return nil
}
