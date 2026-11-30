package elf

/* https://en.wikipedia.org/wiki/Executable_and_Linkable_Format
 *
 * Writes an ELF struct to a file.
 * Uses ELF definition from debug/elf
 */

import (
    "io"
    "os"
    "sync/atomic"
    "errors"
    "sort"
    "fmt"
    "bytes"
    "bufio"
    "crypto/sha1"
    goelf "debug/elf"
    "encoding/binary"
)

/* FIXME: WriterCounter is not used anymore */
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

func is64BitElf(file *ElfFile) bool {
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
func findNameSection(file *ElfFile) (int, error) {
    // Linked outputs often contain the same names from many input objects.
    var names []string
    seen := make(map[string]bool)
    for _, section := range file.Sections {
        if !seen[section.Name] {
            names = append(names, section.Name)
            seen[section.Name] = true
        }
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
func lastSection(file *ElfFile) uint64 {
    var last uint64

    for _, section := range file.Sections {
        /* Don't consider BSS sections when computing the length of individual sections on disk.
        * FIXME: use section.FileSize instead?
         */
        if section.Type != goelf.SHT_NOBITS {
            end := section.Size + section.Offset
            if end > last {
                last = end
            }
        }
    }

    return last
}

func writeElfHeader(file *ElfFile, info ElfInfo, endian binary.ByteOrder, writer io.Writer) error {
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

    /* e_flags: processor-specific ABI flags */
    err = write32(writer, endian, file.Flags)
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

type ByOffset []*ElfSection

func (by ByOffset) Len() int {
    return len(by)
}

func (by ByOffset) Swap(i, j int) {
    by[i], by[j] = by[j], by[i]
}

func (by ByOffset) Less(i, j int) bool {
    return by[i].Offset < by[j].Offset
}

func sortedByOffset(sections []*ElfSection) []*ElfSection {
    var out []*ElfSection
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
func writeSections(file *ElfFile, endian binary.ByteOrder, writer io.WriteSeeker) error {
    // var previousSection *goelf.Section
    for _, section := range file.Sections {
        /* one section can overlap another. This seems to happen most often when one section is bss (NOBITS). For example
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

        if section.Type != goelf.SHT_NOBITS && section.Type != goelf.SHT_NULL {
            _, err := writer.Seek(int64(section.Offset), io.SeekStart)
            if err != nil {
                return fmt.Errorf("Could not seek to 0x%x in section '%v': %v", section.Offset, section.Name, err)
            }

            data, err := section.Data()
            if err != nil {
                return fmt.Errorf("Could not get data for section '%v': %v", section.Name, err)
            }

            _, err = writer.Write(data)
            if err != nil {
                return fmt.Errorf("Could not write data to section '%v': %v", section.Name, err)
            }
        }
    }

    return nil
}

func writeSectionHeader(file *ElfFile, info ElfInfo, endian binary.ByteOrder, output io.WriteSeeker) error {
    nameSection := info.NameSection

    _, err := output.Seek(int64(info.SectionHeaderStart), io.SeekStart)
    if err != nil {
        return err
    }

    // The table is contiguous. Batch writes here without buffering across
    // the seeks used to lay out section data.
    writer := bufio.NewWriter(output)

    nameData, err := file.Sections[nameSection].Data()
    if err != nil {
        return err
    }

    offsets := make(map[string]uint32)
    for _, section := range file.Sections {
        /* sh_name */
        index, ok := offsets[section.Name]
        if !ok {
            // ELF string table entries can refer to suffixes. Preserve the
            // first matching offset rather than indexing whole strings only.
            first := bytes.Index(nameData, append([]byte(section.Name), 0))
            if first == -1 {
                return fmt.Errorf("Could not find name index of section '%v'", section.Name)
            }
            index = uint32(first)
            offsets[section.Name] = index
        }

        err = write32(writer, endian, index)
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

    return writer.Flush()
}

func writeProgramHeader(file *ElfFile, endian binary.ByteOrder, writer io.Writer) error {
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

func computeElfInfo(file *ElfFile) (ElfInfo, error) {
    var info ElfInfo
    var err error

    info.NameSection, err = findNameSection(file)
    if err != nil {
        return info, err
    }

    info.SectionHeaderStart = align(lastSection(file), uint64(8))

    return info, nil
}

func Write(file *ElfFile, writer io.WriteSeeker) error {
    var endian binary.ByteOrder
    endian = &binary.LittleEndian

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

    err = writeElfHeader(file, info, endian, writer)
    if err != nil {
        return fmt.Errorf("Error while writing ELF header: %v", err)
    }

    err = writeProgramHeader(file, endian, writer)
    if err != nil {
        return fmt.Errorf("Error while writing program headers: %v", err)
    }

    err = writeSections(file, endian, writer)
    if err != nil {
        return fmt.Errorf("Error while writing sections: %v", err)
    }

    err = writeSectionHeader(file, info, endian, writer)
    if err != nil {
        return fmt.Errorf("Error while writing section headers: %v", err)
    }

    return nil
}

func WriteExecutable(filename string, file *ElfFile) error {
    return writeExecutable(filename, file, false)
}

func writeExecutable(filename string, file *ElfFile, buildID bool) error {
    notes := []*ElfSection{elfNote(file, linkerNoteName, linkerNoteOwner, 1, append([]byte(linkerRevision()), 0))}
    var idNote *ElfSection
    if buildID {
        for _, section := range file.Sections {
            if section.Name == buildIDName {
                return fmt.Errorf("input already contains %s", buildIDName)
            }
        }
        idNote = buildIDNote(file)
        notes = append(notes, idNote)
    }
    stamped, err := withOutputNotes(file, notes...)
    if err != nil {
        return fmt.Errorf("add linker note: %w", err)
    }
    output, err := os.Create(filename)
    if err != nil {
        return err
    }

    err = output.Chmod(0775)
    if err != nil {
        fmt.Printf("Warning: could not change permissions of '%v': %v\n", filename, err)
    }

    if err := Write(stamped, output); err != nil {
        output.Close()
        return err
    }
    if idNote != nil {
        if err := fillBuildID(output, idNote.Offset); err != nil {
            output.Close()
            return fmt.Errorf("write GNU build ID: %w", err)
        }
    }
    return output.Close()
}

// Hash the finished ELF with the build ID descriptor still zeroed; this
// includes section headers and any padding, but not filesystem metadata.
func fillBuildID(output *os.File, noteOffset uint64) error {
    if _, err := output.Seek(0, io.SeekStart); err != nil {
        return err
    }
    digest := sha1.New()
    if _, err := io.Copy(digest, output); err != nil {
        return err
    }
    _, err := output.WriteAt(digest.Sum(nil), int64(noteOffset + buildIDDescOffset))
    return err
}

func WriteSharedLibrary(filename string, file *ElfFile) error {
    return WriteExecutable(filename, file)
}
