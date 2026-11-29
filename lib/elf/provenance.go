package elf

import (
	goelf "debug/elf"
	"encoding/binary"
	"fmt"
	"runtime/debug"
)

const linkerNoteOwner = "Go linker"
const linkerNoteName = ".note.go-linker"

func linkerRevision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				return setting.Value
			}
		}
	}
	return "unknown"
}

// withLinkerNote adds a non-loaded note without moving any mapped sections or
// changing the caller's ELF. The description is a NUL-terminated Git revision.
func withLinkerNote(file *ElfFile, revision string) (*ElfFile, error) {
	nameIndex, err := findNameSection(file)
	if err != nil {
		return nil, err
	}
	names, err := file.Sections[nameIndex].Data()
	if err != nil {
		return nil, fmt.Errorf("read section names: %w", err)
	}
	var endian binary.ByteOrder = binary.LittleEndian
	if file.Data == goelf.ELFDATA2MSB {
		endian = binary.BigEndian
	}
	data := make([]byte, 12)
	endian.PutUint32(data, uint32(len(linkerNoteOwner)+1))
	endian.PutUint32(data[4:], uint32(len(revision)+1))
	endian.PutUint32(data[8:], 1) // linker provenance (private to this owner)
	data = append(append(data, linkerNoteOwner...), 0)
	data = append(data, make([]byte, int(align(uint64(len(data)), 4))-len(data))...)
	data = append(append(data, revision...), 0)
	data = append(data, make([]byte, int(align(uint64(len(data)), 4))-len(data))...)

	note := newOutputSection(linkerNoteName, goelf.SHT_NOTE, 0, 4, 0, data)
	note.Offset = align(lastSection(file), note.Addralign)
	nameData := append(append(append([]byte(nil), names...), linkerNoteName...), 0)
	nameSection := *file.Sections[nameIndex]
	nameSection.Offset = align(note.Offset+note.Size, max(1, nameSection.Addralign))
	nameSection.Size = uint64(len(nameData))
	nameSection.FileSize = nameSection.Size
	nameSection.Data = wrapData(nameData)

	output := *file
	output.Sections = append(append([]*ElfSection(nil), file.Sections...), note)
	output.Sections[nameIndex] = &nameSection
	return &output, nil
}
