package elf

import (
	"crypto/sha1"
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

const buildIDName = ".note.gnu.build-id"
const ntGNUBuildID = 3
const buildIDDescOffset = 16 // 12-byte note header followed by "GNU\x00"

func buildIDNote(file *ElfFile) *ElfSection {
	return elfNote(file, buildIDName, "GNU", ntGNUBuildID, make([]byte, sha1.Size))
}

func elfNote(file *ElfFile, name, owner string, kind uint32, desc []byte) *ElfSection {
	var endian binary.ByteOrder = binary.LittleEndian
	if file.Data == goelf.ELFDATA2MSB {
		endian = binary.BigEndian
	}
	data := make([]byte, 12)
	endian.PutUint32(data, uint32(len(owner)+1))
	endian.PutUint32(data[4:], uint32(len(desc)))
	endian.PutUint32(data[8:], kind)
	data = append(append(data, owner...), 0)
	data = append(data, make([]byte, int(align(uint64(len(data)), 4))-len(data))...)
	data = append(data, desc...)
	data = append(data, make([]byte, int(align(uint64(len(data)), 4))-len(data))...)
	return newOutputSection(name, goelf.SHT_NOTE, 0, 4, 0, data)
}

// Add non-loaded notes without moving any mapped sections or changing the
// caller's ELF. The supplied notes are owned by the caller of this helper.
func withOutputNotes(file *ElfFile, notes ...*ElfSection) (*ElfFile, error) {
	nameIndex, err := findNameSection(file)
	if err != nil {
		return nil, err
	}
	names, err := file.Sections[nameIndex].Data()
	if err != nil {
		return nil, fmt.Errorf("read section names: %w", err)
	}
	nameData := append([]byte(nil), names...)
	end := lastSection(file)
	for _, note := range notes {
		note.Offset = align(end, note.Addralign)
		end = note.Offset + note.Size
		nameData = append(append(nameData, note.Name...), 0)
	}
	nameSection := *file.Sections[nameIndex]
	nameSection.Offset = align(end, max(1, nameSection.Addralign))
	nameSection.Size = uint64(len(nameData))
	nameSection.FileSize = nameSection.Size
	nameSection.Data = wrapData(nameData)

	output := *file
	output.Sections = append(append([]*ElfSection(nil), file.Sections...), notes...)
	output.Sections[nameIndex] = &nameSection
	return &output, nil
}
