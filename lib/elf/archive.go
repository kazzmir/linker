package elf

import (
	"bytes"
	goelf "debug/elf"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const archiveMagic = "!<arch>\n"
const thinArchiveMagic = "!<thin>\n"

type archiveMember struct {
	name string
	file *goelf.File
	defs []string
}

// readArchive scans a regular ar archive without requiring an external ar tool
// or a symbol index. Member data is read through bounded views of the archive.
func readArchive(reader io.ReaderAt, size int64) ([]archiveMember, error) {
	var members []archiveMember
	var longNames []byte
	for offset := int64(len(archiveMagic)); offset < size; {
		var header [60]byte
		if _, err := reader.ReadAt(header[:], offset); err != nil {
			return nil, fmt.Errorf("read archive header at %d: %w", offset, err)
		}
		if string(header[58:]) != "`\n" {
			return nil, fmt.Errorf("invalid archive header at %d", offset)
		}
		length, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		offset += int64(len(header))
		if err != nil || length < 0 || length > size-offset || length%2 > size-offset-length {
			return nil, fmt.Errorf("invalid archive member size at %d", offset)
		}
		start := offset
		offset += length + length%2
		name := strings.TrimSpace(string(header[:16]))
		switch {
		case name == "/" || name == "/SYM64/":
			continue // GNU symbol index
		case name == "//":
			longNames, err = io.ReadAll(io.NewSectionReader(reader, start, length))
			if err != nil {
				return nil, err
			}
			continue
		case strings.HasPrefix(name, "#1/"):
			nameSize, err := strconv.ParseInt(name[3:], 10, 64)
			if err != nil || nameSize < 0 || nameSize > length {
				return nil, fmt.Errorf("invalid BSD archive member name length %q", name)
			}
			data, err := io.ReadAll(io.NewSectionReader(reader, start, nameSize))
			if err != nil {
				return nil, err
			}
			name = strings.TrimRight(string(data), "\x00")
			start += nameSize
			length -= nameSize
		case strings.HasPrefix(name, "/"):
			index, err := strconv.Atoi(name[1:])
			if err != nil || index < 0 || index >= len(longNames) {
				return nil, fmt.Errorf("invalid GNU archive member name %q", name)
			}
			end := bytes.IndexByte(longNames[index:], '\n')
			if end < 0 {
				return nil, fmt.Errorf("unterminated archive member name at %d", index)
			}
			name = strings.TrimSuffix(string(longNames[index:index+end]), "/")
		default:
			name = strings.TrimSuffix(name, "/")
		}
		if name == "__.SYMDEF" || name == "__.SYMDEF SORTED" || name == "__.SYMDEF_64" || name == "__.SYMDEF_64 SORTED" {
			continue
		}
		file, err := goelf.NewFile(io.NewSectionReader(reader, start, length))
		if err != nil {
			return nil, fmt.Errorf("read archive member %q: %w", name, err)
		}
		if file.Type != goelf.ET_REL {
			return nil, fmt.Errorf("archive member %q is not a relocatable ELF object", name)
		}
		symbols, err := objectSymbols(file)
		if err != nil {
			return nil, fmt.Errorf("read symbols in archive member %q: %w", name, err)
		}
		member := archiveMember{name: name, file: file}
		for _, symbol := range symbols {
			if isObjectDefinition(file, symbol) {
				member.defs = append(member.defs, symbol.Name)
			}
		}
		members = append(members, member)
	}
	return members, nil
}

func objectSymbols(file *goelf.File) ([]goelf.Symbol, error) {
	if file.SectionByType(goelf.SHT_SYMTAB) == nil {
		return nil, nil
	}
	return file.Symbols()
}

func isObjectDefinition(file *goelf.File, symbol goelf.Symbol) bool {
	bind := goelf.ST_BIND(symbol.Info)
	if bind != goelf.STB_GLOBAL && bind != goelf.STB_WEAK {
		return false
	}
	return symbol.Section == goelf.SHN_ABS || symbol.Section > goelf.SHN_UNDEF &&
		int(symbol.Section) < len(file.Sections) && file.Sections[symbol.Section].Flags&goelf.SHF_ALLOC != 0
}
