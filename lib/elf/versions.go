package elf

import "fmt"

type importVersion struct {
	name  string
	index uint16
}

type importVersions struct {
	symbols   []byte
	libraries []string
	byLibrary map[string][]importVersion
	nextIndex uint16
}

func newImportVersions() *importVersions {
	return &importVersions{symbols: []byte{0, 0}, byLibrary: make(map[string][]importVersion), nextIndex: 2}
}

func (versions *importVersions) add(library, name string) error {
	index := uint16(1) // VER_NDX_GLOBAL, an unversioned import
	if name != "" {
		var found bool
		for _, version := range versions.byLibrary[library] {
			if version.name == name {
				index, found = version.index, true
				break
			}
		}
		if !found {
			if versions.nextIndex >= 0x7fff {
				return fmt.Errorf("too many imported symbol versions")
			}
			index = versions.nextIndex
			versions.nextIndex++
			if len(versions.byLibrary[library]) == 0 {
				versions.libraries = append(versions.libraries, library)
			}
			versions.byLibrary[library] = append(versions.byLibrary[library], importVersion{name, index})
		}
	}
	versions.symbols = little.AppendUint16(versions.symbols, index)
	return nil
}

func (versions *importVersions) encodeNeeds(libraryOffsets map[string]uint64, addString func(string) uint64) []byte {
	// Each Elf64_Verneed header is followed by its Elf64_Vernaux records.
	const recordSize = 16
	var data []byte
	for libraryIndex, library := range versions.libraries {
		entries := versions.byLibrary[library]
		next := 0
		if libraryIndex+1 < len(versions.libraries) {
			next = recordSize * (1 + len(entries))
		}
		data = little.AppendUint16(data, 1) // VER_NEED_CURRENT
		data = little.AppendUint16(data, uint16(len(entries)))
		data = little.AppendUint32(data, uint32(libraryOffsets[library]))
		data = little.AppendUint32(data, recordSize)
		data = little.AppendUint32(data, uint32(next))
		for index, version := range entries {
			next := uint32(recordSize)
			if index+1 == len(entries) {
				next = 0
			}
			data = little.AppendUint32(data, elfHash(version.name))
			data = little.AppendUint16(data, 0)
			data = little.AppendUint16(data, version.index)
			data = little.AppendUint32(data, uint32(addString(version.name)))
			data = little.AppendUint32(data, next)
		}
	}
	return data
}

func elfHash(name string) uint32 {
	var hash uint32
	for index := 0; index < len(name); index++ {
		hash = (hash << 4) + uint32(name[index])
		hash ^= (hash & 0xf0000000) >> 24
		hash &= 0x0fffffff
	}
	return hash
}
