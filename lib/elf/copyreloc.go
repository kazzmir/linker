package elf

import (
	goelf "debug/elf"
	"fmt"
)

func copyStorage(symbol *linkSymbol, pageSize uint64) (*ElfSection, error) {
	object := symbol.imported
	if goelf.ST_VISIBILITY(object.Other) != goelf.STV_DEFAULT {
		return nil, fmt.Errorf("cannot copy non-preemptible import %s", object.Name)
	}
	if object.Size == 0 || object.Section == goelf.SHN_UNDEF || int(object.Section) >= len(symbol.provider.Sections) {
		return nil, fmt.Errorf("cannot determine copy storage for import %s", object.Name)
	}
	section := symbol.provider.Sections[object.Section]
	if section.Flags&goelf.SHF_ALLOC == 0 || object.Value < section.Addr || object.Value-section.Addr > section.Size ||
		object.Size > section.Size-(object.Value-section.Addr) {
		return nil, fmt.Errorf("invalid storage for copy relocation against %s", object.Name)
	}
	alignment := max(uint64(1), section.Addralign)
	if offset := object.Value - section.Addr; offset != 0 {
		alignment = min(alignment, offset&-offset)
	}
	if alignment > pageSize || alignment&(alignment-1) != 0 {
		return nil, fmt.Errorf("unsupported copy alignment %d for %s", alignment, object.Name)
	}
	storage := newOutputSection(".bss.copy", goelf.SHT_NOBITS, goelf.SHF_ALLOC|goelf.SHF_WRITE, alignment, 0, nil)
	storage.Size = object.Size
	return storage, nil
}
