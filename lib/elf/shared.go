package elf

import (
	goelf "debug/elf"
	"encoding/binary"
	"fmt"
)

func sharedMetadata(endian binary.ByteOrder, symbols, names, text *ElfSection) (*ElfSection, *ElfSection, error) {
	// A single SysV hash bucket, with a chain through all exported symbols.
	count := uint32(symbols.Size / symbols.Entsize)
	hashData := make([]byte, 12+4*count)
	endian.PutUint32(hashData, 1)
	endian.PutUint32(hashData[4:], count)
	if count > 1 {
		endian.PutUint32(hashData[8:], 1)
	}
	for index := uint32(1); index+1 < count; index++ {
		endian.PutUint32(hashData[12+4*index:], index+1)
	}
	hash := newOutputSection(".hash", goelf.SHT_HASH, goelf.SHF_ALLOC, 4, 4, hashData)
	hash.Offset = align(names.Offset+names.Size, hash.Addralign)
	hash.Addr = hash.Offset
	hash.Link = symbols.Link - 1 // .dynsym immediately precedes .dynstr
	if hash.Offset+hash.Size > text.Offset {
		return nil, nil, fmt.Errorf("shared library symbol metadata exceeds header page")
	}

	tags := []struct {
		tag   goelf.DynTag
		value uint64
	}{
		{goelf.DT_HASH, hash.Addr},
		{goelf.DT_SYMTAB, symbols.Addr},
		{goelf.DT_SYMENT, symbols.Entsize},
		{goelf.DT_STRTAB, names.Addr},
		{goelf.DT_STRSZ, names.Size},
		{goelf.DT_NULL, 0},
	}
	dynamicData := make([]byte, 16*len(tags))
	for index, entry := range tags {
		endian.PutUint64(dynamicData[index*16:], uint64(entry.tag))
		endian.PutUint64(dynamicData[index*16+8:], entry.value)
	}
	dynamic := newOutputSection(".dynamic", goelf.SHT_DYNAMIC, goelf.SHF_ALLOC|goelf.SHF_WRITE, 8, 16, dynamicData)
	dynamic.Offset = align(text.Offset+max(text.Size, 1), 0x1000)
	dynamic.Addr = dynamic.Offset
	dynamic.Link = symbols.Link
	return hash, dynamic, nil
}

func sharedDynamicPrograms(dynamic *ElfSection) []*ElfProg {
	segment := ElfProg{Flags: goelf.PF_R | goelf.PF_W, Off: dynamic.Offset, Vaddr: dynamic.Addr, Paddr: dynamic.Addr,
		Filesz: dynamic.Size, Memsz: dynamic.Size}
	load, table := segment, segment
	load.Type, load.Align = goelf.PT_LOAD, 0x1000
	table.Type, table.Align = goelf.PT_DYNAMIC, dynamic.Addralign
	stack := &ElfProg{Type: goelf.PT_GNU_STACK, Flags: goelf.PF_R | goelf.PF_W, Align: 16}
	return []*ElfProg{&load, &table, stack}
}
