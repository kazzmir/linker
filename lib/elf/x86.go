package elf

import (
	goelf "debug/elf"
	"fmt"
)

func x86Relocation(typ goelf.R_386) (got, branch, supported bool) {
	switch typ {
	case goelf.R_386_GOT32, goelf.R_386_GOT32X:
		return true, false, true
	case goelf.R_386_PLT32:
		return false, true, true
	case goelf.R_386_32, goelf.R_386_PC32, goelf.R_386_GOTOFF, goelf.R_386_GOTPC:
		return false, false, true
	}
	return false, false, false
}

func patchX86(data []byte, offset uint64, typ goelf.R_386, target, place, gotBase uint64, addend int64) error {
	if offset > uint64(len(data)) || uint64(len(data))-offset < 4 {
		return fmt.Errorf("relocation field is truncated")
	}
	value := target + uint64(addend)
	switch typ {
	case goelf.R_386_PC32, goelf.R_386_PLT32:
		value -= place
	case goelf.R_386_GOTOFF:
		value -= gotBase
	case goelf.R_386_GOT32, goelf.R_386_GOT32X:
		// A GOT operand with a base register uses the offset from the GOT.
		// The disp32-only memory operand uses its address, except for LEA,
		// which can explicitly materialize a GOT-relative offset.
		if offset < 2 || data[offset-1]&0xc7 != 0x05 || data[offset-2] == 0x8d {
			value -= gotBase
		}
	case goelf.R_386_GOTPC:
		value = gotBase + uint64(addend) - place
	}
	// i386 addresses and relative displacements wrap modulo 2^32.
	little.PutUint32(data[offset:], uint32(value))
	return nil
}

func writeX86Stub(stub []byte, slot uint64) {
	// jmp *abs32; the loader eagerly fills this GOT slot. No EBX dependency.
	copy(stub, []byte{0xff, 0x25, 0, 0, 0, 0, 0x66, 0x90})
	little.PutUint32(stub[2:], uint32(slot))
}
