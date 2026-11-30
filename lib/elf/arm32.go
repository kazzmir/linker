package elf

import (
	goelf "debug/elf"
	"fmt"
)

const (
	armEABI5HardFloat = 0x05000400
	armExidx          = goelf.SectionType(0x70000001)
)

func arm32Branch(typ goelf.R_ARM) (branch, thumb bool) {
	switch typ {
	case goelf.R_ARM_CALL, goelf.R_ARM_JUMP24, goelf.R_ARM_PC24, goelf.R_ARM_PLT32:
		return true, false
	case goelf.R_ARM_THM_PC22, goelf.R_ARM_THM_JUMP24:
		return true, true
	}
	return false, false
}

func arm32Relocation(typ goelf.R_ARM) (got, branch, supported bool) {
	if branch, _ := arm32Branch(typ); branch {
		return false, true, true
	}
	switch typ {
	case goelf.R_ARM_GOT32, goelf.R_ARM_GOT_PREL, goelf.R_ARM_GOT_ABS:
		return true, false, true
	case goelf.R_ARM_ABS32, goelf.R_ARM_TARGET1, goelf.R_ARM_REL32, goelf.R_ARM_PREL31,
		goelf.R_ARM_GOTPC, goelf.R_ARM_GOTOFF, goelf.R_ARM_V4BX,
		goelf.R_ARM_MOVW_ABS_NC, goelf.R_ARM_MOVT_ABS, goelf.R_ARM_MOVW_PREL_NC, goelf.R_ARM_MOVT_PREL,
		goelf.R_ARM_THM_MOVW_ABS_NC, goelf.R_ARM_THM_MOVT_ABS, goelf.R_ARM_THM_MOVW_PREL_NC, goelf.R_ARM_THM_MOVT_PREL:
		return false, false, true
	}
	return false, false, false
}

func signExtend(value uint32, bits uint) int64 {
	return int64(int32(value<<(32-bits)) >> (32 - bits))
}

// ARM uses REL: the original instruction or data field holds the addend.
func arm32Addend(data []byte, typ goelf.R_ARM) int64 {
	word := little.Uint32(data)
	if branch, thumb := arm32Branch(typ); branch {
		if !thumb {
			value := (word & 0xffffff) << 2
			if word>>28 == 0xf && typ == goelf.R_ARM_CALL {
				value |= (word >> 23) & 2 // BLX immediate also encodes H.
			}
			return signExtend(value, 26)
		}
		upper, lower := word&0xffff, word>>16
		sign := upper >> 10 & 1
		first := 1 ^ (lower >> 13 & 1) ^ sign
		second := 1 ^ (lower >> 11 & 1) ^ sign
		return signExtend(sign<<24|first<<23|second<<22|(upper&0x3ff)<<12|(lower&0x7ff)<<1, 25)
	}
	switch typ {
	case goelf.R_ARM_PREL31:
		return signExtend(word, 31)
	case goelf.R_ARM_MOVW_ABS_NC, goelf.R_ARM_MOVT_ABS, goelf.R_ARM_MOVW_PREL_NC, goelf.R_ARM_MOVT_PREL:
		return signExtend((word>>4&0xf000)|(word&0xfff), 16)
	case goelf.R_ARM_THM_MOVW_ABS_NC, goelf.R_ARM_THM_MOVT_ABS, goelf.R_ARM_THM_MOVW_PREL_NC, goelf.R_ARM_THM_MOVT_PREL:
		upper, lower := word&0xffff, word>>16
		return signExtend((upper&0xf)<<12|(upper&0x400)<<1|(lower&0x7000)>>4|lower&0xff, 16)
	}
	return int64(int32(word))
}

func patchARM32(data []byte, typ goelf.R_ARM, target, place, gotBase uint64, addend int64) error {
	word := little.Uint32(data)
	if branch, thumb := arm32Branch(typ); branch {
		delta := int64(target&^1) + addend - int64(place)
		if thumb {
			if delta%2 != 0 || !signedFits(delta, 25) {
				return fmt.Errorf("Thumb branch displacement out of range")
			}
			value := uint32(delta)
			sign := value >> 24 & 1
			first := 1 ^ (value >> 23 & 1) ^ sign
			second := 1 ^ (value >> 22 & 1) ^ sign
			upper := word&0xf800 | sign<<10 | (value>>12)&0x3ff
			opcode := (word >> 16) & 0xd000
			if typ == goelf.R_ARM_THM_PC22 {
				opcode = 0xd000 // BL to Thumb code or a Thumb interworking stub.
			}
			lower := opcode | first<<13 | second<<11 | (value>>1)&0x7ff
			little.PutUint32(data, upper|lower<<16)
			return nil
		}
		if delta%4 != 0 || !signedFits(delta, 26) {
			return fmt.Errorf("ARM branch displacement out of range")
		}
		opcode := word & 0xff000000
		if word>>28 == 0xf && typ == goelf.R_ARM_CALL {
			opcode = 0xeb000000 // BL to ARM code or an ARM interworking stub.
		}
		little.PutUint32(data, opcode|uint32(delta>>2)&0xffffff)
		return nil
	}
	value := int64(target) + addend
	switch typ {
	case goelf.R_ARM_V4BX:
		return nil // ARMv7 supports BX directly.
	case goelf.R_ARM_REL32, goelf.R_ARM_GOT_PREL:
		value -= int64(place)
	case goelf.R_ARM_GOTPC:
		value = int64(gotBase) + addend - int64(place)
	case goelf.R_ARM_GOT32, goelf.R_ARM_GOTOFF:
		value -= int64(gotBase)
	case goelf.R_ARM_PREL31:
		value -= int64(place)
		if !signedFits(value, 31) {
			return fmt.Errorf("PREL31 displacement out of range")
		}
		value = int64(word&0x80000000 | uint32(value)&0x7fffffff)
	case goelf.R_ARM_MOVW_ABS_NC, goelf.R_ARM_MOVT_ABS, goelf.R_ARM_MOVW_PREL_NC, goelf.R_ARM_MOVT_PREL,
		goelf.R_ARM_THM_MOVW_ABS_NC, goelf.R_ARM_THM_MOVT_ABS, goelf.R_ARM_THM_MOVW_PREL_NC, goelf.R_ARM_THM_MOVT_PREL:
		switch typ {
		case goelf.R_ARM_MOVW_PREL_NC, goelf.R_ARM_MOVT_PREL, goelf.R_ARM_THM_MOVW_PREL_NC, goelf.R_ARM_THM_MOVT_PREL:
			value -= int64(place)
		}
		switch typ {
		case goelf.R_ARM_MOVT_ABS, goelf.R_ARM_MOVT_PREL, goelf.R_ARM_THM_MOVT_ABS, goelf.R_ARM_THM_MOVT_PREL:
			value >>= 16
		}
		immediate := uint32(value) & 0xffff
		if typ >= goelf.R_ARM_THM_MOVW_ABS_NC {
			upper := word&0xffff&^0x040f | (immediate>>12)&0xf | (immediate>>1)&0x400
			lower := (word>>16)&^0x70ff | (immediate<<4)&0x7000 | immediate&0xff
			value = int64(upper | lower<<16)
		} else {
			value = int64(word&^0xf0fff | (immediate<<4)&0xf0000 | immediate&0xfff)
		}
	}
	little.PutUint32(data, uint32(value))
	return nil
}

func writeARM32Stub(stub []byte, address, slot uint64, thumb bool) {
	if thumb {
		little.PutUint32(stub, 0xc008f8df)     // ldr.w ip, [pc, #8]
		little.PutUint16(stub[4:], 0x44fc)     // add ip, pc (pc = address + 8)
		little.PutUint32(stub[6:], 0xc000f8dc) // ldr.w ip, [ip]
		little.PutUint16(stub[10:], 0x4760)    // bx ip
		little.PutUint32(stub[12:], uint32(slot-address-8))
	} else {
		little.PutUint32(stub, 0xe59fc004)     // ldr ip, [pc, #4]
		little.PutUint32(stub[4:], 0xe79fc00c) // ldr ip, [pc, ip]
		little.PutUint32(stub[8:], 0xe12fff1c) // bx ip
		little.PutUint32(stub[12:], uint32(slot-address-12))
	}
}
