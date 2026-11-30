package elf

import (
	goelf "debug/elf"
	"fmt"
	"math"
)

func arm64Relocation(typ goelf.R_AARCH64) (got, branch, supported bool) {
	switch typ {
	case goelf.R_AARCH64_ADR_GOT_PAGE, goelf.R_AARCH64_LD64_GOT_LO12_NC:
		return true, false, true
	case goelf.R_AARCH64_CALL26, goelf.R_AARCH64_JUMP26:
		return false, true, true
	case goelf.R_AARCH64_ABS64, goelf.R_AARCH64_ABS32, goelf.R_AARCH64_PREL64, goelf.R_AARCH64_PREL32,
		goelf.R_AARCH64_ADR_PREL_PG_HI21, goelf.R_AARCH64_ADR_PREL_PG_HI21_NC, goelf.R_AARCH64_ADR_PREL_LO21,
		goelf.R_AARCH64_ADD_ABS_LO12_NC, goelf.R_AARCH64_LDST8_ABS_LO12_NC, goelf.R_AARCH64_LDST16_ABS_LO12_NC,
		goelf.R_AARCH64_LDST32_ABS_LO12_NC, goelf.R_AARCH64_LDST64_ABS_LO12_NC, goelf.R_AARCH64_LDST128_ABS_LO12_NC,
		goelf.R_AARCH64_LD_PREL_LO19, goelf.R_AARCH64_CONDBR19, goelf.R_AARCH64_TSTBR14:
		return false, false, true
	}
	return false, false, false
}

func patchARM64(data []byte, typ goelf.R_AARCH64, target, place uint64) error {
	delta := int64(target - place)
	value := int64(target)
	width := 4
	if typ == goelf.R_AARCH64_ABS64 || typ == goelf.R_AARCH64_PREL64 {
		width = 8
	}
	if len(data) < width {
		return fmt.Errorf("relocation field is truncated")
	}
	if typ == goelf.R_AARCH64_PREL64 || typ == goelf.R_AARCH64_PREL32 {
		value = delta
	}
	switch typ {
	case goelf.R_AARCH64_ABS64, goelf.R_AARCH64_PREL64:
		little.PutUint64(data, uint64(value))
		return nil
	case goelf.R_AARCH64_ABS32, goelf.R_AARCH64_PREL32:
		limit := int64(math.MaxInt32)
		if typ == goelf.R_AARCH64_ABS32 {
			limit = math.MaxUint32
		}
		if value < math.MinInt32 || value > limit {
			return fmt.Errorf("32-bit relocation overflow")
		}
		little.PutUint32(data, uint32(value))
		return nil
	}

	var mask, immediate uint32
	var shift, bits uint
	scale := uint(0)
	switch typ {
	case goelf.R_AARCH64_ADR_PREL_PG_HI21, goelf.R_AARCH64_ADR_PREL_PG_HI21_NC, goelf.R_AARCH64_ADR_GOT_PAGE, goelf.R_AARCH64_ADR_PREL_LO21:
		if typ != goelf.R_AARCH64_ADR_PREL_LO21 {
			// ADRP always uses 4 KiB pages, regardless of PT_LOAD alignment.
			delta = int64((target&^0xfff)-(place&^0xfff)) >> 12
		}
		if typ != goelf.R_AARCH64_ADR_PREL_PG_HI21_NC && !signedFits(delta, 21) {
			return fmt.Errorf("ADR immediate overflow")
		}
		mask = 3<<29 | 0x7ffff<<5
		immediate = (uint32(delta)&3)<<29 | ((uint32(delta)>>2)&0x7ffff)<<5
	case goelf.R_AARCH64_CALL26, goelf.R_AARCH64_JUMP26:
		bits = 26
	case goelf.R_AARCH64_LD_PREL_LO19, goelf.R_AARCH64_CONDBR19:
		bits, shift = 19, 5
	case goelf.R_AARCH64_TSTBR14:
		bits, shift = 14, 5
	case goelf.R_AARCH64_ADD_ABS_LO12_NC, goelf.R_AARCH64_LDST8_ABS_LO12_NC:
	case goelf.R_AARCH64_LDST16_ABS_LO12_NC:
		scale = 1
	case goelf.R_AARCH64_LDST32_ABS_LO12_NC:
		scale = 2
	case goelf.R_AARCH64_LDST64_ABS_LO12_NC, goelf.R_AARCH64_LD64_GOT_LO12_NC:
		scale = 3
	case goelf.R_AARCH64_LDST128_ABS_LO12_NC:
		scale = 4
	default:
		return fmt.Errorf("unsupported relocation %v", typ)
	}
	if bits != 0 {
		if delta%4 != 0 || !signedFits(delta/4, bits) {
			return fmt.Errorf("unaligned or out-of-range branch/literal displacement")
		}
		field := uint32(1<<bits) - 1
		mask, immediate = field<<shift, (uint32(delta/4)&field)<<shift
	} else if mask == 0 {
		if target&((1<<scale)-1) != 0 {
			return fmt.Errorf("unaligned load/store target")
		}
		mask, immediate = 0xfff<<10, uint32((target&0xfff)>>scale)<<10
	}
	little.PutUint32(data, little.Uint32(data)&^mask|immediate)
	return nil
}

func signedFits(value int64, bits uint) bool {
	limit := int64(1) << (bits - 1)
	return value >= -limit && value < limit
}

func writeARM64PLT(stub []byte, address, slot uint64) error {
	// AAPCS64 reserves x16 for linker veneers. Preserve LR from the caller.
	little.PutUint32(stub, 0x90000010)      // adrp x16, slot
	little.PutUint32(stub[4:], 0xf9400210)  // ldr x16, [x16, :lo12:slot]
	little.PutUint32(stub[8:], 0xd61f0200)  // br x16
	little.PutUint32(stub[12:], 0xd503201f) // nop
	if err := patchARM64(stub, goelf.R_AARCH64_ADR_GOT_PAGE, slot, address); err != nil {
		return err
	}
	return patchARM64(stub[4:], goelf.R_AARCH64_LD64_GOT_LO12_NC, slot, address+4)
}
