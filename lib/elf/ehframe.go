package elf

import (
	"fmt"
	"math"
	"sort"
)

// ehFrame combines input records without rewriting their intra-input CIE
// references. Input sections remain available as views for ELF relocations.
type ehFrame struct {
	data       []byte
	parts      []ehFramePart
	lastRecord int
	count      int
	alignment  uint64
}

type ehFramePart struct {
	section      *ElfSection
	offset, size int
}

// walkFrames visits the DWARF32 records before the optional zero terminator.
func walkFrames(data []byte, visit func(int, []byte) error) (int, error) {
	for offset := 0; offset < len(data); {
		if len(data)-offset < 4 {
			return 0, fmt.Errorf("truncated .eh_frame length at %#x", offset)
		}
		length := little.Uint32(data[offset:])
		if length == 0 {
			for _, value := range data[offset:] {
				if value != 0 {
					return 0, fmt.Errorf("nonzero data after .eh_frame terminator at %#x", offset)
				}
			}
			return offset, nil
		}
		if length < 4 || length == math.MaxUint32 || uint64(length) > uint64(len(data)-offset-4) {
			return 0, fmt.Errorf("invalid or unsupported .eh_frame record at %#x", offset)
		}
		end := offset + 4 + int(length)
		if err := visit(offset, data[offset+4:end]); err != nil {
			return 0, err
		}
		offset = end
	}
	return len(data), nil
}

func (frames *ehFrame) add(section *ElfSection, data []byte) error {
	start := int(align(uint64(len(frames.data)), section.Addralign))
	var lastRecord, count int
	end, err := walkFrames(data, func(offset int, record []byte) error {
		lastRecord = start + offset
		if little.Uint32(record) != 0 {
			count++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if end == 0 {
		frames.parts = append(frames.parts, ehFramePart{section: section, offset: -1})
		return nil
	}
	if padding := start - len(frames.data); padding != 0 {
		// Zero bytes are DW_CFA_nop inside a record, but a zero length
		// between records would prematurely terminate an unwind scan.
		length := little.Uint32(frames.data[frames.lastRecord:])
		if uint64(length)+uint64(padding) >= math.MaxUint32 {
			return fmt.Errorf(".eh_frame record alignment overflows")
		}
		little.PutUint32(frames.data[frames.lastRecord:], length+uint32(padding))
		frames.data = append(frames.data, make([]byte, padding)...)
	}
	frames.lastRecord = lastRecord
	frames.count += count
	frames.alignment = max(frames.alignment, section.Addralign)
	frames.data = append(frames.data, data[:end]...)
	frames.parts = append(frames.parts, ehFramePart{section, start, end})
	return nil
}

func (frames *ehFrame) finish() []byte {
	end := len(frames.data)
	frames.data = append(frames.data, 0, 0, 0, 0)
	for _, part := range frames.parts {
		if part.offset < 0 {
			part.section.Data = wrapData(frames.data[end:])
		} else {
			part.section.Data = wrapData(frames.data[part.offset : part.offset+part.size])
		}
	}
	return frames.data
}

const (
	ehAbsolute = 0x00
	ehUdata4   = 0x03
	ehSdata4   = 0x0b
	ehPCRel    = 0x10
	ehDataRel  = 0x30
)

func readEHLEB(data *[]byte) (uint64, error) {
	var value uint64
	for shift := uint(0); shift < 64 && len(*data) > 0; shift += 7 {
		b := (*data)[0]
		*data = (*data)[1:]
		value |= uint64(b&127) << shift
		if b&128 == 0 {
			return value, nil
		}
	}
	return 0, fmt.Errorf("invalid .eh_frame LEB128")
}

func ehValue(data *[]byte, format byte, pointerSize int) (uint64, error) {
	var size int
	switch format {
	case ehAbsolute, 0x08: // absptr, signed
		size = pointerSize
	case 0x04, 0x0c:
		size = 8
	case 0x02, 0x0a:
		size = 2
	case ehUdata4, ehSdata4:
		size = 4
	default:
		return 0, fmt.Errorf("unsupported .eh_frame pointer format %#x", format)
	}
	if len(*data) < size {
		return 0, fmt.Errorf("truncated .eh_frame pointer")
	}
	src := (*data)[:size]
	*data = (*data)[size:]
	switch format {
	case 0x02:
		return uint64(little.Uint16(src)), nil
	case 0x0a:
		return uint64(int16(little.Uint16(src))), nil
	case ehUdata4:
		return uint64(little.Uint32(src)), nil
	case ehSdata4:
		return uint64(int32(little.Uint32(src))), nil
	case ehAbsolute, 0x08:
		if pointerSize == 4 {
			value := little.Uint32(src)
			if format == 0x08 {
				return uint64(int32(value)), nil
			}
			return uint64(value), nil
		}
	}
	return little.Uint64(src), nil
}

func ciePointerEncoding(data []byte, pointerSize int) (byte, error) {
	if len(data) < 2 || (data[0] != 1 && data[0] != 3 && data[0] != 4) {
		return 0, fmt.Errorf("invalid or unsupported .eh_frame CIE version")
	}
	version := data[0]
	data = data[1:]
	end := 0
	for end < len(data) && data[end] != 0 {
		end++
	}
	if end == len(data) {
		return 0, fmt.Errorf("unterminated .eh_frame CIE augmentation")
	}
	augmentation := string(data[:end])
	data = data[end+1:]
	if version == 4 {
		if len(data) < 2 || int(data[0]) != pointerSize || data[1] != 0 {
			return 0, fmt.Errorf("unsupported .eh_frame CIE address or segment size")
		}
		data = data[2:]
	}
	for range 2 { // code and data alignment; only consume the LEBs
		if _, err := readEHLEB(&data); err != nil {
			return 0, err
		}
	}
	if version == 1 {
		if len(data) == 0 {
			return 0, fmt.Errorf("missing .eh_frame CIE return register")
		}
		data = data[1:]
	} else if _, err := readEHLEB(&data); err != nil {
		return 0, err
	}
	if augmentation == "" {
		return ehAbsolute, nil
	}
	if augmentation[0] != 'z' {
		return 0, fmt.Errorf("unsupported .eh_frame CIE augmentation %q", augmentation)
	}
	length, err := readEHLEB(&data)
	if err != nil || length > uint64(len(data)) {
		return 0, fmt.Errorf("invalid .eh_frame CIE augmentation length")
	}
	data = data[:length]
	encoding := byte(ehAbsolute)
	for _, char := range augmentation[1:] {
		switch char {
		case 'S':
			continue
		case 'L', 'P', 'R':
			if len(data) == 0 {
				return 0, fmt.Errorf("truncated .eh_frame CIE augmentation")
			}
			value := data[0]
			data = data[1:]
			if char == 'R' {
				encoding = value
			} else if char == 'P' {
				if value&0x70 == 0x50 {
					return 0, fmt.Errorf("unsupported aligned .eh_frame personality encoding")
				}
				if _, err := ehValue(&data, value&0xf, pointerSize); err != nil {
					return 0, err
				}
			}
		default:
			return 0, fmt.Errorf("unsupported .eh_frame CIE augmentation %q", augmentation)
		}
	}
	return encoding, nil
}

func (frames *ehFrame) writeHeader(header []byte, frameAddr, headerAddr uint64, pointerSize int, pie bool) error {
	type entry struct{ pc, fde uint64 }
	entries := make([]entry, 0, frames.count)
	cies := make(map[int]byte)
	_, err := walkFrames(frames.data, func(offset int, record []byte) error {
		id := little.Uint32(record)
		if id == 0 {
			encoding, err := ciePointerEncoding(record[4:], pointerSize)
			if err != nil {
				return fmt.Errorf("CIE at %#x: %w", offset, err)
			}
			cies[offset] = encoding
			return nil
		}
		encoding, ok := cies[offset+4-int(id)]
		if !ok {
			return fmt.Errorf("invalid .eh_frame CIE reference at %#x", offset)
		}
		data := record[4:]
		pc, err := ehValue(&data, encoding&0xf, pointerSize)
		if err != nil {
			return err
		}
		if _, err := ehValue(&data, encoding&0xf, pointerSize); err != nil { // address range
			return err
		}
		switch encoding & 0xf0 {
		case ehAbsolute:
			if pie {
				return fmt.Errorf("absolute .eh_frame FDE encoding is not supported in PIE")
			}
		case ehPCRel:
			pc += frameAddr + uint64(offset) + 8
		default:
			return fmt.Errorf("unsupported .eh_frame FDE encoding %#x", encoding)
		}
		entries = append(entries, entry{pc, frameAddr + uint64(offset)})
		return nil
	})
	if err != nil {
		return err
	}
	sort.SliceStable(entries, func(left, right int) bool { return entries[left].pc < entries[right].pc })
	copy(header, []byte{1, ehPCRel | ehSdata4, ehUdata4, ehDataRel | ehSdata4})
	putOffset := func(dst []byte, address, base uint64) error {
		value := int64(address - base)
		if value < math.MinInt32 || value > math.MaxInt32 {
			return fmt.Errorf(".eh_frame_hdr offset out of range")
		}
		little.PutUint32(dst, uint32(value))
		return nil
	}
	if err := putOffset(header[4:], frameAddr, headerAddr+4); err != nil {
		return err
	}
	little.PutUint32(header[8:], uint32(len(entries)))
	for index, entry := range entries {
		if err := putOffset(header[12+index*8:], entry.pc, headerAddr); err != nil {
			return err
		}
		if err := putOffset(header[16+index*8:], entry.fde, headerAddr); err != nil {
			return err
		}
	}
	return nil
}
