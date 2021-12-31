package elf

import (
    "testing"
    "encoding/binary"
    "bytes"
    goelf "debug/elf"
)

func symbolType(binding goelf.SymBind, symbolType goelf.SymType) uint8 {
    return (uint8(binding) << 4) | uint8(symbolType)
}

func TestParseSymbolTable1(testing *testing.T){

    /*
     *  Num:    Value          Size Type    Bind   Vis      Ndx Name
     *    0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND 
     *    1: 0000000000401000     0 SECTION LOCAL  DEFAULT    1 
     *    2: 0000000000000000     0 FILE    LOCAL  DEFAULT  ABS x.asm
     *    3: 0000000000401000     0 NOTYPE  LOCAL  DEFAULT    1 _foobar
     *    4: 0000000000401001     0 NOTYPE  GLOBAL DEFAULT    1 _start
     *    5: 0000000000402000     0 NOTYPE  GLOBAL DEFAULT    1 __bss_start
     *    6: 0000000000402000     0 NOTYPE  GLOBAL DEFAULT    1 _edata
     *    7: 0000000000402000     0 NOTYPE  GLOBAL DEFAULT    1 _end
     */
    data := []byte{
        // each symbol is 24 (0x18) bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0xf1, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x01, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0f, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x1b, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x22, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    }

    if len(data) != 0xc0 {
        testing.Fatalf("Wrong number of bytes")
    }

    symbols := parseSymbols(data, binary.LittleEndian)
    if len(symbols) != 8 {
        testing.Fatalf("Did not parse 8 symbols, instead got %v", len(symbols))
    }

    expectedSymbols := []ElfSymbol{
        // 0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND 
        ElfSymbol{
            NameIndex: 0,
            Type: symbolType(goelf.STB_LOCAL, goelf.STT_NOTYPE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 0,
            Value: 0,
            Size: 0,
        },
        // *    1: 0000000000401000     0 SECTION LOCAL  DEFAULT    1 
        ElfSymbol{
            NameIndex: 0,
            Type: symbolType(goelf.STB_LOCAL, goelf.STT_SECTION),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 1,
            Value: 0x401000,
            Size: 0,
        },
        // *    2: 0000000000000000     0 FILE    LOCAL  DEFAULT  ABS x.asm
        ElfSymbol{
            NameIndex: 1,
            Type: symbolType(goelf.STB_LOCAL, goelf.STT_FILE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: uint16(goelf.SHN_ABS),
            Value: 0,
            Size: 0,
        },
        // *    3: 0000000000401000     0 NOTYPE  LOCAL  DEFAULT    1 _foobar
        ElfSymbol{
            NameIndex: 0x7,
            Type: symbolType(goelf.STB_LOCAL, goelf.STT_NOTYPE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 1,
            Value: 0x401000,
            Size: 0,
        },
        // *    4: 0000000000401001     0 NOTYPE  GLOBAL DEFAULT    1 _start
        ElfSymbol{
            NameIndex: 0x14,
            Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 1,
            Value: 0x401001,
            Size: 0,
        },
        // *    5: 0000000000402000     0 NOTYPE  GLOBAL DEFAULT    1 __bss_start
        ElfSymbol{
            NameIndex: 0xf,
            Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 1,
            Value: 0x402000,
            Size: 0,
        },
        // *    6: 0000000000402000     0 NOTYPE  GLOBAL DEFAULT    1 _edata
        ElfSymbol{
            NameIndex: 0x1b,
            Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 1,
            Value: 0x402000,
            Size: 0,
        },
        // *    7: 0000000000402000     0 NOTYPE  GLOBAL DEFAULT    1 _end
        ElfSymbol{
            NameIndex: 0x22,
            Type: symbolType(goelf.STB_GLOBAL, goelf.STT_NOTYPE),
            Visibility: uint8(goelf.STV_DEFAULT),
            SectionIndex: 1,
            Value: 0x402000,
            Size: 0,
        },
    }

    for i, expected := range expectedSymbols {
        if symbols[i] != expected {
            testing.Fatalf("Symbol %v had unexpected value: %+v vs expected %+v", i, symbols[i], expected)
        }
    }

    serialized, err := writeSymbols(expectedSymbols, binary.LittleEndian)
    if err != nil {
        testing.Fatalf("Could not serialize symbols: %v", err)
    }

    if bytes.Compare(serialized, data) != 0 {
        testing.Fatalf("Serialized symbols is not equal to the original value. actual=%v vs expected=%v", serialized, data)
    }
}
