package elf

import (
	goelf "debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCrossArchitectureUnwindHeader(t *testing.T) {
	for _, test := range []struct {
		name, assembler, emulator, code string
		args                            []string
		machine                         goelf.Machine
	}{
		{"i386", "as", "qemu-i386", "mov $1, %eax; xor %ebx, %ebx; int $0x80", []string{"--32"}, goelf.EM_386},
		{"aarch64", "aarch64-linux-gnu-as", "qemu-aarch64", "mov x8, #93; mov x0, #0; svc #0", nil, goelf.EM_AARCH64},
		{"arm", "arm-linux-gnueabihf-as", "qemu-arm", "mov r7, #1; mov r0, #0; svc #0", nil, goelf.EM_ARM},
	} {
		t.Run(test.name, func(t *testing.T) {
			assembler, err := exec.LookPath(test.assembler)
			if err != nil {
				t.Skipf("requires %s", test.assembler)
			}
			dir := t.TempDir()
			var objects []string
			for _, name := range []string{"_start", "second"} {
				source := ".section .text." + name + `,"ax"` + "\n.globl " + name + "\n" + name + ":\n.cfi_startproc\n" + test.code + "\n.cfi_endproc\n"
				if err := os.WriteFile(filepath.Join(dir, name+".s"), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
				object := filepath.Join(dir, name+".o")
				args := append(append([]string(nil), test.args...), "-o", object, filepath.Join(dir, name+".s"))
				if data, err := exec.Command(assembler, args...).CombinedOutput(); err != nil {
					t.Fatalf("assemble: %v\n%s", err, data)
				}
				objects = append(objects, object)
			}
			path := filepath.Join(dir, "program")
			if err := LinkExecutable(path, objects, ExecutableOptions{}); err != nil {
				t.Fatal(err)
			}
			file, err := goelf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if file.Machine != test.machine {
				t.Fatalf("unexpected machine %v", file.Machine)
			}
			symbols, err := file.Symbols()
			if err != nil {
				t.Fatal(err)
			}
			var foundStart bool
			for _, symbol := range symbols {
				foundStart = foundStart || symbol.Name == "_start" && symbol.Value == file.Entry && symbol.Section != goelf.SHN_UNDEF
			}
			if !foundStart {
				t.Fatal("missing _start in static symbol table")
			}
			header, frame := file.Section(".eh_frame_hdr"), file.Section(".eh_frame")
			if header == nil || frame == nil {
				t.Fatal("missing unwind sections")
			}
			found := false
			for _, prog := range file.Progs {
				found = found || prog.Type == goelf.PT_GNU_EH_FRAME && prog.Off == header.Offset && prog.Vaddr == header.Addr && prog.Filesz == header.Size
			}
			if !found {
				t.Fatal("missing GNU_EH_FRAME program header")
			}
			data, err := header.Data()
			if err != nil {
				t.Fatal(err)
			}
			if len(data) != 28 || little.Uint32(data[8:]) != 2 || indexedAddress(header.Addr+4, data[4:]) != frame.Addr {
				t.Fatalf("bad unwind header: %x", data)
			}
			for index, name := range []string{"_start", "second"} {
				entry := data[12+8*index:]
				want := file.Section(".text." + name).Addr
				if pc := indexedAddress(header.Addr, entry); pc != want {
					t.Fatalf("PC for %s = %#x, want %#x", name, pc, want)
				}
				fde := indexedAddress(header.Addr, entry[4:])
				if fde < frame.Addr || fde >= frame.Addr+frame.Size {
					t.Fatalf("FDE %#x outside .eh_frame", fde)
				}
			}
			if emulator, err := exec.LookPath(test.emulator); err == nil {
				if data, err := exec.Command(emulator, path).CombinedOutput(); err != nil {
					t.Fatalf("execute: %v\n%s", err, data)
				}
			}
		})
	}
}

func indexedAddress(base uint64, data []byte) uint64 {
	return base + uint64(int32(little.Uint32(data)))
}

func TestEHPointerWidth(t *testing.T) {
	for _, test := range []struct {
		size   int
		format byte
		want   uint64
	}{
		{4, ehAbsolute, 0xfffffffe},
		{8, ehAbsolute, 0xfffffffffffffffe},
		{4, 0x08, 0xfffffffffffffffe},
		{8, 0x08, 0xfffffffffffffffe},
	} {
		data := []byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		value, err := ehValue(&data, test.format, test.size)
		if err != nil || value != test.want || len(data) != 8-test.size {
			t.Fatalf("%d-byte pointer format %#x: got %#x, %d bytes left, %v", test.size, test.format, value, len(data), err)
		}
	}
}
