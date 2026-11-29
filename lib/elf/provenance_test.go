package elf

import (
	goelf "debug/elf"
	"path/filepath"
	"testing"
)

func TestLinkerNote(test *testing.T) {
	input := assembleFixture(test, "../../test/asm1/x.asm")
	file, err := CreateExecutable([]*goelf.File{input})
	if err != nil {
		test.Fatal(err)
	}
	output := filepath.Join(test.TempDir(), "program")
	if err := WriteExecutable(output, file); err != nil {
		test.Fatal(err)
	}
	linked, err := goelf.Open(output)
	if err != nil {
		test.Fatal(err)
	}
	defer linked.Close()
	note := linked.Section(".note.go-linker")
	if note == nil || note.Type != goelf.SHT_NOTE || note.Addralign != 4 {
		test.Fatal("missing or invalid linker note section")
	}
	data, err := note.Data()
	if err != nil {
		test.Fatal(err)
	}
	if len(data) < 12 {
		test.Fatal("truncated linker note header")
	}
	ownerSize := uint64(linked.ByteOrder.Uint32(data))
	revisionSize := uint64(linked.ByteOrder.Uint32(data[4:]))
	revisionOffset := 12 + align(ownerSize, 4)
	if linked.ByteOrder.Uint32(data[8:]) != 1 || revisionOffset+align(revisionSize, 4) != uint64(len(data)) {
		test.Fatal("invalid linker note header")
	}
	if owner := string(data[12 : 12+ownerSize]); owner != "Go linker\x00" {
		test.Fatalf("wrong linker note owner: %q", owner)
	}
	if revision := string(data[revisionOffset : revisionOffset+revisionSize]); revision != linkerRevision()+"\x00" {
		test.Fatalf("wrong linker note revision: %q", revision)
	}
}
