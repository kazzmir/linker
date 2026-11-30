package elf

import (
	"bytes"
	"crypto/sha1"
	goelf "debug/elf"
	"os"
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
	if linked.Section(buildIDName) != nil {
		test.Fatal("build ID should be opt-in")
	}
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

func TestGNUBuildID(t *testing.T) {
	input := assembleFixture(t, "../../test/asm1/x.asm")
	link := func(name string, addressBias uint64) []byte {
		t.Helper()
		file, err := CreateExecutable([]*goelf.File{input})
		if err != nil {
			t.Fatal(err)
		}
		file.Entry += addressBias
		path := filepath.Join(t.TempDir(), name)
		if err := writeExecutable(path, file, true); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		linked, err := goelf.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		note := linked.Section(buildIDName)
		if note == nil || note.Type != goelf.SHT_NOTE || note.Addralign != 4 || linked.Section(linkerNoteName) == nil {
			t.Fatal("expected both GNU and linker revision notes")
		}
		body, err := note.Data()
		if err != nil {
			t.Fatal(err)
		}
		order := linked.ByteOrder
		if len(body) != buildIDDescOffset+sha1.Size || order.Uint32(body) != 4 || order.Uint32(body[4:]) != sha1.Size ||
			order.Uint32(body[8:]) != ntGNUBuildID || string(body[12:16]) != "GNU\x00" {
			t.Fatalf("invalid GNU build ID note: %x", body)
		}
		clear(data[note.Offset+buildIDDescOffset : note.Offset+note.Size])
		want := sha1.Sum(data)
		if !bytes.Equal(body[buildIDDescOffset:], want[:]) {
			t.Fatalf("build ID = %x, want %x", body[buildIDDescOffset:], want)
		}
		return body[buildIDDescOffset:]
	}
	first, second := link("first", 0), link("second", 0)
	if !bytes.Equal(first, second) {
		t.Fatal("build ID depends on output filename")
	}
	if bytes.Equal(first, link("changed", 1)) {
		t.Fatal("changed entry point did not change build ID")
	}
}
