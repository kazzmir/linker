package elf

import (
	goelf "debug/elf"
	"encoding/binary"
	"errors"
	"io/ioutil"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func compareBytes(first, second []byte) int {
	common := min(len(first), len(second))
	for index := range common {
		if first[index] != second[index] {
			return index
		}
	}
	if len(first) != len(second) {
		return common
	}
	return -1
}

/* Load an elf file, write it back out, then compare the written elf file
 * to the original elf file and make sure they match byte for byte.
 */
func compareFiles(expected string, testing *testing.T) {
	testing.Helper()
	actual := filepath.Join(testing.TempDir(), "roundtrip")
	elfFile, err := goelf.Open(expected)
	if err != nil {
		testing.Fatalf("Could not open object file: %v", err)
	}

	defer elfFile.Close()

	output, err := os.Create(actual)
	if err != nil {
		testing.Fatalf("Could not create file: %v", err)
	}

	err = Write(convertElfFile(elfFile), output)
	output.Close()
	if err != nil {
		testing.Fatalf("Could not write elf to object file: %v", err)
	}

	originalData, err := ioutil.ReadFile(expected)
	if err != nil {
		testing.Fatalf("Could not read object file: %v", err)
	}

	writtenData, err := ioutil.ReadFile(actual)
	if err != nil {
		testing.Fatalf("Could not read object file: %v", err)
	}

	byteDifference := compareBytes(originalData, writtenData)
	if byteDifference != -1 {
		testing.Fatalf("%v and %v differ at byte 0x%x", expected, actual, byteDifference)
	}
}

func buildWriterFixture(test *testing.T, flags ...string) string {
	test.Helper()
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		test.Skip("requires gcc")
	}
	dir := test.TempDir()
	source := filepath.Join(dir, "fixture.c")
	if err := os.WriteFile(source, []byte("int main(void) { return 0; }\n"), 0600); err != nil {
		test.Fatal(err)
	}
	output := filepath.Join(dir, "fixture")
	args := append(flags, "-o", output, source)
	if data, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
		test.Fatalf("gcc: %v\n%s", err, data)
	}
	return output
}

type failingSectionHeaderWriter struct{ err error }

func (writer failingSectionHeaderWriter) Seek(int64, int) (int64, error) { return 0, nil }
func (writer failingSectionHeaderWriter) Write([]byte) (int, error)      { return 0, writer.err }

func TestWriteSectionHeaderFlushError(t *testing.T) {
	file := &ElfFile{Sections: []*ElfSection{
		newOutputSection(".shstrtab", goelf.SHT_STRTAB, 0, 1, 0, []byte("\x00.shstrtab\x00")),
	}}
	want := errors.New("write failed")
	if err := writeSectionHeader(file, ElfInfo{}, binary.LittleEndian, failingSectionHeaderWriter{want}); !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestWriteSectionHeaderRepeatedSuffix(t *testing.T) {
	file := &ElfFile{Sections: []*ElfSection{
		{Name: "suffix"}, {Name: "suffix"},
		newOutputSection(".shstrtab", goelf.SHT_STRTAB, 0, 1, 0, []byte("\x00prefixsuffix\x00suffix\x00.shstrtab\x00")),
	}}
	output, err := os.Create(filepath.Join(t.TempDir(), "headers"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if err := writeSectionHeader(file, ElfInfo{NameSection: 2}, binary.LittleEndian, output); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		var name [4]byte
		if _, err := output.ReadAt(name[:], int64(i)*40); err != nil {
			t.Fatal(err)
		}
		if got := binary.LittleEndian.Uint32(name[:]); got != 7 {
			t.Fatalf("header %d: name offset = %d, want first suffix at 7", i, got)
		}
	}
}

func TestSimpleObjectFile(test *testing.T) {
	compareFiles(buildWriterFixture(test, "-c"), test)
}

func TestExecutableDynamic(test *testing.T) {
	compareFiles(buildWriterFixture(test, "-fPIE", "-pie"), test)
}

func TestExecutableStatic(test *testing.T) {
	compareFiles(buildWriterFixture(test, "-static"), test)
}

func TestSystemLs(test *testing.T) {
	path, err := exec.LookPath("ls")
	if err != nil {
		test.Skip("requires ls")
	}
	compareFiles(path, test)
}

func TestSharedLibrary(test *testing.T) {
	compareFiles(buildWriterFixture(test, "-fPIC", "-shared"), test)
}
