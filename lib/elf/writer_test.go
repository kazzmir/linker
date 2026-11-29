package elf

import (
	goelf "debug/elf"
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
