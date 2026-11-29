package elf

import (
	goelf "debug/elf"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func assembleFixture(test *testing.T, source string) *goelf.File {
	test.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		test.Skip("requires Linux x86-64")
	}
	nasm, err := exec.LookPath("nasm")
	if err != nil {
		test.Skip("requires nasm")
	}
	object := filepath.Join(test.TempDir(), "fixture.o")
	if data, err := exec.Command(nasm, "-f", "elf64", source, "-o", object).CombinedOutput(); err != nil {
		test.Fatalf("nasm: %v\n%s", err, data)
	}
	file, err := goelf.Open(object)
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { file.Close() })
	return file
}

func checkExitCode(test *testing.T, command *exec.Cmd, code int) {
	test.Helper()
	data, err := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != code {
		test.Fatalf("expected exit status %d, got %v\n%s", code, err, data)
	}
}

func testLinkAndRun(test *testing.T, exitCode int, inputs ...*goelf.File) {
	test.Helper()
	created, err := CreateExecutable(inputs)
	if err != nil {
		test.Fatal(err)
	}
	binaryPath := filepath.Join(test.TempDir(), "program")
	if err := WriteExecutable(binaryPath, created); err != nil {
		test.Fatal(err)
	}
	checkExitCode(test, exec.Command(binaryPath), exitCode)
}

func TestSimpleAsmExecutable(test *testing.T) {
	testLinkAndRun(test, 3, assembleFixture(test, "../../test/asm1/x.asm"))
}

func TestSimpleAsm2Executable(test *testing.T) {
	entry := assembleFixture(test, "../../test/asm2/x.asm")
	helper := assembleFixture(test, "../../test/asm2/y.asm")
	testLinkAndRun(test, 4, entry, helper)
}

func TestSimpleAsm3SharedLibrary(test *testing.T) {
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		test.Skip("requires gcc")
	}
	object := assembleFixture(test, "../../test/asm3/y.asm")
	created, err := CreateSharedLibrary([]*goelf.File{object})
	if err != nil {
		test.Fatal(err)
	}
	dir := test.TempDir()
	if err := WriteSharedLibrary(filepath.Join(dir, "liby.so"), created); err != nil {
		test.Fatal(err)
	}
	binaryPath := filepath.Join(dir, "program")
	command := exec.Command(gcc, "../../test/asm3/x.c", "-L"+dir, "-Wl,-rpath,"+dir, "-ly", "-o", binaryPath)
	if data, err := command.CombinedOutput(); err != nil {
		test.Fatalf("gcc: %v\n%s", err, data)
	}
	checkExitCode(test, exec.Command(binaryPath), 4)
}
