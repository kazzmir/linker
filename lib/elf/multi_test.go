package elf

import (
	goelf "debug/elf"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMultipleStaticObjects(test *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		test.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		test.Skip("requires gcc")
	}
	dir := test.TempDir()
	compile := func(name, source string) *goelf.File {
		test.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			test.Fatal(err)
		}
		object := path + ".o"
		if output, err := exec.Command(gcc, "-c", "-O2", "-ffreestanding", "-fno-pic", "-fno-pie", "-fno-stack-protector", "-ffunction-sections", "-fdata-sections", path, "-o", object).CombinedOutput(); err != nil {
			test.Fatalf("compile %s: %v\n%s", name, err, output)
		}
		file, err := goelf.Open(object)
		if err != nil {
			test.Fatal(err)
		}
		test.Cleanup(func() { file.Close() })
		return file
	}
	start := compile("start.S", `
.text
.globl _start
_start:
    call result@PLT
    mov %eax, %edi
    mov $60, %eax
    syscall
`)
	caller := compile("caller.c", `
extern int compute(int);
extern volatile int shared;
static volatile int offset = 5;
int result(void) { return compute(offset) + shared; }
`)
	callee := compile("callee.c", `
volatile int shared = 11;
static volatile int offset = 26;
static volatile char scratch[8192];
int compute(int input) {
    if (scratch[8191] != 0) return -1;
    scratch[8191] = 1;
    return input + offset;
}
`)
	if _, err := CreateExecutable([]*goelf.File{start, caller}); err == nil || !strings.Contains(err.Error(), "undefined or unsupported symbol") {
		test.Fatalf("expected an unresolved reference error, got %v", err)
	}
	if _, err := CreateExecutable([]*goelf.File{start, caller, callee, callee}); err == nil || !strings.Contains(err.Error(), "multiple definitions") {
		test.Fatalf("expected a duplicate definition error, got %v", err)
	}
	// Put the entry point last to verify resolution is independent of input order.
	linked, err := CreateExecutable([]*goelf.File{callee, caller, start})
	if err != nil {
		test.Fatal(err)
	}
	for _, prog := range linked.Progs {
		if prog.Type == goelf.PT_DYNAMIC || prog.Type == goelf.PT_INTERP {
			test.Fatalf("static output contains %s", prog.Type)
		}
	}
	binaryPath := filepath.Join(dir, "result")
	if err := WriteExecutable(binaryPath, linked); err != nil {
		test.Fatal(err)
	}
	var exitErr *exec.ExitError
	if err := exec.Command(binaryPath).Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
		test.Fatalf("expected exit status 42, got %v", err)
	}
}
