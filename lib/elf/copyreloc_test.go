package elf

import (
	goelf "debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExecutableCopyRelocation(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err != nil {
		t.Skip("requires glibc interpreter")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	dir := t.TempDir()
	source := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	build := func(name string, flags ...string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		args := append([]string{"-o", path}, flags...)
		if data, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
			t.Fatalf("gcc: %v\n%s", err, data)
		}
		return path
	}
	library := build("source.so", "-shared", "-nostdlib", "-fPIC", "-Wl,--version-script="+source("versions", "V1 { };\n"), source("library.c", `
int value __attribute__((aligned(64))) = 41;
__asm__(".symver value,counter@@V1");
extern int counter;
extern int counter_alias __attribute__((alias("value")));
int advance(void) { return ++counter_alias; }
__attribute__((visibility("protected"))) int protected_data = 2;
`))
	// Plan both a GOT reference and an absolute pointer before seeing the
	// non-PIC input that requires the copy. All references must agree.
	pointers := build("pointers.o", "-c", source("pointers.S", `
.globl get
get: mov counter@GOTPCREL(%rip), %rax; ret
.data
.globl pointer
pointer: .quad counter
`))
	start := build("start.o", "-c", "-fno-pic", "-fno-pie", source("start.S", `
.globl _start
_start:
    call get
    cmp $counter, %rax
    jne fail
    cmp pointer(%rip), %rax
    jne fail
    cmpl $41, counter(%rip)
    jne fail
    call advance@PLT
    cmpl $42, counter(%rip)
    jne fail
    xor %edi, %edi
    jmp exit
fail:
    mov $1, %edi
exit:
    mov $60, %eax
    syscall
`))
	path := filepath.Join(dir, "app")
	if err := LinkExecutable(path, []string{pointers, start, library}, ExecutableOptions{}); err != nil {
		t.Fatal(err)
	}
	file, err := goelf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	symbols, err := file.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	data, err := file.Section(".rela.dyn").Data()
	if err != nil {
		t.Fatal(err)
	}
	var copies int
	for len(data) >= 24 {
		info := little.Uint64(data[8:])
		if goelf.R_TYPE64(info) == uint32(goelf.R_X86_64_COPY) {
			index := int(goelf.R_SYM64(info))
			if index == 0 || index > len(symbols) {
				t.Fatalf("invalid copy symbol index %d", index)
			}
			symbol := symbols[index-1]
			if symbol.Name != "counter" || symbol.Section == goelf.SHN_UNDEF || symbol.Size != 4 ||
				symbol.Value%64 != 0 || symbol.Value != little.Uint64(data) || symbol.Version != "V1" {
				t.Fatalf("invalid copy symbol: %+v", symbol)
			}
			copies++
		}
		data = data[24:]
	}
	var counterAddress, aliasAddress uint64
	for _, symbol := range symbols {
		if symbol.Name == "counter" {
			counterAddress = symbol.Value
		}
		if symbol.Name == "counter_alias" {
			aliasAddress = symbol.Value
		}
	}
	if counterAddress == 0 || counterAddress != aliasAddress {
		t.Fatalf("copy aliases do not share storage: %#x and %#x", counterAddress, aliasAddress)
	}
	if copies != 1 {
		t.Fatalf("got %d copy relocations, want 1", copies)
	}
	if output, err := exec.Command(path).CombinedOutput(); err != nil {
		t.Fatalf("run with copy relocation: %v\n%s", err, output)
	}
	protected := build("protected.o", "-c", source("protected.S", ".globl _start\n_start: mov protected_data(%rip), %eax; ret\n"))
	if err := LinkExecutable(path, []string{protected, library}, ExecutableOptions{}); err == nil || !strings.Contains(err.Error(), "non-preemptible") {
		t.Fatalf("expected rejection of protected data, got %v", err)
	}
}
