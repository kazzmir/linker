package elf

import (
	goelf "debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestNonPICFunctionAddress(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err != nil {
		t.Skip("requires the glibc interpreter")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	dir := t.TempDir()
	build := func(name, source string, flags ...string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".S", []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-o", path, path + ".S"}, flags...)
		if output, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
			t.Fatalf("gcc: %v\n%s", err, output)
		}
		return path
	}
	library := build("provider.so", `
.globl answer, provider_pointer
.type answer,@function
.type provider_pointer,@function
answer: mov $42, %eax; ret
provider_pointer: mov answer@GOTPCREL(%rip), %rax; ret
`, "-shared", "-nostdlib")
	pointers := build("pointers.o", `
.globl pointer
.data
pointer: .quad answer
`, "-c")
	start := build("start.o", `
.globl _start
_start:
    mov $answer, %ebx
    cmp pointer(%rip), %rbx
    jne fail
    cmp answer@GOTPCREL(%rip), %rbx
    jne fail
    lea answer(%rip), %rcx
    cmp %rcx, %rbx
    jne fail
    call provider_pointer@PLT
    cmp %rax, %rbx
    jne fail
    call *%rbx
    cmp $42, %eax
    jne fail
    call answer@PLT
    cmp $42, %eax
    jne fail
    xor %edi, %edi
    jmp exit
fail:
    mov $1, %edi
exit:
    mov $60, %eax
    syscall
`, "-c", "-fno-pie", "-fno-pic")
	path := filepath.Join(dir, "app")
	if err := LinkExecutable(path, []string{pointers, start, library}, ExecutableOptions{}); err != nil {
		t.Fatal(err)
	}
	file, err := goelf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	plt, relocs := file.Section(".plt"), file.Section(".rela.plt")
	if plt == nil || relocs == nil {
		t.Fatal("missing canonical PLT metadata")
	}
	data, err := relocs.Data()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 24 {
		t.Fatalf("expected one jump relocation, got %d bytes", len(data))
	}
	info := little.Uint64(data[8:])
	symbols, err := file.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	index := int(goelf.R_SYM64(info))
	if goelf.R_TYPE64(info) != uint32(goelf.R_X86_64_JMP_SLOT) || index == 0 || index > len(symbols) {
		t.Fatalf("unexpected canonical PLT relocation: %#x", info)
	}
	symbol := symbols[index-1]
	if symbol.Name != "answer" || symbol.Section != goelf.SHN_UNDEF || symbol.Value < plt.Addr || symbol.Value >= plt.Addr+plt.Size {
		t.Fatalf("unexpected canonical PLT symbol: %+v", symbol)
	}
	if output, err := exec.Command(path).CombinedOutput(); err != nil {
		t.Fatalf("run with canonical PLT: %v\n%s", err, output)
	}
}
