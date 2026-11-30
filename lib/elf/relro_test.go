package elf

import (
	goelf "debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestExecutableRELRO(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err != nil {
		t.Skip("requires the glibc interpreter")
	}
	dir := t.TempDir()
	source, object := filepath.Join(dir, "start.S"), filepath.Join(dir, "start.o")
	if err := os.WriteFile(source, []byte(`
.globl _start
_start:
    # Mutate ordinary data and BSS and check the RELRO pointer was relocated.
    movl $42, mutable(%rip)
    movl $23, scratch(%rip)
    mov pointer(%rip), %rax
    cmpl $42, (%rax)
    jne fail
    cmpl $23, scratch(%rip)
    jne fail
    cmpq $1, (%rsp)
    je success
    movq $0, pointer(%rip)
success:
    xor %edi, %edi
    jmp exit
fail:
    mov $1, %edi
exit:
    mov $60, %eax
    syscall
.section .data.rel.ro.example,"aw",@progbits
pointer: .quad mutable
.data
mutable: .long 0
.bss
scratch: .skip 4
`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(gcc, "-c", "-o", object, source).CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}
	for _, test := range []struct {
		name      string
		options   ExecutableOptions
		protected bool
	}{
		{"pie", ExecutableOptions{PIE: true}, true},
		{"disabled", ExecutableOptions{PIE: true, NoRELRO: true}, false},
		{"static", ExecutableOptions{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(dir, test.name)
			if err := LinkExecutable(path, []string{object}, test.options); err != nil {
				t.Fatal(err)
			}
			file, err := goelf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			var relro *goelf.Prog
			for _, prog := range file.Progs {
				if prog.Type == goelf.PT_GNU_RELRO {
					relro = prog
				}
			}
			if (relro != nil) != test.protected {
				t.Fatalf("unexpected PT_GNU_RELRO: %v", relro)
			}
			if relro != nil {
				end := relro.Vaddr + relro.Memsz
				page := uint64(os.Getpagesize())
				if relro.Vaddr%page != 0 || relro.Memsz == 0 || end%page != 0 {
					t.Fatalf("unaligned RELRO: %+v", relro.ProgHeader)
				}
				for _, name := range []string{".data.rel.ro.example", ".dynamic"} {
					section := file.Section(name)
					if section == nil || section.Addr < relro.Vaddr || section.Addr+section.Size > end {
						t.Fatalf("%s is outside RELRO", name)
					}
				}
				for _, name := range []string{".data", ".bss"} {
					if section := file.Section(name); section == nil || section.Addr < end {
						t.Fatalf("%s overlaps RELRO", name)
					}
				}
			}
			if output, err := exec.Command(path).CombinedOutput(); err != nil {
				t.Fatalf("run without protected write: %v\n%s", err, output)
			}
			command := exec.Command(path, "write")
			command.Dir = dir
			output, err := command.CombinedOutput()
			if !test.protected {
				if err != nil {
					t.Fatalf("run with unprotected write: %v\n%s", err, output)
				}
				return
			}
			if failure, ok := err.(*exec.ExitError); !ok || failure.Sys().(syscall.WaitStatus).Signal() != syscall.SIGSEGV {
				t.Fatalf("protected write should fault: %v\n%s", err, output)
			}
		})
	}
}
