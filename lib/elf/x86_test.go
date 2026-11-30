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

func TestX86Executable(test *testing.T) {
	if runtime.GOOS != "linux" {
		test.Skip("requires Linux")
	}
	emulator, err := exec.LookPath("qemu-i386")
	if err != nil {
		test.Skip("requires qemu-i386")
	}
	compiler := "i686-linux-gnu-gcc"
	var mode []string
	if _, err := exec.LookPath(compiler); err != nil {
		if runtime.GOARCH != "amd64" {
			test.Skip("requires i686-linux-gnu-gcc")
		}
		compiler = "gcc"
		mode = []string{"-m32"}
		if _, err := exec.LookPath(compiler); err != nil {
			test.Skip("requires multilib GCC")
		}
	}
	gcc := func(args ...string) string {
		test.Helper()
		data, err := exec.Command(compiler, append(append([]string(nil), mode...), args...)...).CombinedOutput()
		if err != nil {
			test.Fatalf("%s %v: %v\n%s", compiler, args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	dir := test.TempDir()
	compile := func(name, source string, flags ...string) string {
		test.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			test.Fatal(err)
		}
		output := path + ".elf"
		gcc(append(flags, "-o", output, path)...)
		return output
	}
	start := compile("start.S", `
.text
.globl _start
_start:
    call answer
    mov %eax, %ebx
    mov $1, %eax
    int $0x80
`, "-c")
	answer := compile("answer.c", "static volatile int number = 42; int answer(void) { return number; }", "-c", "-fno-pic", "-fno-pie")
	static := filepath.Join(dir, "static")
	if err := LinkExecutable(static, []string{answer, start}, ExecutableOptions{}); err != nil {
		test.Fatal(err)
	}
	checkExitCode(test, exec.Command(emulator, static), 42)

	test.Run("dynamic", func(test *testing.T) {
		crt := gcc("-print-file-name=crt1.o")
		libc := gcc("-print-file-name=libc.so.6")
		loader := gcc("-print-file-name=ld-linux.so.2")
		if crt == "crt1.o" || libc == "libc.so.6" || loader == "ld-linux.so.2" {
			test.Skip("requires i386 glibc development files")
		}
		shared := compile("shared.c", "int numbers[] = {0, 42}; int shared(void) { return numbers[1]; }", "-fPIC", "-shared", "-nostdlib")
		main := compile("main.c", `
extern int shared(void);
extern int numbers[];
extern int puts(const char *);
static int *volatile pointer = numbers + 1;
int main(void) {
    if (shared() != 42 || numbers[1] != 42 || *pointer != 42) return 1;
    puts("hello i386");
    return 0;
}
`, "-c", "-fPIC")
		binary := filepath.Join(dir, "dynamic")
		if err := LinkExecutable(binary, []string{crt, main, shared, libc}, ExecutableOptions{}); err != nil {
			test.Fatal(err)
		}
		file, err := goelf.Open(binary)
		if err != nil {
			test.Fatal(err)
		}
		defer file.Close()
		if file.Class != goelf.ELFCLASS32 || file.Machine != goelf.EM_386 || file.Section(".rel.dyn") == nil {
			test.Fatal("missing i386 ELF32 dynamic metadata")
		}
		var interpreter string
		for _, prog := range file.Progs {
			if prog.Type == goelf.PT_INTERP {
				data := make([]byte, prog.Filesz)
				if _, err := prog.ReadAt(data, 0); err != nil {
					test.Fatal(err)
				}
				interpreter = strings.TrimRight(string(data), "\x00")
			}
		}
		if interpreter != "/lib/ld-linux.so.2" {
			test.Fatalf("unexpected i386 interpreter %q", interpreter)
		}
		// Construct just the interpreter path in QEMU's prefix; find libc
		// explicitly to support both the cross and multilib directory layouts.
		prefix := filepath.Join(dir, "sysroot")
		if err := os.MkdirAll(filepath.Join(prefix, "lib"), 0700); err != nil {
			test.Fatal(err)
		}
		if err := os.Symlink(loader, filepath.Join(prefix, "lib", "ld-linux.so.2")); err != nil {
			test.Fatal(err)
		}
		command := exec.Command(emulator, "-L", prefix, "-E", "LD_LIBRARY_PATH="+filepath.Dir(libc), binary)
		if data, err := command.CombinedOutput(); err != nil || string(data) != "hello i386\n" {
			test.Fatalf("linked i386 program: %v\n%s", err, data)
		}
	})
}
