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

func TestARM64Executable(test *testing.T) {
	if runtime.GOOS != "linux" {
		test.Skip("requires Linux")
	}
	compiler := "aarch64-linux-gnu-gcc"
	var emulator string
	if runtime.GOARCH == "arm64" {
		compiler = "gcc"
	} else {
		var err error
		emulator, err = exec.LookPath("qemu-aarch64")
		if err != nil {
			test.Skip("requires qemu-aarch64")
		}
	}
	gcc, err := exec.LookPath(compiler)
	if err != nil {
		test.Skipf("requires %s", compiler)
	}
	run := func(args ...string) string {
		test.Helper()
		data, err := exec.Command(gcc, args...).CombinedOutput()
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
		run(append(flags, "-o", output, path)...)
		return output
	}
	command := func(binary, sysroot string) *exec.Cmd {
		if emulator != "" && sysroot != "" {
			return exec.Command(emulator, "-L", sysroot, binary)
		}
		if emulator != "" {
			return exec.Command(emulator, binary)
		}
		return exec.Command(binary)
	}
	checkELF := func(test *testing.T, path string, wantInterpreter bool) {
		test.Helper()
		file, err := goelf.Open(path)
		if err != nil {
			test.Fatal(err)
		}
		defer file.Close()
		if file.Machine != goelf.EM_AARCH64 || file.Type != goelf.ET_EXEC {
			test.Fatalf("wrong ELF machine or type: %v %v", file.Machine, file.Type)
		}
		var hasInterpreter bool
		for _, prog := range file.Progs {
			if prog.Type == goelf.PT_INTERP {
				hasInterpreter = true
			}
			if prog.Type == goelf.PT_LOAD && prog.Align != 0x10000 {
				test.Fatalf("unexpected LOAD alignment: %#x", prog.Align)
			}
		}
		if hasInterpreter != wantInterpreter {
			test.Fatalf("unexpected interpreter presence: %v", hasInterpreter)
		}
	}

	test.Run("static", func(test *testing.T) {
		start := compile("start.S", `
.text
.globl _start
_start:
    bl answer
    mov x8, #93
    svc #0
`, "-c")
		answer := compile("static.c", `
static volatile int value = 42;
int answer(void) { return value; }
`, "-c", "-fno-pic", "-fno-pie")
		binary := filepath.Join(dir, "static")
		if err := LinkExecutable(binary, []string{answer, start}, ExecutableOptions{}); err != nil {
			test.Fatal(err)
		}
		checkELF(test, binary, false)
		checkExitCode(test, command(binary, ""), 42)
	})

	test.Run("dynamic", func(test *testing.T) {
		crt := run("-print-file-name=crt1.o")
		libc := run("-print-file-name=libc.so.6")
		if crt == "crt1.o" || libc == "libc.so.6" {
			test.Skip("requires target glibc development files")
		}
		sysroot := filepath.Dir(filepath.Dir(filepath.Clean(libc)))
		if emulator != "" {
			if _, err := os.Stat(filepath.Join(sysroot, "lib", "ld-linux-aarch64.so.1")); err != nil {
				test.Skip("requires an ARM64 glibc sysroot")
			}
		}
		shared := compile("shared.c", "int number = 42; int answer(void) { return number; }", "-fPIC", "-shared", "-nostdlib")
		main := compile("main.c", `
extern int answer(void);
extern int number;
extern int puts(const char *);
static int *volatile pointer = &number;
int main(void) {
    if (answer() != 42 || number != 42 || *pointer != 42) return 1;
    puts("hello ARM64");
    return 0;
}
`, "-c", "-fPIC")
		binary := filepath.Join(dir, "dynamic")
		if err := LinkExecutable(binary, []string{crt, main, shared, libc}, ExecutableOptions{}); err != nil {
			test.Fatal(err)
		}
		checkELF(test, binary, true)
		if data, err := command(binary, sysroot).CombinedOutput(); err != nil || string(data) != "hello ARM64\n" {
			test.Fatalf("linked ARM64 program: %v\n%s", err, data)
		}
	})
}
