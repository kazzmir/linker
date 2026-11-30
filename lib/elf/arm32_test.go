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

func TestARM32Executable(test *testing.T) {
	if runtime.GOOS != "linux" {
		test.Skip("requires Linux")
	}
	for _, tool := range []string{"arm-linux-gnueabihf-gcc", "qemu-arm"} {
		if _, err := exec.LookPath(tool); err != nil {
			test.Skipf("requires %s", tool)
		}
	}
	dir := test.TempDir()
	gcc := func(args ...string) string {
		test.Helper()
		data, err := exec.Command("arm-linux-gnueabihf-gcc", args...).CombinedOutput()
		if err != nil {
			test.Fatalf("gcc %v: %v\n%s", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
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
.syntax unified
.thumb
.text
.globl _start
.thumb_func
_start:
    bl answer
    movs r7, #1
    svc #0
`, "-c")
	answer := compile("answer.c", `
static volatile int value = 42;
extern int helper(void);
int answer(void) { return value + helper(); }
`, "-c", "-marm", "-fno-pic", "-fno-pie")
	helper := compile("helper.c", "int helper(void) { return 0; }", "-c", "-mthumb")
	static := filepath.Join(dir, "static")
	if err := LinkExecutable(static, []string{answer, helper, start}, ExecutableOptions{}); err != nil {
		test.Fatal(err)
	}
	checkExitCode(test, exec.Command("qemu-arm", static), 42)

	test.Run("dynamic", func(test *testing.T) {
		crt := gcc("-print-file-name=crt1.o")
		libc := gcc("-print-file-name=libc.so.6")
		if crt == "crt1.o" || libc == "libc.so.6" {
			test.Skip("requires ARM hard-float glibc development files")
		}
		sysroot := filepath.Dir(filepath.Dir(filepath.Clean(libc)))
		if _, err := os.Stat(filepath.Join(sysroot, "lib", "ld-linux-armhf.so.3")); err != nil {
			test.Skip("requires an ARM hard-float glibc sysroot")
		}
		shared := compile("shared.c", "int numbers[] = {0, 42}; int shared(void) { return numbers[1]; }", "-mthumb", "-fPIC", "-shared", "-nostdlib")
		main := compile("main.c", `
extern int shared(void);
extern int numbers[];
extern int puts(const char *);
static int *volatile pointer = numbers + 1;
int main(void) {
    if (shared() != 42 || numbers[1] != 42 || *pointer != 42) return 1;
    puts("hello ARM32");
    return 0;
}
`, "-c", "-marm", "-fPIC")
		binary := filepath.Join(dir, "dynamic")
		if err := LinkExecutable(binary, []string{crt, main, shared, libc}, ExecutableOptions{}); err != nil {
			test.Fatal(err)
		}
		file, err := goelf.Open(binary)
		if err != nil {
			test.Fatal(err)
		}
		defer file.Close()
		if file.Class != goelf.ELFCLASS32 || file.Machine != goelf.EM_ARM || file.Section(".rel.dyn") == nil {
			test.Fatal("missing ARM ELF32 dynamic metadata")
		}
		data, err := exec.Command("qemu-arm", "-L", sysroot, binary).CombinedOutput()
		if err != nil || string(data) != "hello ARM32\n" {
			test.Fatalf("linked ARM32 program: %v\n%s", err, data)
		}
	})
}
