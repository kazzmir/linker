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

func TestLinkArchives(test *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		test.Skip("requires Linux x86-64")
	}
	for _, tool := range []string{"gcc", "ar"} {
		if _, err := exec.LookPath(tool); err != nil {
			test.Skipf("requires %s", tool)
		}
	}
	dir := test.TempDir()
	run := func(tool string, args ...string) {
		test.Helper()
		command := exec.Command(tool, args...)
		command.Dir = dir
		if data, err := command.CombinedOutput(); err != nil {
			test.Fatalf("%s %v: %v\n%s", tool, args, err, data)
		}
	}
	compile := func(name, source string) {
		test.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0600); err != nil {
			test.Fatal(err)
		}
		run("gcc", "-c", "-fPIC", "-fno-stack-protector", name, "-o", name+".o")
	}
	compile("start.S", `
.text
.globl _start
_start:
    call answer@PLT
    mov %eax, %edi
    mov $60, %eax
    syscall
`)
	compile("long_archive_helper_name.c", "int helper(void) { return 41; }")
	compile("answer.c", "extern int helper(void); int answer(void) { return helper() + 1; }")
	compile("unused.c", "extern int missing(void); int unused(void) { return missing(); }")
	// Put the helper first so resolving answer requires a second archive scan.
	run("ar", "rcs", "libanswer.a", "long_archive_helper_name.c.o", "answer.c.o", "unused.c.o")
	start := filepath.Join(dir, "start.S.o")
	archive := filepath.Join(dir, "libanswer.a")
	binaryPath := filepath.Join(dir, "program")
	if err := LinkExecutable(binaryPath, []string{archive, start}, ExecutableOptions{}); err == nil || !strings.Contains(err.Error(), "answer") {
		test.Fatalf("expected archive before object to leave answer unresolved, got %v", err)
	}
	check := func(test *testing.T, code int, libraries ...string) {
		test.Helper()
		file, err := goelf.Open(binaryPath)
		if err != nil {
			test.Fatal(err)
		}
		defer file.Close()
		needed, err := file.ImportedLibraries()
		if err != nil || strings.Join(needed, ",") != strings.Join(libraries, ",") {
			test.Fatalf("expected dependencies %v, got %v (%v)", libraries, needed, err)
		}
		var exitErr *exec.ExitError
		if err := exec.Command(binaryPath).Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != code {
			test.Fatalf("expected exit status %d, got %v", code, err)
		}
	}
	if err := LinkExecutable(binaryPath, []string{start, archive}, ExecutableOptions{}); err != nil {
		test.Fatal(err)
	}
	check(test, 42)

	test.Run("mixed", func(test *testing.T) {
		if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err != nil {
			test.Skip("requires the ELF interpreter")
		}
		compile("shared.c", "int helper(void) { return 50; }")
		run("gcc", "-shared", "-nostdlib", "-o", "libhelper.so", "shared.c.o")
		shared := filepath.Join(dir, "libhelper.so")
		run("ar", "rcs", "libwrapper.a", "answer.c.o", "unused.c.o")
		wrapper := filepath.Join(dir, "libwrapper.a")
		if err := LinkExecutable(binaryPath, []string{start, wrapper, shared}, ExecutableOptions{}); err != nil {
			test.Fatal(err)
		}
		check(test, 51, shared)
		// A preceding shared library already supplies helper; do not pull the
		// static helper from the archive even though it has a definition too.
		if err := LinkExecutable(binaryPath, []string{start, shared, archive}, ExecutableOptions{}); err != nil {
			test.Fatal(err)
		}
		check(test, 51, shared)
	})
}
