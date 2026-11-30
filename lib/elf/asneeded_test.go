package elf

import (
	goelf "debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestAsNeeded(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	dir := t.TempDir()
	build := func(name, assembly string, flags ...string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".S", []byte(assembly), 0600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-o", path, path + ".S"}, flags...)
		if data, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
			t.Fatalf("gcc %v: %v\n%s", args, err, data)
		}
		return path
	}
	start := build("start.o", `
.globl _start
.weak optional
_start:
    call required@PLT
    mov optional@GOTPCREL(%rip), %rcx
    test %rcx, %rcx
    setne %cl
    movzbl %cl, %edi
    add %eax, %edi
    mov $60, %eax
    syscall
`, "-c")
	needed := build("needed.so", ".globl required\n.type required, @function\nrequired: xor %eax, %eax; ret\n", "-shared", "-nostdlib")
	weak := build("weak.so", ".globl optional\noptional: ret\n", "-shared", "-nostdlib")
	unused := build("unused.so", ".globl unused\nunused: ret\n", "-shared", "-nostdlib")
	duplicate := build("duplicate.so", ".globl required\nrequired: mov $2, %eax; ret\n", "-shared", "-nostdlib")
	inputs := []string{start, unused, needed, weak, duplicate}
	check := func(path string, want []string) {
		t.Helper()
		file, err := goelf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if got, err := file.ImportedLibraries(); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("DT_NEEDED = %v (%v), want %v", got, err, want)
		}
	}
	defaults := filepath.Join(dir, "defaults")
	if err := LinkExecutable(defaults, inputs, ExecutableOptions{}); err != nil {
		t.Fatal(err)
	}
	check(defaults, inputs[1:])
	options := ExecutableOptions{AsNeeded: true}
	filtered := filepath.Join(dir, "filtered")
	if err := LinkExecutable(filtered, inputs, options); err != nil {
		t.Fatal(err)
	}
	check(filtered, []string{needed})
	if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err == nil {
		if output, err := exec.Command(filtered).CombinedOutput(); err != nil {
			t.Fatalf("run filtered binary: %v\n%s", err, output)
		}
	}
	if err := LinkExecutable(filtered, []string{needed, start}, options); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("a later object should not retain an earlier library: %v", err)
	}
	var files []*goelf.File
	options.LibraryPaths = make(map[*goelf.File]string)
	for _, path := range inputs {
		file, err := goelf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		files = append(files, file)
		options.LibraryPaths[file] = path
	}
	output, err := CreateExecutableWithOptions(files, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteExecutable(filtered, output); err != nil {
		t.Fatal(err)
	}
	check(filtered, []string{needed})
}
