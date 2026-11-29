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

func TestDynamicExecutable(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	interpreter := "/lib64/ld-linux-x86-64.so.2"
	if _, err := os.Stat(interpreter); err != nil {
		t.Skip("requires the glibc interpreter")
	}
	run := func(args ...string) string {
		t.Helper()
		data, err := exec.Command(gcc, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("gcc %v: %v\n%s", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	open := func(path string) *goelf.File {
		t.Helper()
		file, err := goelf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}
	crt1Path, libcPath := run("-print-file-name=crt1.o"), run("-print-file-name=libc.so.6")
	if crt1Path == "crt1.o" || libcPath == "libc.so.6" {
		t.Skip("requires glibc development files")
	}
	crt1, libc := open(crt1Path), open(libcPath)
	dir := t.TempDir()
	writeSource := func(name, source string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	libPath := filepath.Join(dir, "libanswer.so")
	run("-fPIC", "-shared", "-nostdlib", "-o", libPath, writeSource("answer.c", "int answer(void) { return 42; }"))
	lib := open(libPath)
	mainSource := writeSource("x.c", `
extern int puts(const char *);
extern int answer(void);
static volatile int initialized = 42;
static volatile char bss[8192];
int main(int argc, char **argv) {
    if (argc != 2 || bss[8191] != 0 || answer() != initialized)
        return 1;
    bss[8191] = 1;
    puts(argv[1]);
    return 0;
}`)
	objectPath := filepath.Join(dir, "x.o")
	run("-c", "-fPIE", "-fplt", "-o", objectPath, mainSource)
	object := open(objectPath)
	if _, err := CreateExecutable([]*goelf.File{object, libc}); err == nil || !strings.Contains(err.Error(), "_start") {
		t.Fatalf("expected missing entry point error, got %v", err)
	}
	if _, err := CreateExecutable([]*goelf.File{crt1, object, libc}); err == nil || !strings.Contains(err.Error(), "answer") {
		t.Fatalf("expected unresolved import error, got %v", err)
	}
	out, err := CreateExecutableWithOptions([]*goelf.File{crt1, object, lib, libc}, ExecutableOptions{
		Interpreter:  interpreter,
		LibraryPaths: map[*goelf.File]string{lib: libPath},
	})
	if err != nil {
		t.Fatal(err)
	}
	x := filepath.Join(dir, "x")
	if err := WriteExecutable(x, out); err != nil {
		t.Fatal(err)
	}
	linked := open(x)
	if got, err := linked.ImportedLibraries(); err != nil || !reflect.DeepEqual(got, []string{libPath, "libc.so.6"}) {
		t.Fatalf("unexpected DT_NEEDED entries: %v (%v)", got, err)
	}
	var hasInterp, hasDynamic bool
	for _, p := range linked.Progs {
		hasInterp = hasInterp || p.Type == goelf.PT_INTERP
		hasDynamic = hasDynamic || p.Type == goelf.PT_DYNAMIC
	}
	if !hasInterp || !hasDynamic || linked.Section(".rela.dyn") == nil || linked.Section(".plt") == nil {
		t.Fatal("missing dynamic loading metadata")
	}
	if got, err := exec.Command(x, "hello from libc").CombinedOutput(); err != nil || string(got) != "hello from libc\n" {
		t.Fatalf("linked program: %v, output %q", err, got)
	}
}
