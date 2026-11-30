package elf

import (
	goelf "debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestDynamicExecutable(test *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		test.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		test.Skip("requires gcc")
	}
	interpreter := "/lib64/ld-linux-x86-64.so.2"
	if _, err := os.Stat(interpreter); err != nil {
		test.Skip("requires the glibc interpreter")
	}
	run := func(args ...string) string {
		test.Helper()
		data, err := exec.Command(gcc, args...).CombinedOutput()
		if err != nil {
			test.Fatalf("gcc %v: %v\n%s", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	open := func(path string) *goelf.File {
		test.Helper()
		file, err := goelf.Open(path)
		if err != nil {
			test.Fatal(err)
		}
		test.Cleanup(func() { file.Close() })
		return file
	}
	crt1Path, libcPath := run("-print-file-name=crt1.o"), run("-print-file-name=libc.so.6")
	if crt1Path == "crt1.o" || libcPath == "libc.so.6" {
		test.Skip("requires glibc development files")
	}
	crt1, libc := open(crt1Path), open(libcPath)
	dir := test.TempDir()
	writeSource := func(name, source string) string {
		test.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			test.Fatal(err)
		}
		return path
	}
	libPath := filepath.Join(dir, "libanswer.so")
	versionScript := writeSource("answer.map", "OLD { }; NEW { } OLD;\n")
	run("-fPIC", "-shared", "-nostdlib", "-Wl,--version-script="+versionScript, "-o", libPath, writeSource("answer.c", `
int old_answer(void) { return 1; }
int new_answer(void) { return 42; }
__asm__(".symver old_answer,answer@OLD");
__asm__(".symver new_answer,answer@@NEW");
int numbers[] = {1, 42};
`))
	lib := open(libPath)
	mainSource := writeSource("x.c", `
extern int puts(const char *);
extern int answer(void);
extern int numbers[];
static int (*volatile imported_call)(void) = answer;
static int *volatile imported_data = numbers + 1;
static volatile int initialized = 42;
static volatile int *volatile local_data = &initialized;
static volatile char bss[8192];
static _Thread_local volatile int tls_initialized __attribute__((aligned(64))) = 7;
static _Thread_local volatile int tls_zero;
static int constructor_order;
__attribute__((constructor(300))) static void later(void) {
    constructor_order = constructor_order * 10 + 2;
}
__attribute__((constructor(200))) static void earlier(void) {
    constructor_order = constructor_order * 10 + 1;
}
__attribute__((destructor)) static void finish(void) { puts("finished"); }
int main(int argc, char **argv) {
    if (argc != 2 || bss[8191] != 0 || answer() != initialized ||
        imported_call() != initialized || *imported_data != initialized || local_data != &initialized)
        return 1;
    if (tls_initialized != 7 || tls_zero != 0 || constructor_order != 12)
        return 2;
    tls_zero = tls_initialized;
    bss[8191] = 1;
    puts(argv[1]);
    return 0;
}`)
	objectPath := filepath.Join(dir, "x.o")
	run("-c", "-g", "-fPIE", "-fplt", "-ftls-model=local-exec", "-o", objectPath, mainSource)
	object := open(objectPath)
	if _, err := CreateExecutable([]*goelf.File{object, libc}); err == nil || !strings.Contains(err.Error(), "_start") {
		test.Fatalf("expected missing entry point error, got %v", err)
	}
	if _, err := CreateExecutable([]*goelf.File{crt1, object, libc}); err == nil || !strings.Contains(err.Error(), "answer") {
		test.Fatalf("expected unresolved import error, got %v", err)
	}
	out, err := CreateExecutableWithOptions([]*goelf.File{crt1, object, lib, libc}, ExecutableOptions{
		Interpreter:  interpreter,
		LibraryPaths: map[*goelf.File]string{lib: libPath},
	})
	if err != nil {
		test.Fatal(err)
	}
	binaryPath := filepath.Join(dir, "x")
	if err := WriteExecutable(binaryPath, out); err != nil {
		test.Fatal(err)
	}
	linked := open(binaryPath)
	if got, err := linked.ImportedLibraries(); err != nil || !reflect.DeepEqual(got, []string{libPath, "libc.so.6"}) {
		test.Fatalf("unexpected DT_NEEDED entries: %v (%v)", got, err)
	}
	imports, err := linked.DynamicSymbols()
	if err != nil {
		test.Fatal(err)
	}
	symtab := linked.Section(".symtab")
	if symtab == nil || int(symtab.Link) >= len(linked.Sections) || linked.Sections[symtab.Link].Name != ".strtab" || symtab.Flags&goelf.SHF_ALLOC != 0 {
		test.Fatal("missing or invalid .symtab/.strtab")
	}
	all, err := linked.Symbols()
	if err != nil {
		test.Fatal(err)
	}
	byName := make(map[string]goelf.Symbol)
	for index, symbol := range all {
		if local := goelf.ST_BIND(symbol.Info) == goelf.STB_LOCAL; local != (uint32(index+1) < symtab.Info) {
			test.Fatalf("wrong local-symbol boundary for %s", symbol.Name)
		}
		byName[symbol.Name] = symbol
	}
	for _, name := range []string{"earlier", "later", "finish"} {
		symbol := byName[name]
		if goelf.ST_TYPE(symbol.Info) != goelf.STT_FUNC || goelf.ST_BIND(symbol.Info) != goelf.STB_LOCAL ||
			symbol.Section == goelf.SHN_UNDEF || symbol.Value < linked.Sections[symbol.Section].Addr {
			test.Fatalf("invalid local function %s: %+v", name, symbol)
		}
	}
	if tls := byName["tls_initialized"]; goelf.ST_TYPE(tls.Info) != goelf.STT_TLS || tls.Value != 0 || tls.Section == goelf.SHN_UNDEF {
		test.Fatalf("invalid TLS symbol: %+v", tls)
	}
	if imported := byName["answer"]; goelf.ST_TYPE(imported.Info) != goelf.STT_FUNC || imported.Section != goelf.SHN_UNDEF {
		test.Fatalf("invalid import symbol: %+v", imported)
	}
	var hasDefaultVersion bool
	for _, symbol := range imports {
		if symbol.Name == "answer" && symbol.Version == "NEW" && symbol.Library == libPath {
			hasDefaultVersion = true
		}
	}
	if !hasDefaultVersion {
		test.Fatal("missing version requirement for answer@@NEW")
	}
	var hasInterp, hasDynamic, hasTLS bool
	for _, prog := range linked.Progs {
		hasInterp = hasInterp || prog.Type == goelf.PT_INTERP
		hasDynamic = hasDynamic || prog.Type == goelf.PT_DYNAMIC
		hasTLS = hasTLS || prog.Type == goelf.PT_TLS && prog.Filesz > 0 && prog.Memsz > prog.Filesz && prog.Align >= 64
	}
	if !hasInterp || !hasDynamic || !hasTLS || linked.Section(".rela.dyn") == nil || linked.Section(".plt") == nil {
		test.Fatal("missing dynamic loading metadata")
	}
	if got, err := exec.Command(binaryPath, "hello from libc").CombinedOutput(); err != nil || string(got) != "hello from libc\nfinished\n" {
		test.Fatalf("linked program: %v, output %q", err, got)
	}

	test.Run("PIE", func(t *testing.T) {
		// Scrt1 uses a local GOT slot for main on glibc x86-64.
		startup := open(run("-print-file-name=Scrt1.o"))
		pie, err := CreateExecutableWithOptions([]*goelf.File{startup, object, lib, libc}, ExecutableOptions{
			PIE: true, LibraryPaths: map[*goelf.File]string{lib: libPath},
		})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "pie")
		if err := WriteExecutable(path, pie); err != nil {
			t.Fatal(err)
		}
		file := open(path)
		flags, err := file.DynValue(goelf.DT_FLAGS_1)
		if file.Type != goelf.ET_DYN || err != nil || !reflect.DeepEqual(flags, []uint64{uint64(goelf.DF_1_PIE)}) {
			t.Fatalf("expected ET_DYN/DF_1_PIE, got %v / %v (%v)", file.Type, flags, err)
		}
		for _, prog := range file.Progs {
			if prog.Type == goelf.PT_LOAD && prog.Vaddr != prog.Off {
				t.Fatalf("load is not based at zero: %+v", prog.ProgHeader)
			}
		}
		rela, err := file.Section(".rela.dyn").Data()
		if err != nil {
			t.Fatal(err)
		}
		var relative int
		for len(rela) >= 24 {
			info := binary.LittleEndian.Uint64(rela[8:])
			if goelf.R_TYPE64(info) == uint32(goelf.R_X86_64_RELATIVE) {
				if goelf.R_SYM64(info) != 0 {
					t.Fatal("RELATIVE relocation references a symbol")
				}
				relative++
			}
			rela = rela[24:]
		}
		if relative < 3 { // Local data pointer and the init/fini arrays.
			t.Fatalf("expected local pointer relocations, got %d", relative)
		}
		if got, err := exec.Command(path, "hello from libc").CombinedOutput(); err != nil || string(got) != "hello from libc\nfinished\n" {
			t.Fatalf("linked PIE: %v, output %q", err, got)
		}
	})

	for _, testCase := range []struct {
		name string
		pie  bool
		want goelf.DynFlag1
	}{
		{"fixed-now", false, goelf.DF_1_NOW},
		{"pie-now", true, goelf.DF_1_NOW | goelf.DF_1_PIE},
	} {
		test.Run(testCase.name, func(t *testing.T) {
			startup := crt1
			if testCase.pie {
				startup = open(run("-print-file-name=Scrt1.o"))
			}
			out, err := CreateExecutableWithOptions([]*goelf.File{startup, object, lib, libc}, ExecutableOptions{
				PIE: testCase.pie, BindNow: true, LibraryPaths: map[*goelf.File]string{lib: libPath},
			})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, testCase.name)
			if err := WriteExecutable(path, out); err != nil {
				t.Fatal(err)
			}
			file := open(path)
			for tag, want := range map[goelf.DynTag]uint64{goelf.DT_FLAGS: uint64(goelf.DF_BIND_NOW), goelf.DT_FLAGS_1: uint64(testCase.want)} {
				if got, err := file.DynValue(tag); err != nil || !reflect.DeepEqual(got, []uint64{want}) {
					t.Fatalf("%s = %v (%v), want %#x", tag, got, err, want)
				}
			}
			if output, err := exec.Command(path, "hello from libc").CombinedOutput(); err != nil || string(output) != "hello from libc\nfinished\n" {
				t.Fatalf("run with immediate binding: %v, output %q", err, output)
			}
		})
	}

	test.Run("PIE without libraries", func(t *testing.T) {
		object := filepath.Join(dir, "bare.o")
		run("-c", "-o", object, writeSource("bare.S", `
.text
.globl _start
_start:
    lea local(%rip), %rax
    cmp ptr(%rip), %rax
    setne %dil
    movzbl %dil, %edi
    mov $60, %eax
    syscall
.data
local: .quad 0
ptr: .quad local
`))
		path := filepath.Join(dir, "bare")
		if err := LinkExecutable(path, []string{object}, ExecutableOptions{PIE: true}); err != nil {
			t.Fatal(err)
		}
		if got, err := exec.Command(path).CombinedOutput(); err != nil {
			t.Fatalf("linked PIE: %v, output %q", err, got)
		}
	})

	for _, tc := range []struct{ name, source, message string }{
		{"absolute32", "mov $_start, %eax", "recompile with -fPIE or -fPIC"},
		{"textrel", "ret; .section .rodata; .quad _start", "would modify read-only section"},
	} {
		test.Run(tc.name, func(t *testing.T) {
			object := filepath.Join(dir, tc.name+".o")
			run("-c", "-o", object, writeSource(tc.name+".S", ".text\n.globl _start\n_start:\n"+tc.source+"\n"))
			_, err := CreateExecutableWithOptions([]*goelf.File{open(object)}, ExecutableOptions{PIE: true})
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("wanted %q, got %v", tc.message, err)
			}
		})
	}
}
