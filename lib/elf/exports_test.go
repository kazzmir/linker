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

func TestExecutableExports(t *testing.T) {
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
	compile := func(args ...string) string {
		t.Helper()
		output, err := exec.Command(gcc, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("gcc %v: %v\n%s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	toolchain := func(name string) string {
		path := compile("-print-file-name=" + name)
		if path == name {
			t.Skipf("requires %s", name)
		}
		return path
	}
	libc := toolchain("libc.so.6")
	dir := t.TempDir()
	source := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	main := filepath.Join(dir, "main.o")
	compile("-c", "-fPIC", "-ftls-model=local-exec", "-o", main, source("main.c", `
#include <dlfcn.h>
int exported_data = 40;
__attribute__((weak)) int weak_func(void) { return 2; }
__attribute__((visibility("protected"))) int protected_func(void) { return weak_func(); }
__attribute__((visibility("hidden"))) int hidden_func(void) { return -1; }
static int local_func(void) { return 0; }
_Thread_local int exported_tls = 7;
int main(int argc, char **argv) {
    if (argc != 2 || local_func() != 0) return 1;
    void *module = dlopen(argv[1], RTLD_NOW);
    if (!module) return 2;
    int (*probe)(void) = (int (*)(void))dlsym(module, "probe");
    if (!probe || probe() != 42) return 3;
    int *tls = dlsym(RTLD_DEFAULT, "exported_tls");
    if (tls != &exported_tls || *tls != 7) return 4;
    if (dlsym(RTLD_DEFAULT, "hidden_func") || dlsym(RTLD_DEFAULT, "local_func")) return 5;
    return 0;
}`))
	module := filepath.Join(dir, "module.so")
	compile("-fPIC", "-shared", "-nostdlib", "-o", module, source("module.c", `
extern int exported_data;
extern int protected_func(void);
int probe(void) { return exported_data + protected_func(); }
`))
	for _, test := range []struct {
		name, startup string
		pie, export   bool
	}{
		{"fixed", "crt1.o", false, true},
		{"pie", "Scrt1.o", true, true},
		{"disabled", "crt1.o", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(dir, test.name)
			if err := LinkExecutable(path, []string{toolchain(test.startup), main, libc}, ExecutableOptions{PIE: test.pie, ExportDynamic: test.export}); err != nil {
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
			defined := make(map[string]goelf.Symbol)
			for _, symbol := range symbols {
				if symbol.Section != goelf.SHN_UNDEF {
					defined[symbol.Name] = symbol
				}
			}
			if test.export {
				if goelf.ST_BIND(defined["weak_func"].Info) != goelf.STB_WEAK ||
					goelf.ST_VISIBILITY(defined["protected_func"].Other) != goelf.STV_PROTECTED ||
					goelf.ST_TYPE(defined["exported_data"].Info) != goelf.STT_OBJECT || defined["exported_data"].Size != 4 ||
					goelf.ST_TYPE(defined["exported_tls"].Info) != goelf.STT_TLS {
					t.Fatalf("unexpected export metadata: %v", defined)
				}
			} else if len(defined) != 0 {
				t.Fatalf("unexpected exports without option: %v", defined)
			}
			output, err := exec.Command(path, module).CombinedOutput()
			if !test.export {
				if status, ok := err.(*exec.ExitError); ok && status.ExitCode() == 2 {
					return // dlopen could not resolve the backend definitions.
				}
				t.Fatalf("expected dlopen to fail without exports: %v, %s", err, output)
			}
			if err != nil {
				t.Fatalf("run with exported symbols: %v, %s", err, output)
			}
		})
	}
}
