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

func TestRuntimeLibraryPaths(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	dir := t.TempDir()
	build := func(name, text string, flags ...string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".S", []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-o", path, path + ".S"}, flags...)
		if output, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
			t.Fatalf("gcc: %v\n%s", err, output)
		}
		return path
	}
	if err := os.Mkdir(filepath.Join(dir, "lib"), 0700); err != nil {
		t.Fatal(err)
	}
	library := build("lib/libtest-rpath.so", ".globl answer\n.type answer,@function\nanswer: mov $42,%eax; ret\n", "-shared", "-nostdlib", "-Wl,-soname,libtest-rpath.so")
	object := build("start.o", ".globl _start\n_start: call answer@PLT; lea -42(%rax),%edi; mov $60,%eax; syscall\n", "-c")
	for _, test := range []struct {
		name   string
		tag    goelf.DynTag
		legacy bool
	}{
		{"runpath", goelf.DT_RUNPATH, false},
		{"rpath", goelf.DT_RPATH, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(dir, test.name)
			options := ExecutableOptions{RPaths: []string{"$ORIGIN/missing", "$ORIGIN/lib"}, DisableNewDTags: test.legacy, PIE: true}
			if err := LinkExecutable(path, []string{object, library}, options); err != nil {
				t.Fatal(err)
			}
			file, err := goelf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			for _, tag := range []goelf.DynTag{goelf.DT_RUNPATH, goelf.DT_RPATH} {
				var want []string
				if tag == test.tag {
					want = []string{"$ORIGIN/missing:$ORIGIN/lib"}
				}
				if got, err := file.DynString(tag); err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("%v = %v (%v), want %v", tag, got, err, want)
				}
			}
			if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err == nil {
				command := exec.Command(path)
				command.Dir = os.TempDir()
				command.Env = []string{"PATH=/usr/bin:/bin"}
				if output, err := command.CombinedOutput(); err != nil {
					t.Fatalf("runtime library lookup: %v\n%s", err, output)
				}
			}
		})
	}
	if err := LinkExecutable(filepath.Join(dir, "invalid"), []string{object, library}, ExecutableOptions{RPaths: []string{"bad\x00path"}}); err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("expected invalid runtime path error, got %v", err)
	}
}
