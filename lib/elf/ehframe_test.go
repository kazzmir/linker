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

func TestExecutableUnwindHeader(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	if _, err := os.Stat("/lib64/ld-linux-x86-64.so.2"); err != nil {
		t.Skip("requires glibc")
	}
	run := func(args ...string) string {
		t.Helper()
		data, err := exec.Command(gcc, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("gcc %v: %v\n%s", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	toolchain := func(name string) string {
		path := run("-print-file-name=" + name)
		if path == name {
			t.Skipf("requires %s", name)
		}
		return path
	}
	dir := t.TempDir()
	compile := func(name, source string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".c", []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		run("-c", "-O1", "-fPIC", "-fasynchronous-unwind-tables", "-fno-optimize-sibling-calls", "-o", path+".o", path+".c")
		return path + ".o"
	}
	main := compile("main", `
extern int depth(void);
int main(void) { return depth() < 4; }
`)
	depth := compile("depth", `
#include <unwind.h>
static _Unwind_Reason_Code count(struct _Unwind_Context *frame, void *data) {
    if (_Unwind_GetIP(frame)) ++*(int *)data;
    return _URC_NO_REASON;
}
int depth(void) {
    int frames = 0;
    _Unwind_Backtrace(count, &frames);
    return frames;
}
`)
	libc, libgcc, terminator := toolchain("libc.so.6"), toolchain("libgcc_s.so.1"), toolchain("crtendS.o")
	for _, test := range []struct {
		name, startup string
		pie           bool
	}{
		{"fixed", "crt1.o", false},
		{"pie", "Scrt1.o", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(dir, test.name)
			// Put the input terminator between two objects with unwind data.
			if err := LinkExecutable(path, []string{toolchain(test.startup), main, terminator, depth, libc, libgcc}, ExecutableOptions{PIE: test.pie}); err != nil {
				t.Fatal(err)
			}
			file, err := goelf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			header, frame := file.Section(".eh_frame_hdr"), file.Section(".eh_frame")
			if header == nil || frame == nil {
				t.Fatal("missing unwind sections")
			}
			found := false
			for _, prog := range file.Progs {
				found = found || prog.Type == goelf.PT_GNU_EH_FRAME && prog.Off == header.Offset && prog.Vaddr == header.Addr && prog.Filesz == header.Size
			}
			if !found {
				t.Fatal("missing program header for unwind index")
			}
			data, err := header.Data()
			if err != nil {
				t.Fatal(err)
			}
			if len(data) < 12 || uint64(int32(little.Uint32(data[4:])))+header.Addr+4 != frame.Addr || int(little.Uint32(data[8:]))*8+12 != len(data) {
				t.Fatal("invalid unwind index header")
			}
			var previousPC uint64
			for offset := 12; offset < len(data); offset += 8 {
				pc := header.Addr + uint64(int32(little.Uint32(data[offset:])))
				fde := header.Addr + uint64(int32(little.Uint32(data[offset+4:])))
				if pc < previousPC || fde < frame.Addr || fde >= frame.Addr+frame.Size {
					t.Fatalf("invalid index entry: PC %#x, FDE %#x", pc, fde)
				}
				previousPC = pc
			}
			if output, err := exec.Command(path).CombinedOutput(); err != nil {
				t.Fatalf("runtime unwind did not find all frames: %v\n%s", err, output)
			}
		})
	}
}
