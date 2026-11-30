package elf

import (
	"bytes"
	"debug/dwarf"
	goelf "debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMergeDWARFStrings(t *testing.T) {
	section := dwarfSection{name: ".debug_str"}
	if _, err := section.mergeStrings([]byte("alpha\x00beta\x00")); err != nil {
		t.Fatal(err)
	}
	second, err := section.mergeStrings([]byte("beta\x00alpha\x00gamma\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(section.data), "alpha\x00beta\x00gamma\x00"; got != want {
		t.Fatalf("merged strings = %q, want %q", got, want)
	}
	for _, test := range []struct{ input, output uint64 }{{0, 6}, {1, 7}, {5, 0}, {10, 5}, {11, 11}} {
		if offset, ok := second.translateStringOffset(test.input); !ok || offset != test.output {
			t.Fatalf("input offset %d maps to %d (%v), want %d", test.input, offset, ok, test.output)
		}
	}
	if _, ok := second.translateStringOffset(second.size); ok {
		t.Fatal("accepted out-of-bounds offset")
	}
	if _, err := section.mergeStrings([]byte("no terminator")); err == nil {
		t.Fatal("accepted unterminated string table")
	}
}

func TestExecutableDWARF(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires Linux x86-64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("requires gcc")
	}
	dir := t.TempDir()
	assemble := func(name, code string, flags ...string) string {
		t.Helper()
		source := filepath.Join(dir, name)
		if err := os.WriteFile(source, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
		object := source + ".o"
		args := append([]string{"-c", "-o", object, source}, flags...)
		if data, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
			t.Fatalf("gcc %v: %v\n%s", args, err, data)
		}
		return object
	}
	start := assemble("start.S", ".globl _start\n_start: call alpha; call beta; mov $60, %eax; xor %edi, %edi; syscall\n")
	alpha := assemble("alpha.c", "int alpha(void) { return 1; }\n", "-gdwarf-5", "-fPIE", "-ffunction-sections")
	beta := assemble("beta.c", "int beta(void) { return 2; }\n", "-gdwarf-5", "-gz=zlib", "-fPIE", "-ffunction-sections")
	for _, tc := range []struct {
		name string
		options ExecutableOptions
	}{
		{"fixed", ExecutableOptions{}},
		{"pie", ExecutableOptions{PIE: true}},
		{"stripped", ExecutableOptions{StripDebug: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := LinkExecutable(path, []string{start, alpha, beta}, tc.options); err != nil {
				t.Fatal(err)
			}
			file, err := goelf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			info := file.Section(".debug_info")
			if tc.options.StripDebug {
				if info != nil {
					t.Fatal("strip-debug retained .debug_info")
				}
				return
			}
			if info == nil || info.Addr != 0 || info.Flags&goelf.SHF_ALLOC != 0 {
				t.Fatalf("expected non-allocated .debug_info, got %v", info)
			}
			for _, prog := range file.Progs {
				if prog.Type == goelf.PT_LOAD && prog.Off+prog.Filesz > info.Offset {
					t.Fatal("debug info overlaps a load segment")
				}
			}
			if strings := file.Section(".debug_line_str"); strings != nil {
				data, err := strings.Data()
				if err != nil {
					t.Fatal(err)
				}
				seen := make(map[string]bool)
				for text := range bytes.SplitSeq(bytes.TrimSuffix(data, []byte{0}), []byte{0}) {
					if seen[string(text)] {
						t.Fatalf("duplicate output line string %q", text)
					}
					seen[string(text)] = true
				}
			}
			data, err := file.DWARF()
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"alpha", "beta"} {
				text := file.Section(".text." + name)
				if text == nil {
					t.Fatalf("missing code section for %s", name)
				}
				unit, err := data.Reader().SeekPC(text.Addr)
				if err != nil {
					t.Fatalf("find %s compilation unit: %v", name, err)
				}
				lines, err := data.LineReader(unit)
				if err != nil {
					t.Fatal(err)
				}
				if lines == nil {
					t.Fatal("missing line table")
				}
				var line dwarf.LineEntry
				if err := lines.SeekPC(text.Addr, &line); err != nil {
					t.Fatalf("find %s source line: %v", name, err)
				}
				if filepath.Base(line.File.Name) != name+".c" || line.Line != 1 {
					t.Fatalf("%s resolved to %s:%d", name, line.File.Name, line.Line)
				}
			}
			r := data.Reader()
			seen := map[string]bool{}
			for {
				entry, err := r.Next()
				if err != nil {
					t.Fatal(err)
				}
				if entry == nil {
					break
				}
				if entry.Tag == dwarf.TagSubprogram {
					if name, ok := entry.Val(dwarf.AttrName).(string); ok {
						seen[name] = true
					}
				}
			}
			if !seen["alpha"] || !seen["beta"] {
				t.Fatalf("missing DWARF function names: %v", seen)
			}
		})
	}
}
