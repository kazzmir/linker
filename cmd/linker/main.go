package main

import (
	"flag"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"

	elf2 "github.com/kazzmir/linker/lib/elf"
)

func gccFile(compiler, name string, use32Bit bool) (string, error) {
	args := []string{"-print-file-name=" + name}
	if use32Bit {
		args = append(args, "-m32")
	}
	data, err := exec.Command(compiler, args...).Output()
	if err != nil {
		return "", fmt.Errorf("-libc: ask %s for %s: %w", compiler, name, err)
	}
	path := strings.TrimSpace(string(data))
	if path == "" || path == name {
		return "", fmt.Errorf("-libc: %s cannot find %s; install glibc development files or pass the paths explicitly without -libc", compiler, name)
	}
	return path, nil
}

type buildIDFlag bool

func (option *buildIDFlag) IsBoolFlag() bool { return true }
func (option *buildIDFlag) String() string   { return strconv.FormatBool(bool(*option)) }
func (option *buildIDFlag) Set(value string) error {
	switch value {
	case "true", "sha1":
		*option = true
	case "false", "none":
		*option = false
	default:
		return fmt.Errorf("unsupported build ID style %q (use sha1 or none)", value)
	}
	return nil
}

func main() {
	output := flag.String("output", "", "filename of output executable")
	interpreter := flag.String("dynamic-linker", "", "absolute path to the ELF interpreter (defaults to the Linux loader for the target)")
	pie := flag.Bool("pie", false, "emit a dynamically loaded position-independent executable (x86-64)")
	var rpaths []string
	flag.Func("rpath", "add a runtime shared-library search path (repeatable)", func(path string) error {
		rpaths = append(rpaths, path)
		return nil
	})
	disableNewDTags := flag.Bool("disable-new-dtags", false, "emit DT_RPATH instead of DT_RUNPATH")
	noRELRO := false
	bindNow := false
	flag.Func("z", "set an ELF option: relro (default), norelro, or now", func(option string) error {
		switch option {
		case "relro":
			noRELRO = false
		case "norelro":
			noRELRO = true
		case "now":
			bindNow = true
		default:
			return fmt.Errorf("unsupported -z option %q", option)
		}
		return nil
	})
	asNeeded := flag.Bool("as-needed", false, "keep only shared libraries needed by preceding inputs")
	var buildID buildIDFlag
	flag.Var(&buildID, "build-id", "emit a GNU build ID (sha1), or disable it (none)")
	stripDebug := flag.Bool("strip-debug", false, "omit DWARF debug sections from the output")
	exportDynamic := false
	flag.BoolVar(&exportDynamic, "rdynamic", false, "export visible executable symbols to the dynamic loader")
	flag.BoolVar(&exportDynamic, "export-dynamic", false, "alias for -rdynamic")
	libc := flag.Bool("libc", false, "automatically link the startup object and libc.so.6 from the GCC toolchain")
	compiler := flag.String("cc", "gcc", "GCC executable used to find target files for -libc")
	use32Bit := flag.Bool("m32", false, "ask multilib GCC for 32-bit x86 startup files with -libc")
	flag.Parse()
	if *output == "" || flag.NArg() == 0 {
		log.Fatal("usage: linker -output FILE [-pie] [-rdynamic] [--build-id] [--as-needed] [-rpath PATH] [-z relro|norelro|now] [--disable-new-dtags] [-strip-debug] [-libc] [-cc GCC] [-m32] [-dynamic-linker PATH] INPUT... (.o, .a, .so)")
	}
	if *use32Bit && !*libc {
		log.Fatal("-m32 requires -libc; the output architecture is detected from the inputs")
	}
	if *pie && *use32Bit {
		log.Fatal("-pie is not supported with -m32")
	}
	paths := flag.Args()
	if *libc {
		startup := "crt1.o"
		if *pie {
			startup = "Scrt1.o"
		}
		crt1Path, err := gccFile(*compiler, startup, *use32Bit)
		if err != nil {
			log.Fatal(err)
		}
		libcPath, err := gccFile(*compiler, "libc.so.6", *use32Bit)
		if err != nil {
			log.Fatal(err)
		}
		paths = append(append([]string{crt1Path}, paths...), libcPath)
	}
	options := elf2.ExecutableOptions{Interpreter: *interpreter, PIE: *pie, StripDebug: *stripDebug, ExportDynamic: exportDynamic, AsNeeded: *asNeeded, RPaths: rpaths, DisableNewDTags: *disableNewDTags, NoRELRO: noRELRO, BindNow: bindNow, BuildID: bool(buildID)}
	if err := elf2.LinkExecutable(*output, paths, options); err != nil {
		log.Fatal(err)
	}
}
