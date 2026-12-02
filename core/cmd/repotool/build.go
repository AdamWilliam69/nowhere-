package main

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/siyep/nowhere-/core/internal/selfupdate"
)

var architectures = []struct {
	goarch, uname string
	machine       elf.Machine
	class         elf.Class
}{
	{"amd64", "x86_64|amd64", elf.EM_X86_64, elf.ELFCLASS64},
	{"arm64", "aarch64|arm64", elf.EM_AARCH64, elf.ELFCLASS64},
	{"386", "i386|i486|i586|i686", elf.EM_386, elf.ELFCLASS32},
	{"arm", "armv7l|armv7|armv8l", elf.EM_ARM, elf.ELFCLASS32},
}

var binaries = []struct {
	name, command string
}{
	{"adam-core", "./cmd/adam"},
	{"adam-bootstrap", "./cmd/adam-bootstrap"},
}

func build(root, out, tag string) error {
	if tag != "" && !selfupdate.ValidReleaseTag(tag) {
		return fmt.Errorf("invalid Adam build tag %q", tag)
	}
	out, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	for _, binary := range binaries {
		flags := "-s -w"
		if tag != "" && binary.name == "adam-core" {
			flags += " -X github.com/siyep/nowhere-/core/internal/selfupdate.ReleaseTag=" + tag
		}
		// Adam's HTTPS endpoints use HTTP/1.1. Omit HTTP/2 and inlining to preserve
		// the static core's release size.
		for _, arch := range architectures {
			path := filepath.Join(out, binary.name+"-linux-"+arch.goarch)
			err := call(filepath.Join(root, "core"), []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch.goarch, "GOARM=7"},
				goBin, "build", "-buildvcs=false", "-tags=nethttpomithttp2", "-gcflags=all=-l", "-trimpath", "-ldflags="+flags, "-o", path, binary.command)
			if err != nil {
				return err
			}
			if err := verifyStatic(path, arch.machine, arch.class); err != nil {
				return err
			}
		}
	}
	return nil
}

func verifyStatic(path string, machine elf.Machine, class elf.Class) error {
	file, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if file.Machine != machine || file.Class != class {
		return fmt.Errorf("%s: wrong ELF architecture", path)
	}
	for _, program := range file.Progs {
		if program.Type == elf.PT_INTERP || program.Type == elf.PT_DYNAMIC {
			return fmt.Errorf("%s: ELF is dynamically linked", path)
		}
	}
	fmt.Println(path)
	return nil
}
