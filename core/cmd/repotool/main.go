// repotool builds, verifies and stages repository artifacts.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	root, err := capture("git", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	switch {
	case args[0] == "lint" && len(args) == 1:
		return lint(root)
	case args[0] == "build" && len(args) == 2:
		return build(root, args[1], os.Getenv("ADAM_BUILD_RELEASE_TAG"))
	case args[0] == "stage" && len(args) == 3:
		return stage(root, args[2], args[1])
	case args[0] == "release-stage" && len(args) == 1:
		tag := os.Getenv("TAG")
		if err := verifyTag(tag); err != nil {
			return err
		}
		return stage(root, runnerAssets(), tag)
	case args[0] == "release-publish" && len(args) == 1:
		tag := os.Getenv("TAG")
		if err := verifyTag(tag); err != nil {
			return err
		}
		return publish(runnerAssets(), tag, os.Getenv("GITHUB_REPOSITORY"))
	default:
		return usage()
	}
}

func usage() error {
	return errors.New("usage: repotool lint | build OUTPUT | stage TAG OUTPUT | release-stage | release-publish")
}

func runnerAssets() string {
	return filepath.Join(os.Getenv("RUNNER_TEMP"), "release-assets")
}

func capture(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	data, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, exit.Stderr)
		}
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func call(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// checkLegacyBridge verifies that the published v8.9 update bridge is the
// generated artifact and nothing else: it must start with the bridge
// header and stay within 40 lines, so a hand-written shell script cannot
// smuggle itself into the repository root past lint.
func checkLegacyBridge(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > 40 {
		return fmt.Errorf("generated bridge %s exceeds 40 lines", path)
	}
	if len(lines) < 2 || lines[0] != "#!/bin/sh" || lines[1] != "# Adam Nowhere v8.9 update bridge" {
		return fmt.Errorf("unexpected shell file in repository: %s", path)
	}
	return nil
}

func lint(root string) error {
	var files []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && entry.Name() == ".git" {
			return filepath.SkipDir
		}
		if strings.HasSuffix(entry.Name(), ".sh") {
			if path == filepath.Join(root, legacyBridgeName) {
				return checkLegacyBridge(path)
			}
			return fmt.Errorf("shell file in repository: %s", path)
		}
		if strings.HasSuffix(entry.Name(), ".go") && entry.Type().IsRegular() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// A linked worktree has a .git marker file. The walk never follows it.
	output, err := capture("gofmt", append([]string{"-l"}, files...)...)
	if err != nil {
		return err
	}
	if output != "" {
		return fmt.Errorf("Go source needs gofmt:\n%s", output)
	}
	return nil
}

func newFile(path string, contents io.Reader, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".adam-artifact-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, copyErr := io.Copy(file, contents)
	if err := errors.Join(copyErr, file.Chmod(mode), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
