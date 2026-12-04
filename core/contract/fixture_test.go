package contract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

type fixture struct {
	t         *testing.T
	processes map[string]*exec.Cmd
}

type result struct {
	stdout, stderr, description string
	err                         error
}

func newFixture(t *testing.T) *fixture {
	return &fixture{t: t, processes: make(map[string]*exec.Cmd)}
}

func output(s string) result           { return result{stdout: s} }
func (r result) ok() bool              { return r.err == nil }
func (r result) text() string          { return strings.TrimRight(r.stdout, "\n") }
func (r result) ignoreFailure() result { r.err = nil; return r }

func (f *fixture) fail(format string, args ...any) {
	if f.t != nil {
		f.t.Helper()
		f.t.Fatalf(format, args...)
	}
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func (f *fixture) require(ok bool, message string) {
	if f.t != nil {
		f.t.Helper()
	}
	if !ok {
		f.fail("%s", message)
	}
}

func equal[T comparable](f *fixture, got, want T) {
	if f.t != nil {
		f.t.Helper()
	}
	if got != want {
		f.fail("got %v, want %v", got, want)
	}
}

func (f *fixture) check(err error) {
	if f.t != nil {
		f.t.Helper()
	}
	if err != nil {
		f.fail("%v", err)
	}
}

func (f *fixture) success(r result) {
	if f.t != nil {
		f.t.Helper()
	}
	if r.err != nil {
		f.fail("%s: %v\n%s%s", r.description, r.err, r.stdout, r.stderr)
	}
	if f.t == nil {
		fmt.Print(r.stdout)
	}
}

func (f *fixture) reject(r result, message string) {
	if f.t != nil {
		f.t.Helper()
	}
	if r.err == nil {
		f.fail("%s: %s succeeded\n%s%s", message, r.description, r.stdout, r.stderr)
	}
	var exit *exec.ExitError
	if !errors.As(r.err, &exit) && !errors.Is(r.err, errNoMatch) {
		f.fail("%s: %v", r.description, r.err)
	}
}

func (f *fixture) command(args ...string) result {
	return f.commandWith(nil, "", false, args...)
}

func (f *fixture) commandWith(env []string, input string, combined bool, args ...string) result {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader(input)
	return execute(cmd, combined)
}

func execute(cmd *exec.Cmd, combined bool) result {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if combined {
		cmd.Stderr = &stdout
	}
	err := cmd.Run()
	return result{stdout.String(), stderr.String(), strings.Join(cmd.Args, " "), err}
}

// Only these commands receive a terminal. Headless commands always see a pipe
// or EOF, so they cannot consume answers reserved for a later confirmation.
func (f *fixture) terminal(input string, args ...string) result {
	f.t.Helper()
	return f.terminalWithin(45*time.Second, input, args...)
}

func (f *fixture) terminalWithin(timeout time.Duration, input string, args ...string) result {
	f.t.Helper()
	primary, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	f.check(err)
	defer primary.Close()
	var unlock, id int32
	ioctl := func(op uintptr, value *int32) {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, primary.Fd(), op, uintptr(unsafe.Pointer(value)))
		if errno != 0 {
			f.check(errno)
		}
	}
	ioctl(syscall.TIOCSPTLCK, &unlock)
	ioctl(syscall.TIOCGPTN, &id)
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", id), os.O_RDWR|syscall.O_NOCTTY, 0)
	f.check(err)
	defer slave.Close()
	_, err = io.WriteString(primary, input)
	f.check(err)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = slave
	return execute(cmd, true)
}

func (f *fixture) setenv(key, value string) {
	if f.t != nil {
		f.t.Setenv(key, value)
		return
	}
	f.check(os.Setenv(key, value))
}

func (f *fixture) unsetenv(key string) {
	if value, found := os.LookupEnv(key); found {
		f.t.Cleanup(func() { _ = os.Setenv(key, value) })
	}
	f.check(os.Unsetenv(key))
}

func (f *fixture) mkdir(paths ...string) {
	for _, p := range paths {
		f.check(os.Mkdir(p, 0o777))
	}
}
func (f *fixture) mkdirAll(paths ...string) {
	for _, p := range paths {
		f.check(os.MkdirAll(p, 0o777))
	}
}
func (f *fixture) removeAll(paths ...string) {
	for _, p := range paths {
		f.check(os.RemoveAll(p))
	}
}
func (f *fixture) remove(paths ...string) {
	for _, p := range paths {
		f.check(os.Remove(p))
	}
}
func (f *fixture) touch(paths ...string) {
	for _, p := range paths {
		file, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o666)
		f.check(err)
		f.check(file.Close())
	}
}
func (f *fixture) touchAt(path, timestamp string) {
	when, err := time.Parse("200601021504", timestamp)
	f.check(err)
	f.touch(path)
	f.check(os.Chtimes(path, when, when))
}
func (f *fixture) chmod(mode uint32, paths ...string) {
	modeBits := os.FileMode(mode & 0o777)
	if mode&0o2000 != 0 {
		modeBits |= os.ModeSetgid
	}
	for _, p := range paths {
		f.check(os.Chmod(p, modeBits))
	}
}
func (f *fixture) executable(paths ...string) {
	for _, p := range paths {
		f.check(os.Chmod(p, 0o755))
	}
}
func (f *fixture) symlink(target, name string) { f.check(os.Symlink(target, name)) }
func (f *fixture) rename(old, new string)      { f.check(os.Rename(old, new)) }
func (f *fixture) read(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		f.fail("read %s: %v", path, err)
	}
	return string(data)
}
func (f *fixture) readText(path string) string { return strings.TrimRight(f.read(path), "\n") }

func (f *fixture) readLink(path string) string {
	link, err := os.Readlink(path)
	f.check(err)
	return link
}
func (f *fixture) copy(source, target string) {
	info, err := os.Stat(source)
	f.check(err)
	if fileIs(target, "-d") {
		target = filepath.Join(target, filepath.Base(source))
	}
	f.check(os.WriteFile(target, []byte(f.read(source)), info.Mode().Perm()))
}
func (f *fixture) write(path, data string) {
	f.check(os.WriteFile(path, []byte(data), 0o666))
}
func (f *fixture) append(path, data string) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o666)
	f.check(err)
	_, err = io.WriteString(file, data)
	f.check(errors.Join(err, file.Close()))
}
func (f *fixture) save(path string, appendMode bool, r result) result {
	if appendMode {
		f.append(path, r.stdout)
	} else {
		f.write(path, r.stdout)
	}
	r.stdout = ""
	return r
}
func (f *fixture) saveError(path string, r result) result {
	f.write(path, r.stderr)
	r.stderr = ""
	return r
}
func (f *fixture) info(path string) os.FileInfo {
	info, err := os.Stat(path)
	f.check(err)
	return info
}
func (f *fixture) mode(path string) string {
	info := f.info(path)
	return fmt.Sprintf("%o", info.Mode().Perm())
}
func (f *fixture) size(path string) string { return strconv.FormatInt(f.info(path).Size(), 10) }
func (f *fixture) groupMode(path string) string {
	return fmt.Sprintf("%d:%s", f.info(path).Sys().(*syscall.Stat_t).Gid, f.mode(path))
}
func (f *fixture) ownerMode(path string) string {
	return fmt.Sprintf("%d:%s", f.info(path).Sys().(*syscall.Stat_t).Uid, f.groupMode(path))
}
func digest(s string) string               { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func (f *fixture) hash(path string) string { return digest(f.read(path)) }

func (f *fixture) start(program, dir string) string {
	f.t.Helper()
	log, err := os.Create(filepath.Join(dir, "proxy.log"))
	f.check(err)
	cmd := exec.Command(program, dir)
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Start()
	f.check(errors.Join(err, log.Close()))
	pid := strconv.Itoa(cmd.Process.Pid)
	f.processes[pid] = cmd
	f.t.Cleanup(func() { f.stop(pid) })
	return pid
}
func (f *fixture) stop(pid string) {
	cmd, ok := f.processes[pid]
	if !ok {
		return
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	delete(f.processes, pid)
}
func (f *fixture) startProxy(program, dir string) string {
	f.t.Helper()
	f.removeAll(filepath.Join(dir, "address"))
	pid := f.start(program, dir)
	address := filepath.Join(dir, "address")
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if fileIs(address, "-s") {
			f.setenv("HTTPS_PROXY", "http://"+strings.TrimSpace(f.read(address)))
			f.setenv("SSL_CERT_FILE", filepath.Join(dir, "ca.pem"))
			return pid
		}
	}
	f.fail("release proxy did not start: %s", f.read(filepath.Join(dir, "proxy.log")))
	return ""
}

func argument(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}
func defaultValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
func number(s string) int {
	i, err := strconv.Atoi(s)
	if err != nil {
		panic(fmt.Sprintf("invalid integer %q", s))
	}
	return i
}
func beforeEquals(s string) string { key, _, _ := strings.Cut(s, "="); return key }
func afterEquals(s string) string  { _, value, _ := strings.Cut(s, "="); return value }
func (f *fixture) checkFile(name, kind string, want bool) {
	if f.t != nil {
		f.t.Helper()
	}
	if got := fileIs(name, kind); got != want {
		expected := map[string]string{
			"-e": "exists", "-f": "is a regular file", "-d": "is a directory",
			"-s": "is nonempty", "-x": "is executable", "-L": "is a symbolic link",
		}[kind]
		f.fail("expected %q %s to be %t", name, expected, want)
	}
}

func fileIs(path, kind string) bool {
	fi, err := os.Stat(path)
	if kind == "-L" || kind == "-h" {
		fi, err = os.Lstat(path)
		return err == nil && fi.Mode()&os.ModeSymlink != 0
	}
	if err != nil {
		return false
	}
	switch kind {
	case "-d":
		return fi.IsDir()
	case "-f":
		return fi.Mode().IsRegular()
	case "-s":
		return fi.Size() > 0
	case "-x":
		return fi.Mode().Perm()&0o111 != 0
	case "-e":
		return true
	default:
		panic("unsupported file assertion " + kind)
	}
}
func glob(pattern string) []string {
	files, err := filepath.Glob(pattern)
	if err != nil {
		panic(err)
	}
	return files
}
func wildcard(pattern, value string) bool {
	match, err := path.Match(pattern, value)
	if err != nil {
		panic(err)
	}
	return match
}
func available(name string) bool        { _, err := exec.LookPath(name); return err == nil }
func processAlive(pid string) bool      { return syscall.Kill(number(pid), 0) == nil }
func firstBytes(s, count string) string { return s[:min(len(s), number(count))] }
func selectLines(s, count string, fromEnd bool) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	n := min(len(lines), number(count))
	if fromEnd {
		lines = lines[len(lines)-n:]
	} else {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n") + "\n"
}
func portColumns(s string) string {
	var result strings.Builder
	for _, row := range strings.Split(s, "\n")[1:] {
		cols := strings.Fields(row)
		if len(cols) >= 2 {
			fmt.Fprintln(&result, cols[0], cols[1])
		}
	}
	return result.String()
}

func newlineLines(values ...string) string { return strings.Join(values, "\n") + "\n" }
