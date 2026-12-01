// Package prompt reads answers from a terminal or a scripted input stream.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

type Prompter struct {
	in     *bufio.Reader
	tty    *os.File
	output io.Writer
}

func New(input io.Reader, output io.Writer) *Prompter {
	tty, _ := input.(*os.File)
	return &Prompter{in: bufio.NewReader(input), tty: tty, output: output}
}

func (p *Prompter) IsTerminal() bool {
	if p.tty == nil {
		return false
	}
	var state syscall.Termios
	return ioctl(p.tty, syscall.TCGETS, &state) == nil
}

func (p *Prompter) Line(label string) (string, error) {
	if _, err := fmt.Fprint(p.output, label); err != nil {
		return "", err
	}
	line, err := p.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}

// Secret disables terminal echo for a single response and restores it before returning.
func (p *Prompter) Secret(label string) (answer string, err error) {
	if p.tty == nil {
		return "", fmt.Errorf("secret input requires a terminal")
	}
	var original syscall.Termios
	if err := ioctl(p.tty, syscall.TCGETS, &original); err != nil {
		return "", fmt.Errorf("read terminal settings: %w", err)
	}
	hidden := original
	hidden.Lflag &^= syscall.ECHO | syscall.ECHONL
	if err := ioctl(p.tty, syscall.TCSETS, &hidden); err != nil {
		return "", fmt.Errorf("disable terminal echo: %w", err)
	}
	defer func() {
		restoreErr := ioctl(p.tty, syscall.TCSETS, &original)
		_, printErr := fmt.Fprintln(p.output)
		err = errors.Join(err, restoreErr, printErr)
	}()
	return p.Line(label)
}

func ioctl(file *os.File, request uintptr, state *syscall.Termios) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		for {
			_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(state)))
			if errno != syscall.EINTR {
				break
			}
		}
	}); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}
