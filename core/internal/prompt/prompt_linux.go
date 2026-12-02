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
	"unicode/utf8"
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
	hidden.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	hidden.Cc[syscall.VMIN], hidden.Cc[syscall.VTIME] = 1, 0
	if err := ioctl(p.tty, syscall.TCSETS, &hidden); err != nil {
		return "", fmt.Errorf("disable terminal echo: %w", err)
	}
	defer func() {
		restoreErr := ioctl(p.tty, syscall.TCSETS, &original)
		_, printErr := fmt.Fprintln(p.output)
		err = errors.Join(err, restoreErr, printErr)
	}()
	if _, err := fmt.Fprint(p.output, label); err != nil {
		return "", err
	}
	// Handle interrupt and editing characters while echo is off so a keyboard
	// interrupt can return through the terminal restoration above.
	var data []byte
	isControl := func(c byte, index int) bool {
		return original.Cc[index] != 0 && c == original.Cc[index]
	}
	for {
		c, err := p.in.ReadByte()
		if err != nil {
			return "", err
		}
		switch {
		case c == '\n' || c == '\r':
			return string(data), nil
		case isControl(c, syscall.VINTR) || isControl(c, syscall.VQUIT) || isControl(c, syscall.VSUSP):
			return "", fmt.Errorf("terminal input interrupted")
		case isControl(c, syscall.VEOF):
			if len(data) == 0 {
				return "", io.EOF
			}
			return string(data), nil
		case isControl(c, syscall.VERASE):
			_, size := utf8.DecodeLastRune(data)
			data = data[:len(data)-size]
		case isControl(c, syscall.VKILL):
			data = data[:0]
		default:
			data = append(data, c)
		}
	}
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

// SecretFile reads a bounded regular file without following symlinks.
func SecretFile(path string, limit int64) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return "", fmt.Errorf("invalid credential file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", fmt.Errorf("credential file is too large")
	}
	return strings.TrimSpace(string(data)), nil
}
