package contract

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func findLink(text, scheme string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, scheme) {
			return line
		}
	}
	return ""
}

func verifyAnywhereLinks(f *fixture, report string) []string {
	var shares, deepLinks []string
	for _, line := range strings.Split(report, "\n") {
		switch {
		case strings.HasPrefix(line, "nowhere://"):
			shares = append(shares, line)
		case strings.HasPrefix(line, "anywhere://"):
			deepLinks = append(deepLinks, line)
		}
	}
	equal(f, len(shares), 2)
	equal(f, len(deepLinks), len(shares))
	for i, raw := range deepLinks {
		deep, err := url.Parse(raw)
		f.check(err)
		equal(f, deep.Query().Get("link"), shares[i])
	}
	f.require(strings.Contains(shares[0], "net=udp"), "UDP link should identify its transport")
	f.require(strings.Contains(shares[0], ":19667?") && strings.Contains(shares[1], ":19666?"), "share link ports do not match the listeners")
	return shares
}

var terminalQR = regexp.MustCompile(`(?:\x1b\[40;37;1m[█▀▄ ]+\x1b\[0m\n)+`)

func verifyTerminalQR(t *testing.T, f *fixture, transcript string, links []string, options ...string) int {
	t.Helper()
	codes := terminalQR.FindAllString(transcript, -1)
	if !available("qrencode") {
		equal(f, len(codes), 0)
		return 0
	}
	equal(f, len(codes), len(links))
	for i, code := range codes {
		legacyArgs := append([]string{"qrencode", "-t", "ANSIUTF8"}, options...)
		legacy := f.command(append(legacyArgs, links[i])...)
		f.success(legacy)
		f.require(bytes.Equal([]byte(code), []byte(legacy.stdout)), "terminal QR bytes differ from legacy qrencode output")
		if available("zbarimg") {
			path := filepath.Join(t.TempDir(), "terminal.png")
			saveTerminalQR(f, path, code)
			decoded := f.command("zbarimg", "--quiet", "--raw", path)
			f.success(decoded)
			// zbarimg appends one newline after the raw payload.
			f.require(decoded.stdout == links[i]+"\n", "decoded QR payload differs from the printed link")
		}
	}
	if !available("zbarimg") {
		return 0
	}
	return len(codes)
}

func saveTerminalQR(f *fixture, path, code string) {
	rows := strings.Split(strings.TrimSuffix(code, "\n"), "\n")
	strip := func(row string) []rune {
		return []rune(strings.TrimSuffix(strings.TrimPrefix(row, "\x1b[40;37;1m"), "\x1b[0m"))
	}
	const scale = 8
	width := len(strip(rows[0]))
	const margin = 4 * scale
	img := image.NewGray(image.Rect(0, 0, width*scale+2*margin, len(rows)*2*scale+2*margin))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for y, row := range rows {
		cells := strip(row)
		equal(f, len(cells), width)
		for x, cell := range cells {
			for i, white := range []bool{cell == '█' || cell == '▀', cell == '█' || cell == '▄'} {
				if !white {
					for dy := 0; dy < scale; dy++ {
						for dx := 0; dx < scale; dx++ {
							img.SetGray(margin+x*scale+dx, margin+(2*y+i)*scale+dy, color.Gray{Y: 0})
						}
					}
				}
			}
		}
	}
	file, err := os.Create(path)
	f.check(err)
	if err := png.Encode(file, img); err != nil {
		f.fail("render terminal QR: %v", err)
	}
	f.check(file.Close())
}
