// Package netdl fetches and verifies public release assets over HTTPS.
package netdl

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxMetadataBytes = 8 << 20

type Client struct {
	http        *http.Client
	githubToken string
}

func New() *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.DisableCompression = true
	return &Client{githubToken: configuredGitHubToken(), http: &http.Client{
		Transport: transport,
		Timeout:   2 * time.Minute,
		CheckRedirect: func(req *http.Request, previous []*http.Request) error {
			if len(previous) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			req.Header.Del("Authorization")
			return requireHTTPS(req.URL)
		},
	}}
}

func requireHTTPS(u *url.URL) error {
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("download requires an HTTPS URL without user information")
	}
	return nil
}

// SameOrigin returns a client that follows redirects only within the requested host.
func (c *Client) SameOrigin() *Client {
	copy := *c
	httpClient := *c.http
	httpClient.CheckRedirect = func(req *http.Request, previous []*http.Request) error {
		if len(previous) == 0 || !strings.EqualFold(req.URL.Host, previous[0].URL.Host) {
			return fmt.Errorf("download redirect changed origin")
		}
		return c.http.CheckRedirect(req, previous)
	}
	copy.http = &httpClient
	return &copy
}

func (c *Client) request(ctx context.Context, method, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, err
	}
	if err := requireHTTPS(req.URL); err != nil {
		return nil, err
	}
	if c.githubToken != "" && gitHubAPI(req.URL) {
		req.Header.Set("Authorization", "Bearer "+c.githubToken)
	}
	resp, err := c.http.Do(req)
	if resp != nil && resp.Request == nil {
		resp.Request = req
	}
	return resp, err
}

func (c *Client) get(ctx context.Context, address string) (io.ReadCloser, error) {
	resp, err := c.request(ctx, http.MethodGet, address)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", resp.Request.URL.Redacted(), resp.Status)
	}
	return resp.Body, nil
}

// Head checks an artifact's existence without downloading it.
func (c *Client) Head(ctx context.Context, address string) (bool, error) {
	resp, err := c.request(ctx, http.MethodHead, address)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound, http.StatusGone:
		return false, nil
	default:
		return false, fmt.Errorf("HEAD %s: %s", resp.Request.URL.Redacted(), resp.Status)
	}
}

// Read returns a small HTTPS response subject to a caller-supplied byte limit.
func (c *Client) Read(ctx context.Context, address string, limit int64) ([]byte, error) {
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, fmt.Errorf("invalid response limit")
	}
	body, err := c.get(ctx, address)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("HTTPS response exceeds %d bytes", limit)
	}
	return data, nil
}

type Asset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

type Release struct {
	Tag        string  `json:"tag_name"`
	Assets     []Asset `json:"assets"`
	Body       string  `json:"body"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
}

// GitHubRelease resolves a public release. An empty tag selects the latest release.
func (c *Client) GitHubRelease(ctx context.Context, repository, tag string) (Release, error) {
	endpoint, err := releaseEndpoint(repository)
	if err != nil || (tag != "" && !validPart(tag)) {
		return Release{}, fmt.Errorf("invalid GitHub repository or tag")
	}
	suffix := "/latest"
	if tag != "" {
		suffix = "/tags/" + tag
	}
	data, err := c.Read(ctx, endpoint+suffix, maxMetadataBytes)
	if err != nil {
		return Release{}, err
	}
	var release Release
	if err := json.Unmarshal(data, &release); err != nil {
		return Release{}, fmt.Errorf("decode GitHub release: %w", err)
	}
	if release.Draft || release.Tag == "" || (tag != "" && release.Tag != tag) {
		return Release{}, fmt.Errorf("unexpected GitHub release tag %q", release.Tag)
	}
	return release, nil
}

// GitHubReleases returns the most recent releases, including prereleases.
func (c *Client) GitHubReleases(ctx context.Context, repository string) ([]Release, error) {
	endpoint, err := releaseEndpoint(repository)
	if err != nil {
		return nil, err
	}
	body, err := c.Read(ctx, endpoint+"?per_page=30", maxMetadataBytes)
	if err != nil {
		return nil, err
	}
	var releases []Release
	if err := json.Unmarshal(body, &releases); err != nil {
		return nil, fmt.Errorf("decode GitHub releases: %w", err)
	}
	return releases, nil
}

func releaseEndpoint(repository string) (string, error) {
	owner, repo, ok := strings.Cut(repository, "/")
	if !ok || !validPart(owner) || !validPart(repo) {
		return "", fmt.Errorf("invalid GitHub repository")
	}
	return "https://api.github.com/repos/" + repository + "/releases", nil
}

func validPart(part string) bool {
	if part == "" || part == "." || part == ".." {
		return false
	}
	const allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
	return strings.Trim(part, allowed) == ""
}

// Download writes a bounded, digest-verified file and publishes it by rename.
func (c *Client) Download(ctx context.Context, address, destination, digest string, limit int64) error {
	hash, want, err := checksum(digest)
	if err != nil {
		return err
	}
	if limit <= 0 || limit == math.MaxInt64 {
		return fmt.Errorf("invalid download size limit")
	}
	body, err := c.get(ctx, address)
	if err != nil {
		return err
	}
	defer body.Close()
	file, err := os.CreateTemp(filepath.Dir(destination), ".adam-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()

	n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if n == 0 || n > limit {
		return fmt.Errorf("unexpected download size %d (limit %d)", n, limit)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return fmt.Errorf("download checksum mismatch (expected %s, got %s)", want, got)
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), destination)
}

func checksum(value string) (hash.Hash, string, error) {
	raw := strings.ToLower(strings.TrimSpace(value))
	method, want, found := strings.Cut(raw, ":")
	if !found {
		method, want = "sha256", raw
	}
	var h hash.Hash
	switch method {
	case "sha256":
		h = sha256.New()
	case "sha512":
		h = sha512.New()
	default:
		return nil, "", fmt.Errorf("unsupported checksum algorithm %q", method)
	}
	if digest, err := hex.DecodeString(want); err != nil || len(digest) != h.Size() {
		return nil, "", fmt.Errorf("invalid %s checksum", method)
	}
	return h, want, nil
}

// VerifyELF checks that path is a native Linux executable before installation.
func VerifyELF(path string) error {
	file, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	machine, class := elf.EM_NONE, elf.ELFCLASS64
	switch runtime.GOARCH {
	case "amd64":
		machine = elf.EM_X86_64
	case "arm64":
		machine = elf.EM_AARCH64
	case "386":
		machine, class = elf.EM_386, elf.ELFCLASS32
	case "arm":
		machine, class = elf.EM_ARM, elf.ELFCLASS32
	}
	if machine == elf.EM_NONE || file.Machine != machine || file.Class != class || file.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("unexpected ELF architecture: %s %s %s", file.Machine, file.Class, file.Data)
	}
	if file.Type != elf.ET_EXEC && file.Type != elf.ET_DYN {
		return fmt.Errorf("unexpected ELF file type: %s", file.Type)
	}
	for _, program := range file.Progs {
		if program.Type == elf.PT_LOAD && program.Flags&elf.PF_X != 0 && file.Entry >= program.Vaddr &&
			file.Entry-program.Vaddr < program.Filesz {
			return nil
		}
	}
	return fmt.Errorf("ELF entry point is outside the executable segments")
}

// DownloadError marks a failed download before an installer changes the service.
type DownloadError struct {
	Err error
}

func (e *DownloadError) Error() string { return e.Err.Error() }
func (e *DownloadError) Unwrap() error { return e.Err }
