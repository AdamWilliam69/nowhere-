package netdl

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const binaryLimit = 128 << 20
const unpackedLimit = 256 << 20

func (r Release) Asset(name string) (Asset, bool) {
	for _, asset := range r.Assets {
		if asset.Name == name {
			return asset, true
		}
	}
	return Asset{}, false
}

// FileChecksum finds an exact filename in an upstream checksum listing.
// Some upstreams publish one checksum beside each artifact without a filename.
func FileChecksum(listing, asset string, single bool) string {
	for line := range strings.SplitSeq(listing, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 1 && single {
			return checksumField(fields[0])
		}
		if len(fields) == 2 && strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./") == asset {
			return checksumField(fields[0])
		}
	}
	return ""
}

func checksumField(raw string) string {
	prefix := "sha256:"
	if len(raw) == 128 {
		prefix = "sha512:"
	}
	value := prefix + raw
	if _, _, err := checksum(value); err == nil {
		return value
	}
	return ""
}

func (r Release) NotesChecksum(asset string) string {
	matches := regexp.MustCompile(`(?:^|[^A-Za-z0-9._-])` + regexp.QuoteMeta(asset) +
		"(?:[\\s:`|]+)([A-Fa-f0-9]{64})(?:[^A-Fa-f0-9]|$)").FindStringSubmatch(r.Body)
	if len(matches) == 2 {
		return checksumField(matches[1])
	}
	return ""
}

type BinaryAsset struct {
	Name   string
	Member string
	Digest string
}

// FetchBinary stages a verified ELF executable for the current architecture.
func (c *Client) FetchBinary(ctx context.Context, r Release, spec BinaryAsset, dir string) (string, error) {
	asset, ok := r.Asset(spec.Name)
	if !ok {
		return "", fmt.Errorf("release %s does not contain %s", r.Tag, spec.Name)
	}
	if !validPart(spec.Name) || (spec.Member != "" && !validPart(spec.Member)) {
		return "", fmt.Errorf("invalid release asset or binary name")
	}
	digest := asset.Digest
	if digest == "" {
		digest = spec.Digest
	}
	if digest == "" {
		return "", fmt.Errorf("release asset %s has no trusted checksum", spec.Name)
	}
	limit := int64(unpackedLimit)
	if asset.Size > limit {
		return "", fmt.Errorf("release asset %s exceeds the download limit", spec.Name)
	}
	source := filepath.Join(dir, spec.Name)
	if err := c.Download(ctx, asset.URL, source, digest, limit); err != nil {
		return "", err
	}
	binary := source
	if spec.Member != "" {
		binary = filepath.Join(dir, spec.Member)
		if err := ExtractMember(source, binary, spec.Member, binaryLimit); err != nil {
			return "", err
		}
	}
	if err := VerifyELF(binary); err != nil {
		return "", err
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		return "", err
	}
	return binary, nil
}

// ExtractMember copies a regular tar.gz or zip member to a caller-selected path.
// Archive member names are never used as filesystem destinations.
func ExtractMember(source, destination, desired string, limit int64) error {
	if !validPart(desired) || limit < 1 || limit > unpackedLimit {
		return fmt.Errorf("invalid archive member or size limit")
	}
	staged, err := os.CreateTemp(filepath.Dir(destination), ".adam-extract-")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	defer staged.Close()

	switch {
	case strings.HasSuffix(source, ".zip"):
		err = extractZip(source, desired, limit, staged)
	case strings.HasSuffix(source, ".tgz") || strings.HasSuffix(source, ".tar.gz"):
		err = extractTar(source, desired, limit, staged)
	default:
		err = fmt.Errorf("unsupported release archive")
	}
	if err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	return os.Rename(staged.Name(), destination)
}

func matchingMember(name, target string) bool {
	if strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == ".." {
			return false
		}
	}
	return path.Base(name) == target
}

func extractZip(filename, target string, limit int64, out io.Writer) error {
	input, err := zip.OpenReader(filename)
	if err != nil {
		return err
	}
	defer input.Close()
	found := false
	for _, member := range input.File {
		if !matchingMember(member.Name, target) {
			continue
		}
		if found || !member.Mode().IsRegular() || member.UncompressedSize64 == 0 || member.UncompressedSize64 > uint64(limit) {
			return fmt.Errorf("ambiguous or invalid archive member %s", target)
		}
		reader, err := member.Open()
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(reader, limit+1))
		err = errors.Join(copyErr, reader.Close())
		if err != nil {
			return err
		}
		if n != int64(member.UncompressedSize64) {
			return fmt.Errorf("unexpected extracted size for %s", target)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("release archive does not contain %s: %w", target, os.ErrNotExist)
	}
	return nil
}

func extractTar(filename, target string, limit int64, out io.Writer) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()
	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gzipReader.Close()
	budget := &io.LimitedReader{R: gzipReader, N: unpackedLimit + 1}
	reader := tar.NewReader(budget)
	found := false
	for {
		entry, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if !matchingMember(entry.Name, target) {
			continue
		}
		if found || entry.Typeflag != tar.TypeReg || entry.Size < 1 || entry.Size > limit {
			return fmt.Errorf("ambiguous or invalid archive member %s", target)
		}
		if _, err := io.Copy(out, reader); err != nil {
			return err
		}
		found = true
	}
	if _, err := io.Copy(io.Discard, budget); err != nil {
		return err
	}
	if budget.N == 0 {
		return fmt.Errorf("release archive exceeds decompression limit")
	}
	if !found {
		return fmt.Errorf("release archive does not contain %s: %w", target, os.ErrNotExist)
	}
	return nil
}
