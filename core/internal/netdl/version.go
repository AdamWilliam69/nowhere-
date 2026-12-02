package netdl

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type Version struct {
	numbers [4]uint32
	pre     string
}

var releaseVersion = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+){1,3})([-A-Za-z0-9.]*)?(?:\+[A-Za-z0-9.-]+)?$`)
var releaseSuffix = regexp.MustCompile(`^([^0-9]*)([0-9]+)$`)

func ParseVersion(tag string) (Version, error) {
	var version Version
	match := releaseVersion.FindStringSubmatch(strings.TrimSpace(tag))
	if match == nil {
		return version, fmt.Errorf("invalid release version %q", tag)
	}
	for i, field := range strings.Split(match[1], ".") {
		n, err := strconv.ParseUint(field, 10, 32)
		if err != nil {
			return version, fmt.Errorf("invalid release version %q", tag)
		}
		version.numbers[i] = uint32(n)
	}
	version.pre = match[2]
	return version, nil
}

func (v Version) Major() uint32 {
	return v.numbers[0]
}

func (v Version) Compare(other Version) int {
	for i, n := range v.numbers {
		if n != other.numbers[i] {
			return cmp.Compare(n, other.numbers[i])
		}
	}
	switch {
	case v.pre == other.pre:
		return 0
	case v.pre == "":
		return 1
	case other.pre == "":
		return -1
	}
	a, b := releaseSuffix.FindStringSubmatch(v.pre), releaseSuffix.FindStringSubmatch(other.pre)
	if a != nil && b != nil && a[1] == b[1] {
		x, xErr := strconv.ParseUint(a[2], 10, 32)
		y, yErr := strconv.ParseUint(b[2], 10, 32)
		if xErr == nil && yErr == nil {
			return cmp.Compare(x, y)
		}
	}
	return cmp.Compare(v.pre, other.pre)
}
