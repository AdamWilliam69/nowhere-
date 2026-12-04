package tuning

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/packages"
	"github.com/siyep/nowhere-/core/internal/service"
)

const TCPFitPath = "/usr/local/bin/tcpfit"
const tcpfitSource = "https://raw.githubusercontent.com/Kylin010/tcpfit/main/"
const xanmodList = "/etc/apt/sources.list.d/xanmod-release.list"
const xanmodKey = "/etc/apt/keyrings/xanmod-archive-keyring.gpg"

var tcpfitVersion = regexp.MustCompile(`(?m)^VERSION=["']?([A-Za-z0-9._-]+)`)
var safePackage = regexp.MustCompile(`^linux-[A-Za-z0-9.+_-]+$`)
var safeSuite = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func TCPFitVersion() string {
	data, err := readOriginal(TCPFitPath)
	if err != nil {
		return ""
	}
	version := tcpfitVersion.FindSubmatch(data)
	if version == nil {
		return ""
	}
	return string(version[1])
}

func (m Manager) InstallTCPFit(ctx context.Context, review func(version string, identical bool) (bool, error)) (string, error) {
	lease, err := acquire(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	dir, err := os.MkdirTemp("", "adam-tcpfit-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	client := netdl.New().SameOrigin()
	sums, err := client.Read(ctx, tcpfitSource+"SHA256SUMS", 128<<10)
	if err != nil {
		return "", err
	}
	digest := netdl.FileChecksum(string(sums), "tcpfit.sh", false)
	if !strings.HasPrefix(digest, "sha256:") {
		return "", fmt.Errorf("tcpfit SHA-256 is unavailable")
	}
	staged := filepath.Join(dir, "tcpfit.sh")
	if err := client.Download(ctx, tcpfitSource+"tcpfit.sh", staged, digest, 4<<20); err != nil {
		return "", err
	}
	data, err := os.ReadFile(staged)
	if err != nil {
		return "", err
	}
	version := tcpfitVersion.FindSubmatch(data)
	if !bytes.HasPrefix(data, []byte("#!")) || version == nil {
		return "", fmt.Errorf("incomplete tcpfit script")
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := (execx.Runner{Env: []string{"BASH_ENV=", "ENV="}}).Run(check, "bash", "--noprofile", "--norc", "-n", "--", staged); err != nil {
		return "", fmt.Errorf("tcpfit syntax check: %w", err)
	}
	if review != nil {
		installed, err := readOriginal(TCPFitPath)
		info, statErr := os.Lstat(TCPFitPath)
		identical := err == nil && statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 && bytes.Equal(installed, data)
		ok, reviewErr := review(string(version[1]), identical)
		if reviewErr != nil || !ok {
			return "", reviewErr
		}
	}
	if err := config.WriteAtomic(TCPFitPath, data, 0o755); err != nil {
		return "", err
	}
	_ = os.Remove("/usr/local/sbin/tcpfit.sh")
	return string(version[1]), nil
}

func (m Manager) RunTCPFit(ctx context.Context, args []string) error {
	return m.Runner.Run(ctx, TCPFitPath, args...)
}

type XanmodHost struct {
	Distro     string
	Codename   string
	CPU        int
	FreeMB     uint64
	SecureBoot bool
}

func (m Manager) XanmodHost(ctx context.Context) (XanmodHost, error) {
	capabilities := service.DetectCapabilities("", m.Control.Init)
	if runtime.GOARCH != "amd64" || !capabilities.XanModSupported {
		return XanmodHost{}, fmt.Errorf("XanMod requires an amd64 Debian or Ubuntu host with its own kernel")
	}
	machine, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return XanmodHost{}, err
	}
	fields := map[string]string{}
	for line := range strings.SplitSeq(string(machine), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			fields[key] = strings.Trim(value, " \"'")
		}
	}
	code := fields["VERSION_CODENAME"]
	if code == "" {
		code = fields["UBUNTU_CODENAME"]
	}
	if !safeSuite.MatchString(code) {
		return XanmodHost{}, fmt.Errorf("could not identify a supported distribution codename")
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs("/boot", &fs); err != nil {
		return XanmodHost{}, err
	}
	boot, _ := m.Runner.Output(ctx, "mokutil", "--sb-state")
	return XanmodHost{Distro: fields["ID"], Codename: code, CPU: cpuLevel(), FreeMB: uint64(fs.Bavail) * uint64(fs.Bsize) / (1 << 20),
		SecureBoot: strings.Contains(strings.ToLower(string(boot)), "secureboot enabled")}, nil
}

func cpuLevel() int {
	raw, _ := os.ReadFile("/proc/cpuinfo")
	flags := map[string]bool{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, _ := strings.Cut(line, ":")
		if strings.TrimSpace(key) == "flags" {
			for _, flag := range strings.Fields(value) {
				flags[flag] = true
			}
			break
		}
	}
	level := 1
	for _, group := range [][]string{
		{"cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"},
		{"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave"},
		{"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"},
	} {
		for _, flag := range group {
			if !flags[flag] {
				return level
			}
		}
		level++
	}
	return level
}

func (m Manager) InstallXanmod(ctx context.Context, host XanmodHost, report func(string)) (string, error) {
	lease, err := acquire(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	client := netdl.New().SameOrigin()
	suite := ""
	for _, candidate := range []string{"releases", host.Codename} {
		for _, file := range []string{"InRelease", "Release"} {
			probe, cancel := context.WithTimeout(ctx, 15*time.Second)
			found, _ := client.Head(probe, "https://deb.xanmod.org/dists/"+candidate+"/"+file)
			cancel()
			if found {
				suite = candidate
				break
			}
		}
		if suite != "" {
			break
		}
	}
	if suite == "" {
		if report != nil {
			report("XanMod 仓库没有当前发行版的软件包，未写入软件源")
		}
		return "", fmt.Errorf("XanMod has no repository suite for %s", host.Codename)
	}
	manager := packages.Manager{Distro: host.Distro, Name: "apt", Runner: m.Runner, SkipAPTUpdate: true}
	if err := manager.Install(ctx, "gnupg", "ca-certificates"); err != nil {
		if report != nil {
			report("依赖安装失败，请检查软件源与网络")
		}
		return "", err
	}
	key, err := client.Read(ctx, "https://dl.xanmod.org/archive.key", 128<<10)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "adam-xanmod-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	source, target := filepath.Join(dir, "archive.key"), filepath.Join(dir, "archive.gpg")
	if err := os.WriteFile(source, key, 0o600); err != nil {
		return "", err
	}
	if err := m.Runner.Run(ctx, "gpg", "--batch", "--no-options", "--dearmor", "--output", target, "--", source); err != nil {
		return "", err
	}
	keyring, err := os.ReadFile(target)
	if err != nil || len(keyring) == 0 {
		return "", fmt.Errorf("unable to import the XanMod repository key")
	}
	previousKey, err := readOptional(xanmodKey)
	if err != nil {
		return "", err
	}
	previousList, err := readOptional(xanmodList)
	if err != nil {
		return "", err
	}
	for _, path := range []string{xanmodKey, xanmodList} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
	}
	rollback := func(cause error) (string, error) {
		restore := errors.Join(replaceFile(xanmodList, previousList), replaceFile(xanmodKey, previousKey))
		if restore == nil && report != nil {
			report("已恢复原有 XanMod 软件源配置")
		}
		return "", errors.Join(cause, restore)
	}
	if err := config.WriteAtomic(xanmodKey, keyring, 0o644); err != nil {
		return "", err
	}
	aptSource := "deb [arch=amd64 signed-by=" + xanmodKey + "] https://deb.xanmod.org " + suite + " main\n"
	if err := config.WriteAtomic(xanmodList, []byte(aptSource), 0o644); err != nil {
		return rollback(err)
	}
	if report != nil {
		report("正在更新软件包列表 ...")
	}
	if err := m.Runner.Run(ctx, "apt-get", xanmodIndexArgs()...); err != nil {
		return rollback(err)
	}
	cpu := strconv.Itoa(min(3, max(host.CPU, 1)))
	options := []string{"linux-xanmod-lts-x64v" + cpu}
	if cpu != "1" {
		options = append([]string{"linux-xanmod-x64v" + cpu}, options...)
	}
	for _, name := range options {
		if (execx.Runner{}).Run(ctx, "apt-cache", "show", name) != nil {
			continue
		}
		apt := m.Runner
		apt.Env = append(append([]string{}, apt.Env...), "DEBIAN_FRONTEND=noninteractive")
		if err := apt.Run(ctx, "apt-get", "install", "-y", "--", name); err != nil {
			if report != nil {
				report("内核包安装失败")
			}
			return rollback(err)
		}
		return name, nil
	}
	if report != nil {
		report("软件源中没有与本机指令集和发行版兼容的 XanMod 内核包")
	}
	return rollback(fmt.Errorf("no compatible XanMod package is available for x86-64-v%s on %s", cpu, host.Codename))
}

func xanmodIndexArgs() []string {
	return []string{"update", "-qq",
		"-o", "Dir::Etc::sourcelist=" + xanmodList,
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0",
		"-o", "APT::Update::Error-Mode=any",
	}
}

func (m Manager) InstalledKernelPackages(ctx context.Context, pattern string) []string {
	out, _ := m.Runner.Output(ctx, "dpkg-query", "-W", "-f=${Status} ${Package}\\n", pattern)
	var names []string
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 4 && fields[0] == "install" && fields[2] == "installed" && safePackage.MatchString(fields[3]) {
			names = append(names, fields[3])
		}
	}
	return names
}

func (m Manager) RemoveXanmod(ctx context.Context, report func(string, ...any)) error {
	lease, err := acquire(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	var pkgs []string
	for _, name := range m.InstalledKernelPackages(ctx, "linux-*xanmod*") {
		if strings.Contains(name, "xanmod") {
			pkgs = append(pkgs, name)
		}
	}
	if len(pkgs) == 0 {
		if report != nil {
			report("没有检测到已安装的 XanMod 内核包")
		}
		return nil
	}
	boot := false
	for _, name := range m.InstalledKernelPackages(ctx, "linux-image-*") {
		if strings.Contains(name, "xanmod") || strings.Contains(name, "-unsigned") || strings.HasSuffix(name, "-dbg") {
			continue
		}
		image := "/boot/vmlinuz-" + strings.TrimPrefix(name, "linux-image-")
		if info, err := os.Stat(image); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			if report != nil {
				report("检查到可启动的发行版内核：%s", image)
			}
			boot = true
			break
		}
	}
	if !boot {
		if report != nil {
			report("请先安装发行版内核：Debian 用 apt install linux-image-amd64，Ubuntu 用 apt install linux-image-generic")
		}
		return fmt.Errorf("no other installed bootable kernel was found")
	}
	apt := m.Runner
	apt.Env = append(append([]string{}, apt.Env...), "DEBIAN_FRONTEND=noninteractive")
	if err := apt.Run(ctx, "apt-get", append([]string{"purge", "-y", "--"}, pkgs...)...); err != nil {
		return err
	}
	if _, err := exec.LookPath("update-grub"); err == nil {
		if err := m.Runner.Run(ctx, "update-grub"); err != nil {
			if report != nil {
				report("update-grub 执行失败！请手动检查 /boot/grub/grub.cfg 后再重启")
			}
			return err
		}
	}
	err = errors.Join(replaceFile(xanmodList, nil), replaceFile(xanmodKey, nil))
	if err == nil && report != nil {
		report("XanMod 内核已卸载，重启后生效")
	}
	return err
}

func readOptional(path string) ([]byte, error) {
	data, err := readOriginal(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return data, err
}
