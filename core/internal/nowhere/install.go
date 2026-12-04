package nowhere

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/nowhere/egress"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/packages"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	portalFile = dir + "/nowhere.env"
	egressFile = dir + "/egress.env"
	activeCrt  = dir + "/certs/active/fullchain.pem"
	activeKey  = dir + "/certs/active/privkey.pem"
)

type InstallOptions struct {
	Adam, Tag, Role       string
	Values                map[string]string
	Reconfigure           bool
	PeersUpgraded         bool
	RefreshBinary         bool
	SyncPorts             bool
	IgnoreOccupiedPorts   bool
	CheckCertificateReuse bool
	DNS                   acme.DNSOptions
	Progress              func(string)
}

func Role() string {
	if !Installed() {
		return ""
	}
	return currentRole()
}

func Installed() bool {
	info, err := os.Lstat(binary)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func Settings(role string) (map[string]string, error) {
	file := portalFile
	if role == "egress" {
		file = egressFile
	}
	return config.ParseSafeEnvFile(file, nil)
}

func hostLock(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, "/run/adam-maintain.lock")
}

func Install(ctx context.Context, ctl service.Controller, options InstallOptions) (string, error) {
	lease, err := hostLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	return InstallLocked(ctx, ctl, options)
}

// InstallLocked provisions one role while the caller holds the host maintenance lock.
func InstallLocked(ctx context.Context, ctl service.Controller, options InstallOptions) (version string, result error) {
	if options.Role != "portal" && options.Role != "egress" {
		return "", fmt.Errorf("choose the Nowhere portal or egress role")
	}
	progress := options.Progress
	if progress == nil {
		progress = func(string) {}
	}
	oldRole := Role()
	values := make(map[string]string)
	if options.Reconfigure || oldRole == options.Role {
		old, err := Settings(options.Role)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		maps.Copy(values, old)
	}
	maps.Copy(values, options.Values)
	var expected []portal.Listener
	var parsedEgress egress.Connection
	file := portalFile
	uriKey := "NOWHERE_PORTAL"
	if options.Role == "portal" {
		if values["PUBLIC_HOST_VALUE"] == "" && values["DOMAIN_VALUE"] == "" {
			values["PUBLIC_HOST_VALUE"] = netdl.PublicHost(ctx)
		}
		if err := portal.Prepare(values); err != nil {
			return "", err
		}
		if values["TLS_MODE_VALUE"] == "2" {
			values["CRT_RUNTIME_VALUE"], values["KEY_PEM_RUNTIME_VALUE"] = activeCrt, activeKey
		} else {
			values["CERT_METHOD_VALUE"] = "self-signed"
			for _, name := range []string{"CRT_VALUE", "KEY_PEM_VALUE", "CRT_RUNTIME_VALUE", "KEY_PEM_RUNTIME_VALUE"} {
				delete(values, name)
			}
		}
		uri, listeners, err := portal.BuildURL(values)
		if err != nil {
			return "", err
		}
		values[uriKey], expected = uri, listeners
		progress("安装前端口占用检测")
		if !options.IgnoreOccupiedPorts {
			if err := checkPortalPorts(ctx, expected); err != nil {
				return "", &InstallFieldError{Step: "listeners", Err: err}
			}
			progress("目标端口空闲，可以使用")
		} else {
			progress("按确认跳过端口检测；如果端口仍被占用，服务可能无法启动")
		}
	} else {
		file, uriKey = egressFile, "NOWHERE_EGRESS"
		var err error
		parsedEgress, err = egress.Parse(values[uriKey])
		if err != nil {
			return "", err
		}
		timeout := values["EGRESS_HANDSHAKE_TIMEOUT"]
		if !portal.ValidTimeout(timeout) {
			return "", fmt.Errorf("invalid Nowhere Egress handshake timeout")
		}
		prelude := values["EGRESS_PRELUDE"]
		if prelude != "" && portal.Prelude(prelude) != prelude {
			return "", fmt.Errorf("invalid Nowhere Egress prelude")
		}
		values["EGRESS_PRELUDE"] = portal.Prelude(prelude)
		values["EGRESS_PORTAL_HOST"], values["EGRESS_PORTAL_PORT"] = strings.Trim(parsedEgress.Host, "[]"), strconv.Itoa(parsedEgress.Port)
		values["EGRESS_CARRIER"], values["EGRESS_MORPH_GRADE"], values["EGRESS_MORPH_CIPHER"] = parsedEgress.Carrier, parsedEgress.Grade, parsedEgress.Cipher
		values["EGRESS_MORPH"] = "0"
		if parsedEgress.Morph {
			values["EGRESS_MORPH"] = "1"
		}
		values["EGRESS_HANDSHAKE_TIMEOUT"] = timeout
	}

	current := ""
	if Installed() {
		var err error
		current, err = Version(ctx)
		if err != nil && !(options.Role == "egress" && options.RefreshBinary) {
			return "", err
		}
	} else if _, err := os.Lstat(binary); !os.IsNotExist(err) {
		return "", fmt.Errorf("invalid existing Nowhere executable")
	}
	mode, grade, cipher, carrier := values["MORPH_VALUE"] != "0", values["MORPH_GRADE_VALUE"], values["MORPH_CIPHER_VALUE"], ""
	if options.Role == "egress" {
		mode, grade, cipher, carrier = parsedEgress.Morph, parsedEgress.Grade, parsedEgress.Cipher, parsedEgress.Carrier
	}
	minimum := minimumVersion(mode, grade, cipher, carrier)
	installedVersion, parseErr := netdl.ParseVersion(current)
	upgradeEgress := options.Role == "egress" && parseErr == nil &&
		installedVersion.Major() == 3 && installedVersion.Compare(minimum) < 0
	var candidate string
	version = current
	if options.Role == "portal" {
		progress("准备 Nowhere 二进制")
	}
	if current == "" || options.Tag != "" || upgradeEgress || options.RefreshBinary {
		progress("下载 Nowhere 二进制")
		work, err := os.MkdirTemp("", "adam-nowhere-install-")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(work)
		client := netdl.New()
		tag := options.Tag
		if tag != "" {
			tag = "v" + strings.TrimPrefix(tag, "v")
		}
		release, err := client.GitHubRelease(ctx, repository, tag)
		if err != nil {
			return "", err
		}
		if release.Draft || tag != "" && tag != release.Tag {
			return "", fmt.Errorf("unexpected Nowhere release")
		}
		version = release.Tag
		candidate, err = verifiedCandidate(ctx, client, release, work)
		if err != nil {
			return "", &netdl.DownloadError{Err: err}
		}
		progress("候选二进制已通过发布校验与试运行")
	} else if options.Role == "portal" {
		progress("使用已安装的 Nowhere 二进制，无需重新下载")
	}
	next, err := netdl.ParseVersion(version)
	if err != nil || next.Major() != 3 || next.Compare(minimum) < 0 {
		return "", fmt.Errorf("selected Nowhere version does not support the requested NW3 options")
	}
	if oldRole == "portal" && options.Role == "portal" && current != "" && !options.PeersUpgraded {
		prelude, _ := netdl.ParseVersion("v3.2.0")
		if installedVersion.Compare(prelude) < 0 && next.Compare(prelude) >= 0 {
			return "", fmt.Errorf("confirm legacy Portal peers are upgraded before crossing Nowhere v3.2.0")
		}
	}
	if err := os.Mkdir(dir, 0o750); err != nil && !os.IsExist(err) {
		return "", err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", fmt.Errorf("Nowhere configuration path must be a directory")
	}
	paths := []string{file, runtimeFile, dir + "/role", unitPath(ctl.Init), probe.PinPath}
	var restoreCertificate func() error
	if options.Role == "portal" && values["TLS_MODE_VALUE"] == "2" {
		restore, legacy, err := cert.SaveActiveGeneration(filepath.Dir(filepath.Dir(activeCrt)))
		if err != nil {
			return "", err
		}
		restoreCertificate = restore
		if legacy {
			paths = append(paths, activeCrt, activeKey)
		}
	}
	if candidate != "" {
		paths = append(paths, binary, binary+".previous", versionPath, previousVersionPath)
	}
	saved, err := snapshot(paths)
	if err != nil {
		return "", err
	}
	active := ctl.Init != "none" && ctl.Control(ctx, "is-active", "nowhere") == nil
	enabled := ctl.Init != "none" && ctl.Control(ctx, "is-enabled", "nowhere") == nil
	changed, started := false, false
	defer func() {
		if result == nil || !changed {
			return
		}
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		result = errors.Join(result, saved.restore())
		if restoreCertificate != nil {
			result = errors.Join(result, restoreCertificate())
		}
		if started {
			result = errors.Join(result, recoverService(restore, ctl, active, enabled))
		}
	}()
	if options.Role == "portal" {
		progress("准备运行环境与证书依赖")
	}
	name, gid := "root", 0
	if group, err := service.EnsureSystemUser(ctx, "nowhere"); err == nil {
		name, gid = "nowhere", group
	} else {
		progress("创建专用低权用户失败，继续以 root 运行")
	}
	changed = true
	if options.Role == "portal" && values["TLS_MODE_VALUE"] == "2" {
		if options.Progress != nil {
			checkPortalIPv6(ctx, progress)
		}
		if err := configureCertificate(ctx, ctl, values, name, options, progress); err != nil {
			return "", &InstallFieldError{Step: "certificate", Err: err}
		}
		progress("证书文件已验证并部署")
	} else if options.Role == "portal" {
		progress("配置 TLS 证书")
		progress("tls=1 由 Nowhere 启动时生成自签证书，无需申请或读取证书文件")
	}
	if candidate != "" {
		if err := publishRelease(candidate, current, version, saved[binary].data); err != nil {
			return "", err
		}
	}
	projected := map[string]string{uriKey: values[uriKey]}
	timeout := values["HANDSHAKE_TIMEOUT_VALUE"]
	if options.Role == "egress" {
		timeout = values["EGRESS_HANDSHAKE_TIMEOUT"]
		projected["NOW_MORPH_TCP_PRELUDE"] = values["EGRESS_PRELUDE"]
		projected["NOW_MORPH_UDP_PRELUDE"] = values["EGRESS_PRELUDE"]
	}
	if timeout != "" && timeout != "auto" {
		projected["NOW_HANDSHAKE_TIMEOUT"] = timeout
	}
	progress("保存配置")
	for path, settings := range map[string]map[string]string{file: values, runtimeFile: projected} {
		if err := config.WriteSafeEnvAtomic(path, settings, 0o750, 0o600); err != nil {
			return "", err
		}
	}
	if err := config.WriteAtomic(dir+"/role", []byte(options.Role+"\n"), 0o644); err != nil {
		return "", err
	}
	if err := protectFiles(gid); err != nil {
		return "", err
	}
	progress("创建系统服务")
	if err := writeUnit(ctl.Init, options.Adam, name, gid, uriKey); err != nil {
		return "", err
	}
	if options.Role == "portal" || ctl.Init != "none" {
		progress("启动系统服务并检查监听端口")
	}
	if ctl.Init != "none" {
		started = true
		if err := activate(ctx, ctl, expected); err != nil {
			if options.Progress != nil {
				return "", &InstallFieldError{Step: "activation", Err: err}
			}
			return "", err
		}
		if options.Role == "portal" {
			progress("服务启动成功，且已确认端口正在监听")
		}
	} else {
		progress("当前为无 init 容器环境（无 systemd/OpenRC），仅生成配置文件，不启动守护进程")
	}
	if err := os.Remove(probe.PinPath); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if ctl.Init != "none" && options.Role == "portal" && values["TLS_MODE_VALUE"] == "1" {
		if pin, err := probe.RefreshPin(ctx, ctl.Init); err != nil && ctl.Runner.Err != nil {
			fmt.Fprintln(ctl.Runner.Err, err)
		} else if pin != "" {
			progress("自签指纹已写入 /etc/nowhere/tls-pin.txt，请同步更新 Vector/Egress 的 pin=")
		}
	}
	if options.SyncPorts {
		progress("同步防火墙与保留端口")
		if err := syncPorts(ctx, ctl); err != nil && ctl.Runner.Err != nil {
			fmt.Fprintln(ctl.Runner.Err, err)
		}
	}
	return version, nil
}

// InstallFieldError tells the wizard which input step can recover from a failed install.
type InstallFieldError struct {
	Step string
	Err  error
}

func (e *InstallFieldError) Error() string { return e.Err.Error() }
func (e *InstallFieldError) Unwrap() error { return e.Err }

func checkPortalPorts(ctx context.Context, listeners []portal.Listener) error {
	registry := ports.CollectListeners(ports.Discover(ctx, ""))
	for _, listener := range listeners {
		if owner, found := registry.CheckConflict(listener.Port, listener.Protocol, "nowhere"); found {
			return fmt.Errorf("Nowhere port %d/%s is reserved by %s", listener.Port, listener.Protocol, owner)
		}
		process := ""
		for _, entry := range registry.Entries {
			if entry.Service == "nowhere" && entry.Proto == listener.Protocol && entry.Port == listener.Port {
				process = "nowhere"
				break
			}
		}
		busy, err := ports.ListeningOther(ctx, listener.Port, listener.Protocol, process)
		if err != nil {
			return err
		}
		if busy {
			return fmt.Errorf("Nowhere port %d/%s is already listening", listener.Port, listener.Protocol)
		}
	}
	return nil
}

func configureCertificate(ctx context.Context, ctl service.Controller, values map[string]string, serviceUser string, options InstallOptions, progress func(string)) error {
	domain, method := values["DOMAIN_VALUE"], values["CERT_METHOD_VALUE"]
	if method == "" {
		method = "manual"
		values["CERT_METHOD_VALUE"] = method
	}
	chain, key := values["CRT_VALUE"], values["KEY_PEM_VALUE"]
	dns := options.DNS
	issue := acme.IssueWithDNS
	if managed := acme.ManagedCertificate(method, domain); options.CheckCertificateReuse && managed.Chain != "" {
		if chain != "" && key != "" {
			managed = acme.Certificate{Chain: chain, Key: key}
		}
		chain, key = "", ""
		if remaining, matches := managed.RemainingValidity(domain, time.Now()); matches {
			currentMethod := acme.CertbotMethod(domain)
			sameMethod := !acme.UsesCertbot(method) || currentMethod == "" || currentMethod == method
			switch {
			case remaining < acme.MinimumReuseValidity:
				issue = acme.ReissueWithDNS
				progress("现有证书剩余有效期不足 15 天，将重新签发")
			case sameMethod:
				chain, key = managed.Chain, managed.Key
				if method == "cloudflare-dns" {
					if err := dns.SaveCloudflareCredentials(ctx); err != nil {
						return err
					}
				}
				progress("现有证书匹配且至少剩余 15 天有效期，跳过重新签发")
			default:
				issue = acme.ReissueWithDNS
				progress("现有证书的续期方式不同，将重新签发以切换续期方式")
			}
		}
	}
	if method != "manual" && (chain == "" || key == "") {
		if method == "letsencrypt-http" || method == "cloudflare-dns" {
			if _, err := exec.LookPath("certbot"); err != nil {
				manager := packages.Manager{Distro: service.DetectDistro(""), Name: service.DetectPkgMgr(), Runner: ctl.Runner, Progress: ctl.Progress}
				pkgs := []string{"certbot"}
				if method == "cloudflare-dns" {
					pkgs = append(pkgs, "py3-certbot-dns-cloudflare")
					if manager.Name != "apk" {
						pkgs[len(pkgs)-1] = "python3-certbot-dns-cloudflare"
					}
				}
				if err := manager.Install(ctx, pkgs...); err != nil {
					return err
				}
			}
		}
		progress("申请 TLS 证书")
		if method == "cloudflare-dns" {
			progress("申请证书中（Cloudflare DNS-01，约需 30-60 秒）...")
		}
		dns.Plugin = values["DNS_API_VALUE"]
		material, err := issue(ctx, ctl, method, domain, values["CERT_EMAIL_VALUE"], dns)
		if err != nil {
			return err
		}
		chain, key = material.Chain, material.Key
	} else {
		progress("配置 TLS 证书")
	}
	leaf, err := cert.ParseLeafCert(chain)
	if err != nil {
		return err
	}
	now := time.Now()
	if leaf.NotBefore.After(now) {
		return fmt.Errorf("Nowhere certificate is not valid yet (notBefore %s); check the system clock", leaf.NotBefore.Format(time.RFC3339))
	}
	if leaf.VerifyHostname(domain) != nil || !leaf.NotAfter.After(now) {
		return fmt.Errorf("Nowhere certificate does not cover %s or is outside its validity period", domain)
	}
	values["CRT_VALUE"], values["KEY_PEM_VALUE"] = chain, key
	_, err = cert.SyncCertCopy(chain, key, activeCrt, activeKey, serviceUser)
	if err == nil && ctl.Progress != nil {
		if chainPEM, readErr := os.ReadFile(chain); readErr == nil {
			cert.ReportSystemChain(chainPEM, ctl.Report)
		}
	}
	return err
}

func publishRelease(candidate, current, next string, previous []byte) error {
	data, err := os.ReadFile(candidate)
	if err != nil {
		return err
	}
	if previous != nil {
		if err := config.WriteAtomic(binary+".previous", previous, 0o755); err != nil {
			return err
		}
		if err := config.WriteAtomic(previousVersionPath, []byte(current+"\n"), 0o644); err != nil {
			return err
		}
	}
	if err := config.WriteAtomic(binary, data, 0o755); err != nil {
		return err
	}
	return config.WriteAtomic(versionPath, []byte(next+"\n"), 0o644)
}

func unitPath(init string) string {
	switch init {
	case "systemd":
		return "/etc/systemd/system/nowhere.service"
	case "openrc":
		return "/etc/init.d/nowhere"
	default:
		return "/etc/adam/services/nowhere.env"
	}
}

type savedFile struct {
	data     []byte
	mode     os.FileMode
	uid, gid int
}

type savedFiles map[string]savedFile

func snapshot(paths []string) (savedFiles, error) {
	files := make(savedFiles, len(paths))
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			files[path] = savedFile{}
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 128<<20 {
			return nil, fmt.Errorf("invalid managed Nowhere file %s", filepath.Base(path))
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		owner := info.Sys().(*syscall.Stat_t)
		uid, gid := int(owner.Uid), int(owner.Gid)
		files[path] = savedFile{data, info.Mode().Perm(), uid, gid}
	}
	return files, nil
}

func (files savedFiles) restore() error {
	var result error
	for path, file := range files {
		if file.data == nil {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				result = errors.Join(result, err)
			}
			continue
		}
		if err := config.WriteAtomic(path, file.data, file.mode); err != nil {
			result = errors.Join(result, err)
		} else {
			result = errors.Join(result, os.Chown(path, file.uid, file.gid))
		}
	}
	return result
}

func recoverService(ctx context.Context, ctl service.Controller, active, enabled bool) error {
	var result error
	if ctl.Init == "systemd" {
		result = ctl.Runner.Run(ctx, "systemctl", "daemon-reload")
	}
	if enabled {
		result = errors.Join(result, ctl.Control(ctx, "enable", "nowhere"))
	} else if ctl.Control(ctx, "is-enabled", "nowhere") == nil {
		result = errors.Join(result, ctl.Control(ctx, "disable", "nowhere"))
	}
	if active {
		return errors.Join(result, ctl.Control(ctx, "restart", "nowhere"))
	}
	if ctl.Control(ctx, "is-active", "nowhere") == nil {
		result = errors.Join(result, ctl.Control(ctx, "stop", "nowhere"))
	}
	return result
}
