package contract

import (
	"context"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/lock"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSandboxInstall(t *testing.T) {
	image := os.Getenv("ADAM_SANDBOX_IMAGE")
	if image == "" {
		t.Skip("set ADAM_SANDBOX_IMAGE to run the complete install flow")
	}
	assets := prepareAssets(t)
	for _, lang := range []string{"en", "zh"} {
		t.Run(lang, func(t *testing.T) {
			t.Parallel()
			runInContainer(t, assets, image, "sandbox-install-"+lang)
		})
	}
}

func contractSandboxInstall(t *testing.T, lang string) {
	const adam = "/usr/local/bin/adam"
	f := newFixture(t)
	f.require(!available("go"), "install sandbox must start without a Go toolchain")
	tmp := t.TempDir()
	f.mkdir(filepath.Join(tmp, "bin"))
	f.mkdirAll("/etc/systemd/system")
	f.setenv("PATH", filepath.Join(tmp, "bin")+":"+os.Getenv("PATH"))
	f.unsetenv("ADAM_LANG")
	langFile := filepath.Join(tmp, "lang")
	f.setenv("ADAM_LANG_FILE", langFile)
	f.setenv("LC_ALL", "C.UTF-8")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", filepath.Join(tmp, "calls"))
	f.setenv("TEST_STATUS", tmp)
	f.stub(filepath.Join(tmp, "bin", "ufw"), "sandbox-ufw")
	f.setenv("ADAM_BACKUP_DIR", filepath.Join(tmp, "backups"))
	stage := "/fixtures/transition"
	f.setenv("TEST_ADAM_CANDIDATE", filepath.Join(stage, "adam-core-linux-"+runtime.GOARCH))
	f.startProxy("/fixtures/release-proxy", tmp)
	f.stub(filepath.Join(tmp, "bin", "systemctl"), "sandbox-systemctl")
	f.stub(filepath.Join(tmp, "bin", "ss"), "sandbox-ss")
	f.stub(filepath.Join(tmp, "bin", "journalctl"), "nowhere-cli-journalctl")
	if os.Getenv("ADAM_SANDBOX_OFFLINE_QR_APT") == "" {
		f.stub(filepath.Join(tmp, "bin", "apt-get"), "sandbox-apt")
	} else {
		f.require(!available("qrencode"), "the offline package install test must start without qrencode")
	}
	expect := func(r result, english, chinese string) {
		t.Helper()
		f.success(r)
		f.require(utf8.ValidString(r.stdout) && !strings.ContainsRune(r.stdout, '\uFFFD'), "output must contain valid UTF-8 text")
		want := english
		if lang == "zh" {
			want = chinese
		}
		f.require(strings.Contains(r.stdout, want), fmt.Sprintf("missing %q in %s\n%s", want, r.description, r.stdout))
	}

	bootstrap := filepath.Join(stage, "adam-bootstrap-linux-"+runtime.GOARCH)
	language := "1"
	if lang == "en" {
		language = "2"
	}
	main := f.terminal("invalid\n"+language+"\n1\n1\n4\nportal.example.test\nadmin@example.test\n1\nq\n\n0\n0\n",
		bootstrap, "--from-local", "/fixtures/adam-core", "--", "menu")
	expect(main, "Adam Nowhere Portal Manager", "Adam Nowhere Portal 一键管理脚本")
	expect(main, "Protocols", "协议安装")
	expect(main, "System", "系统管理")
	expect(main, "[0-11]:", "[0-11]:")
	expect(main, "11) Uninstall Adam", "11) 脚本卸载")
	expect(main, "Choose 1 for Nowhere", "选择 1 进入 Nowhere")
	expect(main, "Step 1: Choose how to get the certificate", "第 1 步：选择证书获取方式")
	expect(main, "type q to cancel", "输入 q 取消")
	expect(main, "无效选择", "无效选择")
	equal(f, strings.Count(main.stdout, "1) 中文 (zh)"), 1)
	equal(f, f.readText(langFile), lang)
	f.setenv("ADAM_LANG", lang)
	equal(f, f.readLink(adam), "adam-core")
	f.checkFile("/etc/systemd/system/adam-maintain.timer", "-f", true)
	expect(f.terminal("", adam, "shortcuts"), "Shortcut commands installed", "快捷命令已安装完成")
	expect(f.terminal("", adam, "watchdog"), "No enabled managed services to check", "暂无已启用的受管服务需要巡检")
	t.Log("installed Adam and opened its menu in the clean container")

	run := func(args ...string) result {
		return f.command(append([]string{adam, "--yes", "--non-interactive"}, args...)...)
	}
	for _, input := range []string{
		"4\nportal.example.test\nadmin@example.test\n1\nq\n",
		"4\nportal.example.test\nadmin@example.test\n2\nq\n",
	} {
		cancelled := f.terminal(input, adam, "nowhere", "install")
		expect(cancelled, "type q to cancel", "输入 q 取消")
		expect(cancelled, "Cancelled", "已取消")
		f.checkFile("/etc/cloudflare/credentials.ini", "-e", false)
		f.checkFile("/usr/local/bin/nowhere", "-e", false)
	}
	f.touch(filepath.Join(tmp, "occupied"))
	inactiveUFW := filepath.Join(tmp, "ufw-inactive")
	f.touch(inactiveUFW)
	f.unsetenv("ADAM_LANG")
	portalForm := strings.Join([]string{
		"invalid", language, "9", "1", "public.example.test", "9", "2",
		"19666", "19667", "", "", "", "", "9", "", "", "", "",
		"3", "", "", "", "", "", "", "", "", "",
		"4", "2", "invalid", "n", "", "", "", "", "4", "3", "", "", "",
	}, "\n")
	const draftPath = "/etc/nowhere/.install-draft.env"
	interrupted := f.terminalWithin(8*time.Second, portalForm+"3\n\n\n2\n1\n1\n\n", adam, "nowhere", "install")
	f.reject(interrupted, "the installer must still be waiting at the confirmation page")
	draft := f.read(draftPath)
	f.require(strings.Contains(draft, "MORPH_GRADE_VALUE=\"core\""), "a numbered edit must checkpoint its draft before the next confirmation")
	exitDraft := f.terminal("invalid\n0\n", adam, "nowhere", "install")
	expect(exitDraft, "0) Back to main menu", "0) 返回主菜单")
	equal(f, f.read(draftPath), draft)
	cleared := f.terminal("1\nq\nn\n", adam, "nowhere", "install")
	expect(cleared, "Loaded", "已载入上次安装草稿")
	expect(cleared, "Draft cleared", "草稿已清除")
	f.checkFile(draftPath, "-e", false)
	f.write(draftPath, draft)
	nowhere := f.terminal("2\n"+portalForm+"y\ninvalid\n3\nn\n", adam, "nowhere", "install")
	f.setenv("ADAM_LANG", lang)
	for _, prompt := range [][2]string{
		{"Step 0: Choose a language", "第 0 步：选择语言"},
		{"Step 1: Choose how to get the certificate", "第 1 步：选择证书获取方式"},
		{"Step 2:", "第 2 步：基础网络信息"}, {"Step 3:", "第 3 步：监听参数"},
		{"TLS/TCP port", "TLS/TCP 端口"}, {"QUIC/UDP port", "QUIC/UDP 端口"},
		{"Step 4:", "第 4 步：协议与安全参数"}, {"32-character hexadecimal key", "32 位十六进制密钥"},
		{"Morph traffic obfuscation", "Morph 流量乱形"}, {"Core Morph", "Core Morph"},
		{"gradually shifts", "全 8 位渐变"}, {"Handshake timeout", "握手超时"},
		{"Remote Egress", "远程 Egress"}, {"Upload Mbps", "上行限速 Mbps"}, {"Vector carrier", "Vector 载体"},
		{"Use it when UDP is restricted", "UDP 受限时可用"},
		{"Re-enter SOCKS5 address?", "是否重新输入 SOCKS5 地址？"},
		{"Config summary", "配置确认"}, {"Confirm and start installation", "确认并开始安装"},
		{"Ignore conflict and force continue", "忽略占用强制继续"},
		{"1) Change listen port now", "1) 立即更换监听端口"},
		{"2) Re-check current port", "2) 重新检测当前端口"},
		{"3) Ignore conflict and force continue", "3) 忽略占用强制继续"},
		{"Nowhere generates its self-signed certificate at startup", "由 Nowhere 启动时生成自签证书"},
		{"Operation complete!", "操作完成！"}, {"Fastest import method (QUIC/UDP)", "最快导入方式（QUIC/UDP）"},
		{"Common commands", "常用命令"}, {"cat /etc/nowhere/config.txt", "cat /etc/nowhere/config.txt"},
		{"Shortcuts ready:", "快捷命令已就绪："},
		{"No active firewall was detected", "未检测到已启用的防火墙"},
		{"Run adam fw on", "是否运行 adam fw on"},
	} {
		expect(nowhere, prompt[0], prompt[1])
	}
	stages := nowhere.stdout
	for step := 5; step <= 13; step++ {
		label := fmt.Sprintf("Step %d:", step)
		if lang == "zh" {
			label = fmt.Sprintf("第 %d 步：", step)
		}
		var found bool
		_, stages, found = strings.Cut(stages, label)
		f.require(found, "installation stages are missing or out of order at "+label)
	}
	f.require(!strings.Contains(f.read(os.Getenv("TEST_CALLS")), "ufw allow "), "declining must leave inactive UFW rules alone")
	f.checkFile(inactiveUFW, "-f", true)
	f.checkFile(draftPath, "-e", false)
	f.remove(inactiveUFW)
	expect(f.terminal("", adam, "nowhere", "version"), "Querying GitHub", "正在查询 GitHub 最新版本")
	f.success(f.grep("", "-Fq", "tls=1", "/etc/nowhere/.service.env"))
	pin := strings.Repeat("a", 64)
	f.success(f.grep(run("nowhere", "fingerprint").stdout, "-Fq", pin))
	f.require(strings.Contains(nowhere.stdout, pin), "Nowhere install should print the TLS fingerprint")
	report := f.read("/etc/nowhere/config.txt")
	f.require(strings.Contains(nowhere.stdout, report), "install should print config.txt")
	f.require(strings.Contains(report, "vector://") && strings.Contains(report, "egress://"), "missing client URLs")
	nowhereLinks := verifyAnywhereLinks(f, report)
	checked := verifyTerminalQR(t, f, nowhere.stdout, nowhereLinks)
	if os.Getenv("ADAM_SANDBOX_OFFLINE_QR_APT") != "" {
		f.require(available("qrencode"), "the installer should install qrencode from the local package source")
		t.Logf("%s: installed the missing qrencode package with apt", lang)
	}
	if !available("qrencode") {
		expect(nowhere, "QR tool unavailable", "二维码工具不可用")
		f.success(f.grep("", "-Fq", "apt-get install -y -qq qrencode", os.Getenv("TEST_CALLS")))
	}
	probed := f.terminal("\n", adam, "nowhere", "probe")
	expect(probed, "retrying via local loopback", "自动改用本机回环地址复测")
	expect(probed, "Local loopback probe succeeded", "本机回环探测通过")
	expect(probed, "Target: example.com:443", "Target: example.com:443")
	key, _, _ := strings.Cut(strings.TrimPrefix(nowhereLinks[0], "nowhere://"), "@")
	f.require(key != "" && !strings.Contains(probed.stdout, key), "probe exposed the Portal key")
	f.setenv("TEST_PEMS", "/fixtures/cert-fixture")
	const gaiFixture = "# Existing system address preferences\n"
	f.write("/etc/gai.conf", gaiFixture)
	f.stub(filepath.Join(tmp, "bin", "certbot"), "sandbox-certbot")
	f.write(draftPath, "TLS_MODE_VALUE=\"2\"\nCERT_METHOD_VALUE=\"letsencrypt-http\"\nDOMAIN_VALUE=\"portal.example.test\"\nPUBLIC_HOST_VALUE=\"portal.example.test\"\nCERT_EMAIL_VALUE=\"admin@example.test\"\n")
	f.touch(filepath.Join(tmp, "certbot-fail-once"))
	certFailure := f.terminal("1\ny\ninvalid\n0\n", adam, "nowhere", "install")
	expect(certFailure, "1) Retry current certificate issuance", "1) 重试当前证书申请")
	expect(certFailure, "2) Re-enter Cloudflare / DNS credentials", "2) 重新输入 Cloudflare / DNS 凭证")
	expect(certFailure, "3) Switch certificate method / domain", "3) 更换证书方式 / 域名")
	expect(certFailure, "0) Pause and keep draft", "0) 暂停并保留安装草稿")
	f.checkFile(draftPath, "-f", true)
	f.touch(filepath.Join(tmp, "certbot-fail-once"))
	recoverCert := f.terminal("1\ny\n2\n4\nportal.example.test\nadmin@example.test\n1\nq\n", adam, "nowhere", "install")
	expect(recoverCert, "This certificate method needs no DNS credentials", "当前证书方式无需 DNS 凭证")
	expect(recoverCert, "Step 1: Choose how to get the certificate", "第 1 步：选择证书获取方式")
	expect(recoverCert, "Cancelled", "已取消")
	f.checkFile(draftPath, "-f", true)
	f.remove(draftPath)
	f.copy("/etc/nowhere/nowhere.env", draftPath)
	f.touch(filepath.Join(tmp, "fail"))
	failedPortal := f.terminal("1\ny\n", adam, "nowhere", "install")
	f.reject(failedPortal, "the simulated Portal activation failure should return an error")
	f.require(strings.Contains(failedPortal.stdout, "journalctl -u nowhere") ||
		strings.Contains(failedPortal.stdout, "证书路径错误") || strings.Contains(failedPortal.stdout, "wrong certificate path"),
		"the failed Portal activation should show the troubleshooting guidance")
	f.checkFile(draftPath, "-f", true)
	f.remove(draftPath)
	lineage := "/etc/letsencrypt/live/portal.example.test"
	f.mkdirAll(lineage)
	for _, pem := range []string{"fullchain.pem", "privkey.pem"} {
		f.copy("/fixtures/cert-fixture-expiring/"+pem, lineage+"/"+pem)
	}
	f.touch(filepath.Join(tmp, "certbot-fail-once"))
	migrated := f.terminal("1\nportal.example.test\nadmin@example.test\ny\ny\n1\ny\n", adam, "nowhere", "migrate-tls2")
	expect(migrated, "currently resolves to no A/AAAA", "当前解析不到任何 A/AAAA")
	expect(migrated, "Retry current method", "重试当前方式")
	expect(migrated, "Step 8: Request the TLS certificate", "第 8 步：申请 TLS 证书")
	expect(migrated, "Switch to Cloudflare DNS-01", "切换为 Cloudflare DNS-01")
	expect(migrated, "old pin= connection strings", "旧 pin= 连接串已失效")
	expect(migrated, "less than 15 days left", "现有证书剩余有效期不足 15 天")
	expect(migrated, "System CA chain verification failed", "系统 CA 证书链验证未通过")
	f.success(f.grep("", "-Fq", "--", "--force-renewal --standalone", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fq", "tls=2&crt=/etc/nowhere/certs/active/fullchain.pem", "/etc/nowhere/.service.env"))
	f.success(f.grep(run("nowhere", "config").stdout, "-Fq", "@portal.example.test/tcp:"))
	expect(f.terminal("", adam, "nowhere", "migrate-tls2"), "no migration needed", "无需迁移")
	expect(migrated, "Run a renewal dry run now", "是否立即做一次续期演练")
	expect(migrated, "Renewal dry run passed", "续期演练通过")
	f.success(f.grep("", "-Fxq", "certbot renew --cert-name portal.example.test --non-interactive --dry-run", os.Getenv("TEST_CALLS")))
	f.checkFile("/run/nowhere-certbot-renewing", "-e", false)
	checked += verifyTerminalQR(t, f, migrated.stdout, verifyAnywhereLinks(f, f.read("/etc/nowhere/config.txt")))
	issuedBefore := strings.Count(f.read(os.Getenv("TEST_CALLS")), "certbot certonly")
	reused := f.terminal(strings.Repeat("\n", 45), adam, "--yes", "nowhere", "reconfig")
	expect(reused, "has at least 15 days left", "现有证书匹配且至少剩余 15 天有效期")
	equal(f, f.read("/etc/gai.conf"), gaiFixture)
	equal(f, strings.Count(f.read(os.Getenv("TEST_CALLS")), "certbot certonly"), issuedBefore)
	checked += verifyTerminalQR(t, f, reused.stdout, verifyAnywhereLinks(f, f.read("/etc/nowhere/config.txt")))
	certStatus := f.terminal("n\n", adam, "nowhere", "cert-status")
	expect(certStatus, "Certificate status & renewal", "证书状态与续期")
	expect(certStatus, "Trigger a manual renewal check", "是否立即手动触发一次续期检查")
	expect(certStatus, "Renewal client: Certbot", "续期客户端： Certbot")
	expect(certStatus, "Certificate sync: the deployed certificate matches the source", "证书同步：运行副本与源证书一致")
	status := f.terminal("", adam, "nowhere", "status")
	expect(status, "Nowhere local instance snapshot", "Nowhere 本地实例快照")
	expect(status, "Recent log (20 lines)", "最近日志（20行）")
	f.success(f.grep("", "-Fxq", "-e", "-u nowhere -n 20 --no-pager", os.Getenv("TEST_CALLS")))
	expect(f.terminal("", adam, "nowhere", "logs"), "Live logs (Ctrl+C to exit)", "实时日志（Ctrl+C 退出）")
	expect(f.terminal("", adam, "nowhere", "restart"), "Restarted", "已重启")

	expect(f.terminal("3\n\n", adam, "xray", "install"), "Cancelled", "已取消")
	f.checkFile("/opt/adam-xray/xray", "-e", false)
	xrayLookup := f.terminal("3\n99.99.99\nxray.example.test\ny\n", adam, "xray", "install")
	f.reject(xrayLookup, "the fixture does not have the requested Xray release")
	f.require(strings.Contains(xrayLookup.stdout, "Could not fetch official Xray release info") ||
		strings.Contains(xrayLookup.stdout, "未能获取 Xray 官方发布信息"), "Xray release lookup must show recovery guidance")
	occupiedXrayDefault := filepath.Join(tmp, "xray-default-occupied")
	f.touch(occupiedXrayDefault)
	xray := f.terminal("9\n3\ninvalid\n26.52.2\nxray.example.test\ny\nn\ny\n9\n5\n19666\n19668\n\nFixture\n", adam, "xray", "install")
	f.remove(occupiedXrayDefault)
	for _, prompt := range [][2]string{
		{"Version channel:", "版本通道："}, {"X25519MLKEM768", "X25519MLKEM768"},
		{"Use this address anyway?", "仍要使用这个地址？"},
		{"pin - Install a specific release", "pin - 指定一个版本"},
		{"2) stable", "2) stable"},
		{"no such release recently", "近期没有这样的发布时会提示"},
		{"v26.52.2 (Xray-linux-", "v26.52.2 (Xray-linux-"},
		{"Choose another Xray listen port", "请重新选择 Xray 监听端口"},
		{"Public address for generating share links", "生成分享链接用的公网地址"},
		{"Add the first node now?", "现在添加第一个节点？"},
		{"Shadowsocks 2022 (TCP + UDP)", "Shadowsocks 2022（TCP + UDP）"},
		{"Shadowsocks 2022 cipher", "Shadowsocks 2022 加密方式"},
		{"Share link:", "分享链接:"},
	} {
		expect(xray, prompt[0], prompt[1])
	}
	f.success(f.grep(xray.stdout, "-Eq", `\[[0-9]{5}\]`))
	f.require(!strings.Contains(xray.stdout, "[8388]"), "occupied Xray default remained the suggested port")
	expect(f.terminal("", adam, "xray", "update"), "Pinned to", "已固定在")
	xrayStatus := f.terminal("", adam, "xray", "status")
	expect(xrayStatus, "Node count :", "节点数量 :")
	expect(xrayStatus, "pin (26.52.2)", "pin (26.52.2)")
	expect(f.terminal("127.0.0.1\nn\n", adam, "xray", "set-host"), "Not changed", "未修改")
	expect(f.terminal("", adam, "xray", "logs"), "Live logs (Ctrl+C to go back)", "实时日志（Ctrl+C 返回）")
	link := findLink(xray.stdout, "ss://")
	f.require(strings.Contains(link, "@xray.example.test:19668"), "Xray link must use configured host and port")
	checked += verifyTerminalQR(t, f, xray.stdout, []string{link}, "-m", "1")
	expect(f.terminal("", adam, "xray", "list"), "Xray node list", "Xray 节点列表")
	xrayLinks := f.terminal("", adam, "xray", "links")
	expect(xrayLinks, "Xray node configs and share links", "Xray 节点配置与分享链接")
	expect(xrayLinks, link, link)
	expect(f.terminal("1\nn\n", adam, "xray", "delete"), "Confirm deleting the node", "确认删除节点")
	tlsNode := f.terminal(strings.Join([]string{
		"6", "portal.example.test", "n", "4", "/no-such-cert.pem", "/no-such-key.pem",
		"19718", "", "n", "TLS fixture", "y", "y", "",
	}, "\n"), adam, "xray", "add")
	expect(tlsNode, "Reuse the matching certificate with at least 15 days left?", "检测到匹配域名且至少剩余 15 天的证书，是否复用？")
	expect(tlsNode, "Certificate acquisition failed", "证书获取失败")
	expect(tlsNode, "System CA chain verification failed", "系统 CA 证书链验证未通过")
	expect(tlsNode, "Node added and active", "节点已添加并生效")
	equal(f, strings.Count(f.read(os.Getenv("TEST_CALLS")), "certbot certonly"), issuedBefore)
	tlsLink := findLink(tlsNode.stdout, "vless://")
	f.require(strings.Contains(tlsLink, "sni=portal.example.test"), "Xray TLS link has the wrong SNI")
	checked += verifyTerminalQR(t, f, tlsNode.stdout, []string{tlsLink}, "-m", "1")
	if checked > 0 {
		t.Logf("%s: decoded %d terminal QR codes and matched all printed links byte for byte", lang, checked)
	}
	tlsFragments := glob("/etc/adam-xray/conf.d/10-in-xhttp-tls-*.json")
	equal(f, len(tlsFragments), 1)
	tlsTag := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(tlsFragments[0]), "10-in-"), ".json")
	f.success(f.grep("", "-Fxq", "N_CERT_SRC=\""+lineage+"/fullchain.pem\"", "/etc/adam-xray/nodes/"+tlsTag+".env"))
	f.success(f.grep("", "-Fq", "19718", tlsFragments[0]))
	beforeRotation := f.read(tlsFragments[0])
	rotated := f.terminal("2\n5\n", adam, "xray", "edit")
	expect(rotated, "Hot-rotate / edit Xray node", "热更新 / 编辑 Xray 节点")
	expect(rotated, "Node hot-updated", "节点已热更新")
	f.require(beforeRotation != f.read(tlsFragments[0]), "XHTTP rotation did not update the fragment")
	decoy := f.terminalWithin(5*time.Second, "1\n3\napple.invalid\nn\nsafe.invalid\n19729\n5\nn\n", adam, "xray", "add")
	warned := "Domain contains apple/icloud/microsoft"
	if lang == "zh" {
		warned = "该域名含 apple/icloud/microsoft"
	}
	f.require(!decoy.ok() && strings.Contains(decoy.stdout, warned), decoy.stdout)
	f.require(strings.Contains(decoy.stdout, "safe.invalid"), "custom SNI did not retry after declining the first candidate")
	selected := "Selected uTLS fingerprint: chrome"
	if lang == "zh" {
		selected = "已选 uTLS 指纹: chrome"
	}
	f.require(strings.Contains(decoy.stdout, selected), "declining the incompatible REALITY fingerprint did not select Chrome")

	proxyAddress := strings.TrimSpace(f.read(filepath.Join(tmp, "address")))
	proxyHost, proxyPort, err := net.SplitHostPort(proxyAddress)
	f.check(err)
	f.touch(filepath.Join(tmp, "wizard-occupied"))
	forwardInput := "Fixture\n2\n0.0.0.0\n19719\n" + proxyHost + "\n" + proxyPort + "\nn\n"
	expect(f.terminal(forwardInput+"n\n", adam, "xray", "fwd", "add"), "Cancelled", "已取消")
	f.checkFile("/etc/adam-xray/forward/f01.env", "-e", false)
	forward := f.terminal(forwardInput+"y\n", adam, "xray", "fwd", "add")
	expect(forward, "Ignore the occupied port and continue?", "忽略占用强制继续？")
	expect(forward, "Add Xray port forwarding", "添加 Xray 端口转发")
	forwardTest := f.terminal("", adam, "xray", "fwd", "test")
	expect(forwardTest, "TCP handshake latency", "TCP 握手延迟")
	expect(forwardTest, proxyAddress+" OK ", proxyAddress+" OK ")
	expect(f.terminal("1\n", adam, "xray", "fwd", "toggle"), "Rule status changed", "规则状态已切换")
	expect(f.terminal("1\nn\n", adam, "xray", "fwd", "delete"), "Confirm deleting rule", "确认删除规则")
	f.checkFile("/etc/adam-xray/forward/f01.env", "-f", true)
	expect(f.terminal("1\ny\n", adam, "xray", "fwd", "delete"), "Deleted rule", "已删除规则")
	f.checkFile("/etc/adam-xray/forward/f01.env", "-e", false)

	snellInput := "9\n1\n19668\n19669\n\n9\n3\nn\n9\n2\nsnell.example.test\n测试节点\nn\n"
	checkFailure := func(r result, english, chinese string) {
		t.Helper()
		want := english
		if lang == "zh" {
			want = chinese
		}
		f.require(!r.ok() && strings.Contains(r.stdout+r.stderr, want), r.stdout+r.stderr)
	}
	f.touch(filepath.Join(tmp, "snell-fail-once"))
	checkFailure(f.terminal(snellInput, adam, "snell", "install"),
		"First-time install failed to start", "首次安装启动失败")
	f.checkFile("/usr/local/bin/snell-server", "-e", false)
	f.touch(inactiveUFW)
	f.setenv("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 2222")
	snellInstaller := f.terminal(snellInput+"y\ny\n", adam, "snell", "install")
	f.unsetenv("SSH_CONNECTION")
	expect(snellInstaller, "Firewall enabled", "防火墙已启用")
	expect(snellInstaller, "Snell SHA-256 (computed locally for audit", "Snell SHA-256（本地计算")
	expect(snellInstaller, "Choose another Snell listen port", "请重新选择 Snell 监听端口")
	expect(snellInstaller, "Continuing with the default encrypted mode", "继续使用默认加密模式")
	expect(snellInstaller, "2) prefer-ipv4 - Prefer IPv4", "2) prefer-ipv4 - 优先使用 IPv4")
	expect(snellInstaller, "(linux-", "(linux-")
	f.success(f.grep(snellInstaller.stdout, "-Eq", `\[[2-5][0-9]{4}\]`))
	f.success(f.grep("", "-Fxq", "dns-ip-preference = prefer-ipv4", "/etc/snell/snell-server.conf"))
	expect(snellInstaller, f.hash("/usr/local/bin/snell-server"), f.hash("/usr/local/bin/snell-server"))
	f.checkFile(inactiveUFW, "-e", false)
	firewallCalls := f.read(os.Getenv("TEST_CALLS"))
	allowSSH, enableUFW := strings.Index(firewallCalls, "ufw allow 2222/tcp\n"), strings.Index(firewallCalls, "ufw --force enable\n")
	f.require(allowSSH >= 0 && enableUFW > allowSSH, "the current SSH port must be allowed before enabling UFW")
	for _, prompt := range [][2]string{
		{"Version channel:", "版本通道："}, {"Follow official beta", "跟随官方最新测试版"},
		{"PSK", "PSK"}, {"AES encryption", "AES 加密"}, {"dns-ip-preference", "dns-ip-preference"},
		{"the default was used", "已使用默认值"}, {"Enable automatic updates?", "开启自动更新？"},
		{"Surge node configuration", "Surge 节点配置"}, {"UDP over TCP", "UDP over TCP"},
		{"Snell-v6 = snell, snell.example.test, 19669", "Snell-v6 = snell, snell.example.test, 19669"},
	} {
		expect(snellInstaller, prompt[0], prompt[1])
	}
	f.success(f.grep("", "-Fq", "19669", "/etc/snell/snell-server.conf"))
	f.touch(filepath.Join(tmp, "snell-fail-once"))
	checkFailure(f.terminal("1\ny\n\n\n", adam, "snell", "install"), "Old config restored", "已恢复旧配置")
	f.checkFile("/usr/local/bin/snell-server", "-x", true)

	snellStatus := f.terminal("", adam, "snell", "status")
	expect(snellStatus, "Recent maintenance records", "最近的维护记录")
	expect(snellStatus, "19669", "19669")
	expect(f.terminal("", adam, "snell", "restart"), "Snell restarted", "Snell 已重启")
	addPort := f.terminal("19731\n\n3\nn\n\n", adam, "snell", "add-port")
	expect(addPort, "A new port uses its own PSK and mode", "新端口使用独立的 PSK 与 mode")
	expect(addPort, "unsafe-raw sends traffic in plaintext", "unsafe-raw 为明文传输")
	extra := "/etc/snell/ports/19731.conf"
	f.checkFile(extra, "-f", true)
	expect(f.terminal("1\nn\n", adam, "snell", "del-port"), "Confirm deleting the main port", "确认删除主端口")
	f.success(f.grep("", "-Fq", "19669", "/etc/snell/snell-server.conf"))
	expect(f.terminal("2\ny\n", adam, "snell", "del-port"), "Remaining port configs:", "剩余端口配置：")
	f.checkFile(extra, "-e", false)

	realm := f.terminal("", adam, "realm", "install")
	expect(realm, "Install / update Realm", "安装 / 更新 Realm")
	expect(realm, "Latest version:", "最新版本:")
	expect(realm, "Installation complete", "安装完成")
	reinstall := f.terminal("n\n", adam, "realm", "install")
	expect(reinstall, "Reinstall anyway?", "仍要重新安装？")
	expect(f.terminal("", adam, "realm", "test"), "No rules to test", "暂无可测试的规则")
	realmRule := f.terminal("Fixture\n2\n0.0.0.0\n19670\ntarget.example.test\n8443\nn\nn\nn\ny\n", adam, "realm", "add")
	expect(realmRule, "Ignore the occupied port and continue?", "忽略占用强制继续？")
	expect(realmRule, "Configure multi-target load balancing", "配置多目标负载均衡")
	expect(realmRule, "Configure a WS / TLS / WSS two-ended", "配置 WS / TLS / WSS 双端加密隧道")
	expect(realmRule, "Configure advanced options", "配置高级选项")
	f.success(f.grep("", "-Fq", "19670", "/etc/adam-realm/config.toml"))
	batch := f.terminal("Bulk\n2\n0.0.0.0\n19670,19720-19721,19721-19721,\ntarget.example.test\n2\n8443\n", adam, "realm", "batch")
	expect(batch, "Destination port mode", "目标端口模式")
	expect(batch, "Batch add complete: succeeded 2", "批量添加完成：成功 2")
	expect(batch, "skipped 2", "跳过 2")
	edit := "2\n\n\n\n\nedited.example.test\n\ny\n-\nn\ny\n-\n-\n-\nn\nn\nn\nn\n"
	edited := f.terminal(edit, adam, "realm", "edit")
	expect(edited, "Edit an existing forwarding rule [r02]", "编辑已有转发规则 [r02]")
	expect(edited, "Rule updated and active:", "规则已更新并生效：")
	realmConfig := "/etc/adam-realm/config.toml"
	f.success(f.grep("", "-Fq", "edited.example.test:8443", realmConfig))
	beforeEdit := f.read(realmConfig)
	rejected := f.terminal(strings.Replace(edit, "edited.example.test", "reject.example.test", 1), adam, "realm", "edit")
	f.require(!rejected.ok(), "an invalid Realm update must fail")
	recovery := "Rule update failed"
	if lang == "zh" {
		recovery = "规则更新失败，已自动恢复原配置"
	}
	f.require(strings.Contains(rejected.stdout+rejected.stderr, recovery), rejected.stdout+rejected.stderr)
	equal(f, f.read(realmConfig), beforeEdit)
	fullRealm, smallRealm := filepath.Join(tmp, "realm-all.tgz"), filepath.Join(tmp, "realm-two.tgz")
	expect(f.terminal("", adam, "realm", "export", fullRealm), "Rules exported to:", "规则已导出至:")
	expect(f.terminal("3\ny\n", adam, "realm", "delete"), "Deleted rule", "已删除规则")
	f.success(run("realm", "export", smallRealm))
	expect(f.terminal(smallRealm+"\nn\n", adam, "realm", "import"), "Import will overwrite", "导入将覆盖")
	f.checkFile("/etc/adam-realm/rules/r03.env", "-f", false)
	expect(f.terminal(fullRealm+"\ny\n", adam, "realm", "import"), "Rules imported", "规则导入完成")
	f.checkFile("/etc/adam-realm/rules/r03.env", "-f", true)
	expect(f.terminal("3\n", adam, "realm", "toggle"), "Rule status changed", "规则状态已切换")
	expect(f.terminal(smallRealm+"\ny\n", adam, "realm", "import"), "Rules imported", "规则导入完成")
	f.checkFile("/etc/adam-realm/rules/r03.env", "-f", false)
	expect(f.terminal("\n\n\n\n", adam, "realm", "tune"), "Config updated and restarted", "配置已更新并重启")
	t.Log("tested Realm batch conflicts, rule editing and automatic recovery")

	for _, unit := range []string{"nowhere", "adam-xray", "snell", "adam-realm"} {
		f.require(fileIs(filepath.Join(tmp, unit+".active"), "-f"), unit+" did not activate")
	}

	diagnostics := run("doctor", "--json")
	f.success(diagnostics)
	for _, name := range []string{"nowhere", "xray", "snell", "realm"} {
		f.success(f.grep(diagnostics.stdout, "-Fq", "\""+name+"\""))
	}
	doctor := f.terminal("", adam, "doctor")
	expect(doctor, "One-click diagnostics", "一键诊断")
	expect(doctor, "Recent error log (nowhere, 5 lines)", "最近错误日志（nowhere，5 行）")
	expect(doctor, "portal.example.test", "portal.example.test")
	t.Log("installed Xray, Snell and Realm and ran doctor")
	health := f.terminal("", adam, "xray", "health")
	for _, expected := range []string{"19668", "TCP", "UDP"} {
		f.require(strings.Contains(health.stdout, expected), "Xray health output missing "+expected)
	}
	f.require(strings.Contains(health.stdout, "Xray health") || strings.Contains(health.stdout, "Xray 健康检查"), "missing Xray health heading")
	snellUpdate := f.terminal("n\n", adam, "snell", "update")
	expect(snellUpdate, "A newer major version has been released", "官方已发布更高大版本")
	f.require(strings.Contains(snellUpdate.stdout, "v7.0.0"), "missing unsupported major version")
	f.success(run("maintain"))
	f.success(run("maintain-log"))
	runNow := f.terminal("", adam, "maintain", "run-now")
	expect(runNow, "Running one keepalive check now", "立即执行一次保活巡检")
	expect(runNow, "Watchdog passed: all", "保活巡检通过：全部")
	expect(f.terminal("", adam, "tune", "status"), "Current system and network status", "当前系统与网络状态")
	f.setenv("SSH_CONNECTION", "2001:db8::1 50000 2001:db8::2 22")
	expect(f.terminal("n\n", adam, "tune", "ipv6", "off-temp"), "usable IPv4 login method", "确认本机有可用的 IPv4 登录方式")
	f.unsetenv("SSH_CONNECTION")
	expect(f.terminal("n\n", adam, "tune", "tcp"), "use tcpfit rollback to revert them all", "可用 tcpfit rollback 整体回滚")
	const tcpfitPath = "/usr/local/bin/tcpfit"
	f.write(tcpfitPath, "#!/bin/sh\nVERSION=0.0.0\n")
	previousTCPFit := f.hash(tcpfitPath)
	reviewTCPFit := f.terminal("n\n", adam, "tune", "tcpfit-update")
	expect(reviewTCPFit, "SHA256 matches the repo SHA256SUMS", "SHA256 与仓库 SHA256SUMS 一致")
	expect(reviewTCPFit, "Repo version:", "仓库版本为")
	equal(f, f.hash(tcpfitPath), previousTCPFit)
	expect(f.terminal("y\n", adam, "tune", "tcpfit-update"), "tcpfit updated to", "tcpfit 已更新到")
	expect(f.terminal("", adam, "tune", "tcpfit-update"), "Local copy is already the latest", "本地已是仓库最新版本")
	expect(f.terminal("", adam, "tune", "dns", "set", "1.1.1.1"), "Written to /etc/resolv.conf:", "已写入 /etc/resolv.conf:")
	expect(f.terminal("", adam, "tune", "dns", "restore"), "Restored /etc/resolv.conf from backup", "已从备份恢复 /etc/resolv.conf")
	expect(f.terminal("", adam, "tune", "dns", "restore"), "No DNS changes made by this script to restore", "没有本脚本做过的 DNS 改动可恢复")
	expect(f.terminal("", adam, "fw", "sync"), "Allowed this script's service ports:", "已放行本脚本服务端口:")
	expect(f.terminal("3\n19711/tcp\n\n0\n", adam, "fw", "menu"), "443/tcp,51820/udp", "443/tcp,51820/udp")
	t.Log("ran daily maintenance and opened its activity log")

	expect(f.terminal("13\nn\n\n0\n", adam, "maintain", "menu"), "Backup complete", "备份完成")
	archives := glob(filepath.Join(tmp, "backups", "*.tgz"))
	equal(f, len(archives), 1)
	missing := f.terminal(filepath.Join(tmp, "missing.tgz")+"\n", adam, "restore")
	f.require(!missing.ok(), "restoring a missing archive should fail")
	missingMessage := "Backup file not found"
	if lang == "zh" {
		missingMessage = "找不到备份文件"
	}
	f.require(strings.Contains(missing.stdout+missing.stderr, missingMessage), missing.stdout+missing.stderr)
	f.success(run("restore", archives[0], "--validate-only"))
	const config = "/etc/snell/snell-server.conf"
	original := f.read(config)
	f.write(config, strings.Replace(original, "19669", "19599", 1))
	f.success(f.terminal("14\n"+archives[0]+"\nyes\n\n0\n", adam, "maintain", "menu"))
	equal(f, f.read(config), original)
	f.success(f.grep("", "-Fxq", "systemctl stop -- snell", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "systemctl restart -- snell", os.Getenv("TEST_CALLS")))
	f.touch(filepath.Join(tmp, "snell-fail-once"))
	checkFailure(f.terminal(archives[0]+"\nyes\n", adam, "restore"),
		"snell Restart failed; see journalctl -u snell", "snell 重启失败，请看 journalctl -u snell")
	t.Log("created and validated a backup, then restored the running installation")

	updater := f.terminal("4\n1\n\n1\n\n0\n0\n", adam, "--lang", "en", "menu")
	f.success(updater)
	f.success(f.grep(updater.stdout, "-Fq", "Adam updated to "+contractTag))
	f.success(f.grep(updater.stdout, "-Fq", "Adam is up to date"))
	equal(f, run("internal-release").text(), "adam-core-native "+contractTag)
	equal(f, f.command("/usr/local/bin/adam-core.previous", "internal-release").text(), "adam-core-native development")
	f.success(f.grep(run("--lang", "en", "update-script").stdout, "-Fx", "Adam is up to date"))
	f.success(f.grep(f.terminal("0\n", adam, "menu").stdout, "-Fq", "Adam Nowhere"))
	t.Log("updated Adam to the sandbox release and opened the menu again")

	withoutPIN := f.terminal(strings.Join([]string{
		"y", "", "portal.example.test", "", "", "", "1234567890abcdef1234567890abcdef", "n",
		"2", "", "y", "", "", "", "", "", "n", "",
	}, "\n"), adam, "nowhere", "install-egress")
	expect(withoutPIN, "add the pin to egress.env later", "稍后需手动改 egress.env 补 pin")
	expect(withoutPIN, "Cancelled", "已取消")
	egressLink := findLink(report, "egress://")
	badEgress := egressLink + "&grade=bad&cipher=bad&pin=bad&sni=%ZZ&dial=bad&dial4=%3a%3a1&dial6=192.0.2.1&rate=2147483648&etar=-1"
	egress := f.terminal("y\n"+badEgress+"\n\n\ny\n\n\n", adam, "nowhere", "install-egress")
	for _, warning := range []string{"grade", "cipher", "pin", "SNI", "dial", "dial4", "dial6"} {
		f.require(strings.Contains(egress.stdout, "里的 "+warning) || strings.Contains(egress.stdout, " "+warning+" "), "missing Egress warning for "+warning)
	}
	f.require(!strings.Contains(f.read("/etc/nowhere/egress.env"), "grade=bad") && !strings.Contains(f.read("/etc/nowhere/egress.env"), "&pin=bad"), "malformed fields were persisted")
	expect(egress, "Operation complete!", "操作完成！")
	expect(egress, "Prepare the Egress runtime", "准备 Egress 运行环境")
	expect(egress, "Save the Egress configuration and create the service", "保存 Egress 配置并创建系统服务")
	expect(egress, "Start the Egress service", "启动 Egress 服务")
	expect(egress, "Egress URL : egress://********************************@", "Egress URL : egress://********************************@")
	expect(egress, "Paste the egress://", "粘贴 egress://")
	expect(egress, "Handshake timeout", "握手超时")
	expect(egress, "Morph Prelude", "Morph Prelude")
	expect(egress, "ACCEPTED", "ACCEPTED")
	expect(egress, "This machine is no longer a Portal", "本机不再是 Portal")
	for _, spec := range []string{"19666/tcp", "19667/udp"} {
		f.success(f.grep("", "-Fxq", "ufw delete allow "+spec, os.Getenv("TEST_CALLS")))
	}
	expect(egress, "Egress URL, for systemd ExecStart", "出口机启动参数")
	f.require(strings.Contains(egress.stdout, f.read("/etc/nowhere/egress-config.txt")), "install should print egress-config.txt")
	f.success(f.grep("", "-Fq", "NOWHERE_EGRESS=", "/etc/nowhere/.service.env"))
	t.Logf("%s: installed Nowhere Egress using the Portal's printed connection string", lang)

	manualEgress := strings.Join([]string{
		"y", "", "n", "portal.example.test", "9", "2", "19666", "", key,
		"", "9", "2", "2", "1", "", "", "", "", "", "", "3", "y", "", "",
	}, "\n")
	oldEgress := f.read("/etc/nowhere/egress.env")
	f.touch(filepath.Join(tmp, "fail"))
	failedEgress := f.terminal(manualEgress, adam, "nowhere", "install-egress")
	checkFailure(failedEgress, "carrier does not match the Portal's listeners", "载体与 Portal 监听不对应")
	equal(f, f.read("/etc/nowhere/egress.env"), oldEgress)
	manual := f.terminal(manualEgress, adam, "nowhere", "install-egress")
	expect(manual, "2) tcp / TLS", "2) tcp / TLS")
	expect(manual, "2) core - Core Morph", "2) core - Core Morph")
	expect(manual, "1) tls=2", "1) tls=2")
	expect(manual, "3) low7", "3) low7")
	expect(manual, "Operation complete!", "操作完成！")
	f.success(f.grep("", "-Fq", "@portal.example.test/tcp:19666?cipher=aes&grade=core&morph=1", "/etc/nowhere/egress.env"))

	f.success(run("proxy", "install", "--email", "admin@example.test"))
	site := f.terminal("caddy.example.test\n3\n19671\n127.0.0.1:8080\nFixture\ny\n", adam, "proxy", "add")
	expect(site, "Ignore the occupied port and continue?", "忽略占用强制继续？")
	f.removeAll(filepath.Join(tmp, "wizard-occupied"))
	expect(site, "Plain HTTP / custom port proxy", "HTTP 明文反代")
	expect(site, "caddy.example.test → 127.0.0.1:8080", "caddy.example.test → 127.0.0.1:8080")
	expect(f.terminal("0\n", adam, "menu"), "1/1 sites", "1/1 个站点")
	f.success(run("proxy", "tunnel", "install"))
	expect(f.terminal("sudo cloudflared service install Fixture_token_value\n", adam, "tunnel", "token"),
		"Automatically extracted Cloudflare Tunnel Token", "已自动提取 Cloudflare Tunnel Token")
	const legacyHook = "/etc/letsencrypt/renewal-hooks/deploy/restart-nowhere.sh"
	f.mkdirAll(filepath.Dir(legacyHook))
	f.write(legacyHook, "#!/bin/sh\n")
	f.write(filepath.Join(filepath.Dir(legacyHook), "unrelated.sh"), "#!/bin/sh\n")

	cancelled := f.terminal("16\nn\n\n0\n", adam, "nowhere")
	expect(cancelled, "16) Uninstall Nowhere", "16) 卸载 Nowhere")
	expect(cancelled, "Cancelled", "已取消")
	f.checkFile("/usr/local/bin/nowhere", "-x", true)
	retained := f.terminal("y\nn\nn\nn\n", adam, "nowhere", "uninstall")
	expect(retained, "Nowhere uninstalled", "Nowhere 已卸载")
	for _, path := range []string{"/etc/nowhere/egress.env", adam, "/usr/local/bin/realm", "/usr/local/bin/caddy", "/usr/local/bin/cloudflared"} {
		f.checkFile(path, "-e", true)
	}
	f.checkFile("/usr/local/bin/nowhere", "-e", false)
	f.success(run("maintain"))
	f.checkFile(filepath.Join(tmp, "nowhere.active"), "-e", false)
	egressFile := filepath.Join(tmp, "egress-link")
	f.write(egressFile, egressLink+"\n")
	f.chmod(0600, egressFile)
	f.success(run("nowhere", "install-egress", "--url-file", egressFile))
	removed := f.terminal(strings.Repeat("y\n", 9), adam, "nowhere", "uninstall", "--purge")
	expect(removed, "Confirm uninstall", "确认卸载")
	expect(removed, "Also uninstall Realm port forwarding?", "是否同时卸载 Realm 端口转发？")
	expect(removed, "Also uninstall reverse proxy", "是否同时卸载域名反代")
	expect(removed, "Realm uninstalled", "Realm 已卸载")
	expect(removed, "Caddy uninstalled", "Caddy 已卸载")
	expect(removed, "cloudflared uninstalled", "cloudflared 已卸载")
	expect(removed, "Nowhere uninstalled", "Nowhere 已卸载")
	for _, path := range []string{
		legacyHook, "/etc/nowhere", "/etc/adam-realm", "/etc/adam-caddy", "/etc/adam-cloudflared",
		"/usr/local/bin/nowhere", "/usr/local/bin/nowhere.previous", "/usr/local/bin/realm",
		"/usr/local/bin/caddy", "/usr/local/bin/cloudflared", "/var/lib/adam-caddy",
		"/usr/local/bin/adam", "/usr/local/bin/zt", "/usr/local/bin/pz", "/usr/local/bin/cxpz", "/usr/local/bin/cq",
	} {
		f.checkFile(path, "-e", false)
	}
	for _, unit := range []string{"nowhere", "adam-realm", "adam-caddy", "adam-cloudflared"} {
		f.checkFile("/etc/systemd/system/"+unit+".service", "-e", false)
		f.checkFile(filepath.Join(tmp, unit+".active"), "-e", false)
	}
	for _, path := range []string{
		filepath.Join(filepath.Dir(legacyHook), "unrelated.sh"), "/usr/local/bin/adam-core",
		"/usr/local/bin/snell-server", "/opt/adam-xray/xray", "/etc/snell", "/etc/adam-xray",
	} {
		f.checkFile(path, "-e", true)
	}
	t.Log("cancelled uninstall, then verified selective purge of Nowhere, Realm, both proxies and shortcuts")
	f.success(f.terminal("", "/usr/local/bin/adam-core", "shortcuts"))
	f.removeAll(filepath.Join(tmp, "occupied"))
	f.success(run("nowhere", "install", "--host", "public.example.test", "--port-mode", "split", "--tcp-port", "19666", "--udp-port", "19667"))
	f.success(run("realm", "install"))
	f.success(f.terminal("Fixture\n2\n0.0.0.0\n19670\ntarget.example.test\n8443\nn\nn\nn\ny\n", adam, "realm", "add"))
	f.success(run("proxy", "install", "--email", "admin@example.test"))
	f.success(f.terminal("caddy.example.test\n3\n19671\n127.0.0.1:8080\nFixture\ny\n", adam, "proxy", "add"))
	f.success(run("proxy", "tunnel", "install"))
	f.success(f.terminal("Fixture_token_value\n", adam, "tunnel", "token"))
	const credential = "/etc/cloudflare/credentials.ini"
	f.mkdirAll(filepath.Dir(credential))
	f.write(credential, "dns_cloudflare_api_token = fixture\n")
	f.write(legacyHook, "#!/bin/sh\n")
	managerPaths := []string{
		"/usr/local/bin/adam-core", "/usr/local/bin/adam", "/usr/local/bin/zt", "/usr/local/bin/pz", "/usr/local/bin/cxpz", "/usr/local/bin/cq",
		"/usr/local/bin/adam-core.previous", "/usr/local/bin/adam-nowhere-manager.sh", "/usr/local/bin/adam-nowhere-manager.sh.bak",
		"/usr/local/bin/nowhere-install.sh",
	}
	for _, path := range managerPaths[6:] {
		f.write(path, "legacy fixture\n")
	}
	for _, unit := range []string{"adam-snell-update.timer", "adam-snell-update.service"} {
		f.write("/etc/systemd/system/"+unit, "legacy fixture\n")
		f.touch(filepath.Join(tmp, unit+".active"))
	}
	for _, unit := range []string{"nowhere", "snell", "adam-realm", "adam-caddy", "adam-cloudflared", "adam-xray"} {
		f.write("/run/"+unit+".pid", "999999999\n")
	}
	f.stub(filepath.Join(tmp, "bin", "crontab"), "sandbox-root-cron")
	const unrelatedCron = "2 0 * * * /bin/true # unrelated"
	cronPath := filepath.Join(tmp, "root-crontab")
	f.write(cronPath, "7 4 * * * certbot renew --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/restart-nowhere.sh # Adam ACME\n"+
		"0 4 * * * '/usr/local/bin/adam-nowhere-manager.sh' maintain --scheduled\n"+unrelatedCron+"\n")
	refuse := f.terminal("11\ny\ny\ny\ny\nn\n0\n", adam)
	expect(refuse, "Confirm and perform the uninstall?", "确认执行以上卸载？")
	expect(refuse, "Cancelled", "已取消")
	for _, path := range append(append([]string{}, managerPaths...), credential, legacyHook, "/etc/systemd/system/nowhere.service") {
		f.checkFile(path, "-e", true)
	}
	f.checkFile(filepath.Join(tmp, "nowhere.active"), "-e", true)
	f.require(strings.Contains(f.read(cronPath), "maintain --scheduled"), "cancellation modified the crontab")
	f.reject(f.command(adam, "--yes", "--non-interactive", "uninstall-script"), "uninstall must require an interactive confirmation")

	// If a listener survives disable, option 16 must keep its deployment files
	// and propagate failure through the top menu.
	stuck := filepath.Join(tmp, "occupied")
	f.touch(stuck)
	failedStop := f.terminal("1\n16\ny\n", adam)
	f.reject(failedStop, "uninstall claimed success with a listener still open")
	f.require(strings.Contains(failedStop.stdout, "listener 19666/tcp is still open"), failedStop.stdout)
	f.require(!strings.Contains(failedStop.stdout, "Nowhere uninstalled") && !strings.Contains(failedStop.stdout, "Nowhere 已卸载"), failedStop.stdout)
	f.checkFile("/etc/systemd/system/nowhere.service", "-e", true)
	f.checkFile("/usr/local/bin/nowhere", "-e", true)
	failedSelf := f.terminal("y\ny\ny\ny\ny\n", adam, "uninstall-script")
	f.reject(failedSelf, "self-uninstall claimed success with a listener still open")
	f.require(strings.Contains(failedSelf.stdout, "listener 19666/tcp is still open"), failedSelf.stdout)
	f.require(!strings.Contains(failedSelf.stdout, "Adam uninstalled") && !strings.Contains(failedSelf.stdout, "Adam 脚本已卸载"), failedSelf.stdout)
	f.checkFile("/usr/local/bin/adam-core", "-e", true)
	f.checkFile("/usr/local/bin/adam-nowhere-manager.sh", "-e", true)
	f.checkFile("/etc/systemd/system/adam-maintain.timer", "-e", true)
	f.removeAll(stuck)
	f.success(run("nowhere", "restart"))

	if lang == "en" {
		lease, err := lock.Acquire(context.Background(), "/run/adam-maintain.lock")
		f.check(err)
		busy := f.terminal("y\ny\ny\nn\ny\n", adam, "uninstall-script")
		f.check(lease.Close())
		f.reject(busy, "uninstall must honor the maintenance lock")
		f.require(strings.Contains(busy.stdout, "context deadline exceeded"), busy.stdout)
		f.checkFile(filepath.Join(tmp, "nowhere.active"), "-e", true)
		f.checkFile("/usr/local/bin/adam-core", "-e", true)
	}

	purge := "n"
	if lang == "zh" {
		purge = "y"
		f.stub(filepath.Join(tmp, "bin", "firewall-cmd"), "sandbox-firewalld")
	}
	complete := f.terminal("y\ny\ny\n"+purge+"\ny\n", adam, "uninstall-script")
	expect(complete, "Adam uninstalled", "Adam 脚本已卸载")
	f.require(strings.Count(complete.stdout, "Also remove these firewall allow rules?")+strings.Count(complete.stdout, "同时删除这些防火墙放行规则？") == 1, complete.stdout)
	for _, path := range append(managerPaths, credential, legacyHook, "/etc/systemd/system/adam-maintain.timer", "/etc/systemd/system/adam-snell-update.timer") {
		f.checkFile(path, "-e", false)
	}
	f.reject(f.command("sh", "-c", "command -v adam"), "Adam remained on PATH")
	for _, unit := range []string{"nowhere", "snell", "adam-realm", "adam-caddy", "adam-cloudflared", "adam-xray"} {
		f.checkFile("/etc/systemd/system/"+unit+".service", "-e", false)
		f.checkFile("/run/"+unit+".pid", "-e", false)
		f.checkFile(filepath.Join(tmp, unit+".active"), "-e", false)
		f.checkFile(filepath.Join(tmp, unit+".enabled"), "-e", false)
	}
	f.checkFile("/etc/nowhere/nowhere.env", "-e", lang == "en")
	f.checkFile("/etc/nowhere/.service.env", "-e", false)
	if lang == "en" {
		expect(complete, "rm -rf /etc/nowhere", "rm -rf /etc/nowhere")
	}
	equal(f, f.readText(cronPath), unrelatedCron)
	f.success(f.grep("", "-Fqx", "ufw delete allow 19666/tcp", os.Getenv("TEST_CALLS")))
	f.reject(f.grep("", "-Fqx", "ufw delete allow 22/tcp", os.Getenv("TEST_CALLS")), "uninstall removed the SSH rule")
	if lang == "zh" {
		for _, cmd := range []string{"firewall-cmd --permanent --remove-port=19666/tcp", "firewall-cmd --remove-port=19666/tcp"} {
			f.success(f.grep("", "-Fqx", cmd, os.Getenv("TEST_CALLS")))
		}
		f.reject(f.grep("", "-Fq", "--", "--remove-port=22/tcp", os.Getenv("TEST_CALLS")), "uninstall removed a firewalld SSH rule")
	}

	for _, path := range []string{
		"/usr/local/bin/snell-server", "/etc/snell", "/etc/systemd/system/snell.service",
		"/opt/adam-xray", "/etc/adam-xray", "/etc/systemd/system/adam-xray.service",
		"/etc/sysctl.d/99-adam-reserved-ports.conf",
	} {
		f.checkFile(path, "-e", false)
	}
	for _, user := range []string{"snell", "adam-xray", "adam-realm", "adam-caddy", "adam-cloudflared"} {
		for _, entry := range strings.Split(f.read("/etc/passwd"), "\n") {
			f.require(!strings.HasPrefix(entry, user+":"), "purge left service account "+user)
		}
	}
	t.Log("removed the remaining modules and verified managed binaries, config, units and reservations were gone")
}

func init() {
	stubHandlers["sandbox-ufw"] = func(f *fixture, program string, args []string) int {
		inactive := filepath.Join(os.Getenv("TEST_STATUS"), "ufw-inactive")
		switch strings.Join(args, " ") {
		case "status":
			if fileIs(inactive, "-f") {
				f.append(os.Getenv("TEST_CALLS"), "ufw status\n")
				fmt.Println("Status: inactive")
				return 0
			}
		case "--force enable":
			f.remove(inactive)
		}
		return stubApplyLiveUfw(f, program, args)
	}
	stubHandlers["sandbox-firewalld"] = func(f *fixture, _ string, args []string) int {
		f.append(os.Getenv("TEST_CALLS"), "firewall-cmd "+strings.Join(args, " ")+"\n")
		if argument(args, 0) == "--state" {
			fmt.Println("running")
		}
		return 0
	}
	stubHandlers["sandbox-root-cron"] = func(f *fixture, _ string, args []string) int {
		cron := filepath.Join(os.Getenv("TEST_STATUS"), "root-crontab")
		if argument(args, 0) == "-l" {
			fmt.Print(f.read(cron))
		} else {
			data, err := io.ReadAll(os.Stdin)
			f.check(err)
			f.write(cron, string(data))
		}
		return 0
	}
	stubHandlers["sandbox-certbot"] = func(f *fixture, program string, args []string) int {
		fail := filepath.Join(os.Getenv("TEST_STATUS"), "certbot-fail-once")
		if len(args) > 0 && args[0] == "certonly" && fileIs(fail, "-f") {
			f.removeAll(fail)
			return 1
		}
		return stubApplyLiveCertbot(f, program, args)
	}
	stubHandlers["sandbox-apt"] = func(f *fixture, _ string, args []string) int {
		f.append(os.Getenv("TEST_CALLS"), "apt-get "+strings.Join(args, " ")+"\n")
		return 1
	}
	stubHandlers["sandbox-systemctl"] = func(f *fixture, _ string, args []string) int {
		snellFail := filepath.Join(os.Getenv("TEST_STATUS"), "snell-fail-once")
		if len(args) != 0 && args[0] == "restart" && args[len(args)-1] == "snell" && fileIs(snellFail, "-f") {
			f.removeAll(snellFail, filepath.Join(os.Getenv("TEST_STATUS"), "snell.active"))
			return 1
		}
		if len(args) != 0 && args[0] == "restart" && args[len(args)-1] == "adam-realm" &&
			strings.Contains(f.read("/etc/adam-realm/config.toml"), "reject.example.test") {
			return 1
		}
		return stubApplyLiveSystemctl(f, "systemctl", args)
	}
	stubHandlers["sandbox-ss"] = func(f *fixture, _ string, args []string) int {
		flags := strings.Join(args, " ")
		if strings.Contains(flags, "-uln") {
			if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "nowhere.active"), "-f") {
				fmt.Println("UNCONN 0 50 0.0.0.0:19667 0.0.0.0:* users:((\"nowhere\",pid=421,fd=4))")
			}
			if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "adam-xray.active"), "-f") {
				fmt.Println("UNCONN 0 50 0.0.0.0:19668 0.0.0.0:* users:((\"xray\",pid=421,fd=5))")
			}
			return 0
		}
		if !strings.Contains(flags, "-tln") {
			return 0
		}
		if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "xray-default-occupied"), "-f") {
			fmt.Println("LISTEN 0 50 0.0.0.0:8388 0.0.0.0:* users:((\"other\",pid=555,fd=4))")
		}
		if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "occupied"), "-f") &&
			!fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "nowhere.active"), "-f") {
			fmt.Println("LISTEN 0 50 0.0.0.0:19666 0.0.0.0:* users:((\"other\",pid=555,fd=4))")
		}
		if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "wizard-occupied"), "-f") {
			for _, port := range []int{19670, 19671, 19719} {
				fmt.Printf("LISTEN 0 50 0.0.0.0:%d 0.0.0.0:* users:((%q,pid=422,fd=4))\n", port, "other")
			}
		}
		for _, item := range []struct{ unit, bin, port string }{
			{"nowhere", "nowhere", "19666"},
			{"adam-xray", "xray", "19668"},
			{"snell", "snell-server", "19669"},
			{"snell-port@19731", "snell-server", "19731"},
			{"adam-caddy", "caddy", "19671"},
		} {
			if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), item.unit+".active"), "-f") {
				fmt.Printf("LISTEN 0 50 0.0.0.0:%s 0.0.0.0:* users:((%q,pid=421,fd=4))\n", item.port, item.bin)
			}
		}
		if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "adam-xray.active"), "-f") {
			for _, path := range glob("/etc/adam-xray/conf.d/10-in-*.json") {
				if strings.Contains(f.read(path), "\"port\": 19718") {
					fmt.Println("LISTEN 0 50 0.0.0.0:19718 0.0.0.0:* users:((\"xray\",pid=421,fd=4))")
				}
			}
			for _, path := range glob("/etc/adam-xray/forward/*.env") {
				cfg := f.read(path)
				if strings.Contains(cfg, "FWD_ENABLED=\"1\"") && strings.Contains(cfg, "FWD_LPORT=\"19719\"") {
					fmt.Println("LISTEN 0 50 0.0.0.0:19719 0.0.0.0:* users:((\"xray\",pid=421,fd=4))")
				}
			}
		}
		if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), "adam-realm.active"), "-f") {
			cfg := f.read("/etc/adam-realm/config.toml")
			for _, port := range []string{"19670", "19720", "19721"} {
				if strings.Contains(cfg, "listen = \"0.0.0.0:"+port+"\"") {
					fmt.Printf("LISTEN 0 50 0.0.0.0:%s 0.0.0.0:* users:((\"realm\",pid=421,fd=4))\n", port)
				}
			}
		}
		return 0
	}
}
