package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/realm"
)

func (r realmCLI) addRuleWizard() ([]string, error) {
	g := guide{r.output, r.ui, r.loc}
	g.heading("添加 Realm 转发规则")
	w := portalWizard{guide: g, v: make(map[string]string)}
	w.field("remark", "规则备注（可选）", "", realmLiteral, "备注含非法字符，请去掉后重试")
	w.choose("protocol", "转发协议：", "both", realmProtocols...)
	w.field("listen", "本机监听 IP", defaultRealmListen(),
		realmIP, "监听 IP 格式不合法")
	w.field("listen-port", "本机监听端口 (1-65535)", "", validPort, "端口不合法")
	w.field("remote", "目标地址（域名、公网 IP 或同区免费内网 IP）", "", config.IsSafeHost, "目标地址格式不合法")
	w.field("remote-port", "目标端口 (1-65535)", "", validPort, "端口不合法")
	if w.confirm("配置多目标负载均衡（extra_remotes）？", false) {
		w.field("remotes", "额外目标列表（逗号分隔，格式 host:port,host2:port）", "", nil, "")
		w.realmBalance(w.v["remotes"])
	}
	w.realmTunnel()
	w.realmAdvanced(false)
	if w.err != nil {
		return nil, w.err
	}
	args := []string{"--listen", net.JoinHostPort(strings.Trim(w.v["listen"], "[]"), w.v["listen-port"]),
		"--remote", net.JoinHostPort(strings.Trim(w.v["remote"], "[]"), w.v["remote-port"])}
	for _, field := range realmRuleFlags {
		if value := w.v[field.name]; value != "" {
			args = append(args, "--"+field.name+"="+value)
		}
	}
	return args, nil
}

func realmLiteral(s string) bool {
	return !strings.ContainsAny(s, "\"\\\r\n")
}

func (w *portalWizard) realmBalance(input string) {
	var remotes []string
	for remote := range strings.SplitSeq(input, ",") {
		remote = strings.TrimSpace(remote)
		if remote == "" {
			continue
		}
		host, port, err := net.SplitHostPort(remote)
		if err != nil || !config.IsSafeHost(host) || !validPort(port) {
			fmt.Fprintln(w.out, w.loc.T("已剔除无效目标："), remote)
			continue
		}
		remotes = append(remotes, net.JoinHostPort(host, port))
	}
	if len(remotes) == 0 || w.err != nil {
		w.v["extra-remotes"], w.v["balance"] = "", ""
		w.print("额外目标全部无效，已跳过负载均衡")
		return
	}
	w.v["extra-remotes"] = strings.Join(remotes, ",")
	w.choose("policy", "负载策略", "roundrobin", choice{"roundrobin", "roundrobin（加权轮询）"}, choice{"iphash", "iphash（源 IP 哈希）"})
	w.field("weights", "各目标权重（逗号分隔，含主目标，如 2,1；回车全部等权 1）", "", nil, "")
	weights := strings.Split(w.v["weights"], ",")
	valid := len(weights) == len(remotes)+1
	for i, item := range weights {
		weights[i] = strings.TrimSpace(item)
		n, err := strconv.Atoi(weights[i])
		valid = valid && err == nil && n > 0
	}
	if !valid {
		if w.v["weights"] != "" {
			w.print("权重数量与目标数不符或含非数字，已按等权生成")
		}
		weights = strings.Split(strings.Repeat("1,", len(remotes))+"1", ",")
	}
	w.v["balance"] = w.v["policy"] + ": " + strings.Join(weights, ", ")
}

func (w *portalWizard) realmTransport(server bool) {
	w.choose("transport", "传输方式", "plain",
		choice{"plain", "无（明文 TCP）"}, choice{"ws", "WebSocket (WS)"},
		choice{"tls", "TLS"}, choice{"wss", "WebSocket over TLS (WSS)"})
	mode := w.v["transport"]
	if mode == "plain" || w.err != nil {
		return
	}
	label := "TLS SNI / 域名（如 example.com）"
	if mode == "ws" {
		label = "伪装 Host（如 cdn.example.com）"
	} else if mode == "wss" {
		label = "伪装域名 Host/SNI（如 cdn.example.com）"
	}
	w.field("servername", label, "", config.IsSafeHost, "域名格式不正确")
	host := w.v["servername"]
	var parts []string
	if mode != "tls" {
		w.field("path", "WS Path（回车使用随机路径；对端须填写一致）", "/"+portal.Key()[:12],
			func(s string) bool { return realmLiteral(s) && !strings.ContainsAny(s, ";=") }, "路径含非法字符，已中止以避免明文降级")
		path := "/" + strings.TrimPrefix(w.v["path"], "/")
		parts = append(parts, "ws", "host="+host, "path="+path)
		fmt.Fprintln(w.out, w.loc.T("双端配对参数（请在另一端填写相同 Host 与 Path）："), "Host="+host, "Path="+path)
	}
	if mode != "ws" {
		parts = append(parts, "tls")
		if server {
			validPath := func(s string) bool {
				return s == "" || filepath.IsAbs(s) && realmLiteral(s) && !strings.ContainsAny(s, ";=")
			}
			w.field("cert", "证书文件路径（回车使用 Realm 内置自签）", "", validPath, "路径含非法字符")
			if w.v["cert"] != "" {
				w.field("key", "私钥文件路径", "", func(s string) bool { return s != "" && validPath(s) }, "路径含非法字符")
			}
			if exists(w.v["cert"]) && exists(w.v["key"]) {
				parts = append(parts, "cert="+w.v["cert"], "key="+w.v["key"])
			} else {
				if w.v["cert"] != "" {
					w.print("证书或私钥文件不存在，回退内置自签")
				}
				parts = append(parts, "servername="+host)
			}
		} else {
			parts = append(parts, "sni="+host)
			if !w.confirm("目标证书由 CA 签发（可校验）？", false) {
				parts = append(parts, "insecure")
			}
		}
	}
	w.v[w.v["role"]+"-transport"] = strings.Join(parts, ";")
}

var realmProtocols = []choice{
	{"both", "TCP + UDP 双栈（默认）"}, {"tcp", "纯 TCP"}, {"udp", "纯 UDP（自动跳过 WS/TLS 隧道选项）"},
}

func realmIP(value string) bool {
	return net.ParseIP(strings.Trim(value, "[]")) != nil
}

func (r realmCLI) batchWizard(ctx context.Context) error {
	g := guide{r.output, r.ui, r.loc}
	g.heading("批量添加转发规则（端口段 / 多端口）")
	w := portalWizard{guide: g, v: make(map[string]string)}
	w.field("remark", "规则备注（可选）", "", realmLiteral, "备注含非法字符，请去掉后重试")
	w.choose("protocol", "转发协议：", "both", realmProtocols...)
	w.field("listen", "本机监听 IP", defaultRealmListen(), realmIP, "监听 IP 格式不合法")
	w.field("ports", "端口段或逗号列表（如 10000-10010 或 8080,8443,9000）", "", nil, "")
	if w.err != nil {
		return w.err
	}
	numbers, err := realmBatchPorts(w.v["ports"], g)
	if err != nil {
		return err
	}
	w.field("remote", "目标地址（域名、公网 IP 或同区免费内网 IP）", "", config.IsSafeHost, "目标地址格式不合法")
	w.choose("port-mode", "目标端口模式：", "same",
		choice{"same", "同端口一对一映射（推荐）"}, choice{"fixed", "全部指向同一个目标端口"})
	if w.v["port-mode"] == "fixed" {
		w.field("remote-port", "目标端口 (1-65535)", "", validPort, "端口不合法")
	}
	if w.err != nil {
		return w.err
	}
	registry := ports.CollectListeners(ports.Discover(ctx, ""))
	var changes []realm.Change
	skipped := 0
	added := make(map[int]bool)
	for _, port := range numbers {
		proto := w.v["protocol"]
		occupiedBy, err := realmPortConflict(ctx, registry, port, proto)
		if err != nil {
			return err
		}
		if occupiedBy != "" || added[port] {
			if occupiedBy == "realm" || added[port] {
				fmt.Fprintln(r.output, r.loc.T("端口"), port, r.loc.T("已被占用，请换一个"))
			} else {
				fmt.Fprintln(r.output, r.loc.T("已跳过被其他进程占用的端口："), port)
			}
			skipped++
			continue
		}
		local := strconv.Itoa(port)
		remark := local
		if w.v["remark"] != "" {
			remark = w.v["remark"] + "-" + local
		}
		added[port] = true
		changes = append(changes, realm.Change{Action: "add", Fields: map[string]string{
			"RULE_REMARK": remark, "RULE_PROTO": proto, "RULE_LIP": strings.Trim(w.v["listen"], "[]"), "RULE_LPORT": local,
			"RULE_RHOST": strings.Trim(w.v["remote"], "[]"), "RULE_RPORT": firstValue(w.v["remote-port"], local),
		}})
	}
	if len(changes) == 0 {
		fmt.Fprintln(r.output, r.loc.T("没有找到"), "(0)")
		return nil
	}
	if _, err := realm.Mutate(ctx, r.control, changes, nil); err != nil {
		return r.ruleChangeError(err, "新规则未能生效，已自动撤回（原有规则不受影响）")
	}
	fmt.Fprintf(r.output, "%s%d%s%d\n", r.loc.T("批量添加完成：成功 "), len(changes), r.loc.T("，跳过 "), skipped)
	return nil
}

func realmBatchPorts(input string, g guide) ([]int, error) {
	input = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, input)
	var result []int
	for item := range strings.SplitSeq(input, ",") {
		if item == "" {
			continue
		}
		first, last, span := strings.Cut(item, "-")
		if !span {
			last = first
		}
		if first == "" || last == "" || strings.Trim(first+last, "0123456789") != "" {
			return nil, fmt.Errorf("%s %s", g.loc.T("无法识别的端口写法:"), item)
		}
		low, lowErr := strconv.Atoi(first)
		high, highErr := strconv.Atoi(last)
		if lowErr != nil || highErr != nil || low < 1 || high > 65535 || high < low {
			return nil, fmt.Errorf("%s %s", g.loc.T("端口超出范围:"), item)
		}
		if len(result)+high-low+1 > 100 {
			return nil, fmt.Errorf("%s", g.loc.T("单次批量最多支持 100 个端口，请缩小范围"))
		}
		for port := low; port <= high; port++ {
			result = append(result, port)
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("%s", g.loc.T("输入不合法，未做任何修改"))
	}
	return result, nil
}

func realmPortConflict(ctx context.Context, registry ports.Registry, port int, protocol string) (string, error) {
	for _, proto := range []string{"tcp", "udp"} {
		if protocol != "both" && protocol != proto {
			continue
		}
		if owner, busy := registry.CheckConflict(port, proto, ""); busy {
			return owner, nil
		}
		busy, err := ports.ListeningOther(ctx, port, proto, "realm")
		if err != nil {
			return "", err
		}
		if busy {
			return "listener", nil
		}
	}
	return "", nil
}

func (r realmCLI) editRuleWizard(ctx context.Context, id string) error {
	g := guide{r.output, r.ui, r.loc}
	rules, err := realm.Rules()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(rules, func(rule realm.SavedRule) bool { return rule.ID == id })
	if index < 0 {
		return fmt.Errorf("%s %s", r.loc.T("找不到规则"), id)
	}
	old := rules[index].Values
	g.heading(g.loc.T("编辑已有转发规则") + " [" + id + "]")
	w := portalWizard{guide: g, v: make(map[string]string)}
	for _, field := range realmRuleFlags {
		w.v[field.name] = old[field.key]
	}
	w.field("remark", "规则备注（可选）", "", realmLiteral, "备注含非法字符，请去掉后重试")
	w.choose("protocol", "转发协议：", "both", realmProtocols...)
	w.field("listen", "本机监听 IP", old["RULE_LIP"], realmIP, "监听 IP 格式不合法")
	w.field("listen-port", "本机监听端口 (1-65535)", old["RULE_LPORT"], validPort, "端口不合法")
	w.field("remote", "目标地址（域名、公网 IP 或同区免费内网 IP）", old["RULE_RHOST"], config.IsSafeHost, "目标地址格式不合法")
	w.field("remote-port", "目标端口 (1-65535)", old["RULE_RPORT"], validPort, "端口不合法")
	if w.confirm("配置多目标负载均衡（extra_remotes）？", false) {
		answer := w.realmOptional("额外目标列表（逗号分隔，回车保持，输入 - 清空）", w.v["extra-remotes"])
		switch answer {
		case "-", "none":
			w.v["extra-remotes"], w.v["balance"] = "", ""
		case "":
		default:
			w.realmBalance(answer)
		}
	}
	w.realmTunnel()
	w.realmAdvanced(true)
	if w.err != nil {
		return w.err
	}
	fields := map[string]string{
		"RULE_LIP": strings.Trim(w.v["listen"], "[]"), "RULE_LPORT": w.v["listen-port"],
		"RULE_RHOST": strings.Trim(w.v["remote"], "[]"), "RULE_RPORT": w.v["remote-port"],
	}
	for _, field := range realmRuleFlags {
		if next := w.v[field.name]; next != old[field.key] {
			fields[field.key] = next
		}
	}
	for key, value := range fields {
		if value == old[key] {
			delete(fields, key)
		}
	}
	if _, err := realm.Mutate(ctx, r.control, []realm.Change{{Action: "edit", ID: id, Fields: fields}}, g.confirmOccupied); err != nil {
		if err == errWizardCanceled {
			return nil
		}
		return r.ruleChangeError(err, "规则更新失败，已自动恢复原配置")
	}
	fmt.Fprintln(r.output, r.loc.T("规则已更新并生效："),
		net.JoinHostPort(strings.Trim(w.v["listen"], "[]"), w.v["listen-port"]), "->",
		net.JoinHostPort(strings.Trim(w.v["remote"], "[]"), w.v["remote-port"]))
	return nil
}

func (w *portalWizard) realmOptional(label, current string) string {
	if w.err != nil {
		return ""
	}
	answer, err := w.ui.Line(fmt.Sprintf("%s [%s]: ", w.loc.T(label), firstValue(current, w.loc.T("无"))))
	w.err = err
	return strings.TrimSpace(answer)
}

func (w *portalWizard) realmTunnel() {
	if w.v["protocol"] == "udp" {
		w.v["listen-transport"], w.v["remote-transport"] = "", ""
		for _, key := range []string{"send-proxy", "accept-proxy", "send-mptcp", "accept-mptcp"} {
			w.v[key] = "0"
		}
		return
	}
	if w.confirm("配置 WS / TLS / WSS 双端加密隧道？", false) {
		w.choose("role", "当前机器角色", "remote",
			choice{"remote", "中转入口机（向外加密 remote_transport）"}, choice{"listen", "落地出口机（入站解密 listen_transport）"})
		w.v["listen-transport"], w.v["remote-transport"] = "", ""
		w.realmTransport(w.v["role"] == "listen")
	}
}

func (w *portalWizard) realmAdvanced(edit bool) {
	if !w.confirm("配置高级选项（指定出口 IP/网卡、Proxy Protocol、MPTCP）？", false) {
		return
	}
	for _, option := range []struct {
		key, add, edit, invalid string
		valid                   func(string) bool
	}{
		{"through", "出站源 IP through（回车默认自动）", "出站源 IP through（回车保持，输入 - 清空）", "非合法 IP，已忽略", realmIP},
		{"interface", "出站网卡 interface（如 eth1，回车默认自动）", "出站网卡 interface（回车保持，输入 - 清空）", "网卡名格式不合法，已忽略", realmInterface},
		{"listen-interface", "入站网卡 listen_interface（如 eth0，回车默认自动）", "入站网卡 listen_interface（回车保持，输入 - 清空）", "网卡名格式不合法，已忽略", realmInterface},
	} {
		label := option.add
		if edit {
			label = option.edit
		}
		input := w.realmOptional(label, w.v[option.key])
		switch {
		case input == "":
		case edit && (input == "-" || input == "none"):
			w.v[option.key] = ""
		case option.valid(input):
			w.v[option.key] = strings.Trim(input, "[]")
		default:
			w.print(option.invalid)
		}
	}
	if w.v["protocol"] == "udp" {
		return
	}
	for _, option := range []choice{
		{"send-proxy", "向目标发送 Proxy Protocol v2（send_proxy）？"},
		{"accept-proxy", "接收来源 Proxy Protocol（accept_proxy）？"},
		{"send-mptcp", "启用出站 MPTCP（send_mptcp）？"},
		{"accept-mptcp", "启用入站 MPTCP（accept_mptcp）？"},
	} {
		enabled := w.confirm(option.label, w.v[option.value] == "1")
		if edit {
			w.v[option.value] = "0"
			if enabled {
				w.v[option.value] = "1"
			}
		} else if enabled {
			w.v[option.value] = "true"
		}
	}
}

func realmInterface(value string) bool {
	return value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("_.-", r))
	}) < 0
}

func (r realmCLI) ruleChangeError(err error, restored string) error {
	if errors.Is(err, realm.ErrRulesRestored) {
		return fmt.Errorf("%s: %w", r.loc.T(restored), err)
	}
	return err
}

func (r realmCLI) toggleOrDelete(ctx context.Context, action string, args []string) error {
	id, err := r.ruleID(args)
	if err != nil || id == "" {
		return err
	}
	change := func() error {
		_, err := realm.Mutate(ctx, r.control, []realm.Change{{Action: action, ID: id}}, nil)
		return err
	}
	if !r.ui.IsTerminal() || r.opts.NonInteractive {
		return change()
	}
	rules, err := realm.Rules()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(rules, func(rule realm.SavedRule) bool { return rule.ID == id })
	if index < 0 {
		return fmt.Errorf("%s %s", r.loc.T("找不到规则"), id)
	}
	g := guide{r.output, r.ui, r.loc}
	values := rules[index].Values
	if action == "delete" && !r.opts.AssumeYes {
		label := ruleDeletionLabel(g, id, net.JoinHostPort(values["RULE_LIP"], values["RULE_LPORT"]),
			net.JoinHostPort(values["RULE_RHOST"], values["RULE_RPORT"]))
		ok, err := g.confirm(label, false)
		if err != nil || !ok {
			g.print("已取消")
			return err
		}
	}
	err = change()
	if action == "delete" {
		if err != nil {
			return r.ruleChangeError(err, "服务重载失败，删除未生效，请检查日志")
		}
		fmt.Fprintln(r.output, r.loc.T("已删除规则 "), id)
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", r.loc.T("规则状态切换失败"), err)
	}
	state := "启用"
	if values["RULE_ENABLED"] == "1" {
		state = "停用"
	}
	fmt.Fprintln(r.output, r.loc.T("规则状态已切换为："), r.loc.T(state))
	return nil
}
