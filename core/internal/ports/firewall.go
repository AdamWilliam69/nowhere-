package ports

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Firewall struct {
	Runner   execx.Runner
	Output   io.Writer
	Localize func(string) string
}

type PortRange struct {
	First, Last int
	Protocol    string
}

func (p PortRange) String() string {
	base := strconv.Itoa(p.First)
	if p.First != p.Last {
		base += ":" + strconv.Itoa(p.Last)
	}
	if p.Protocol != "" {
		base += "/" + p.Protocol
	}
	return base
}

func ParseFirewallPorts(input string) ([]PortRange, error) {
	input = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, input)
	var ranges []PortRange
	for item := range strings.SplitSeq(input, ",") {
		base, proto, haveProto := strings.Cut(item, "/")
		if haveProto && proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("invalid firewall port specification %q", item)
		}
		first, last, span := strings.Cut(strings.ReplaceAll(base, "-", ":"), ":")
		lo, hi := portNumber(first), portNumber(first)
		if span {
			hi = portNumber(last)
		}
		if lo == 0 || hi < lo || (span && hi == lo) {
			return nil, fmt.Errorf("invalid firewall port specification %q", item)
		}
		if span && !haveProto {
			ranges = append(ranges, PortRange{lo, hi, "tcp"}, PortRange{lo, hi, "udp"})
		} else {
			ranges = append(ranges, PortRange{lo, hi, proto})
		}
	}
	return ranges, nil
}

func (f Firewall) Active(ctx context.Context) (bool, error) {
	output, err := f.Runner.Output(ctx, "ufw", "status")
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(string(output), "\n") {
		switch strings.TrimSpace(line) {
		case "Status: active":
			return true, nil
		case "Status: inactive":
			return false, nil
		}
	}
	return false, fmt.Errorf("unable to determine UFW status")
}

// Allowed reports the active public allow rules as a reusable predicate.
func (f Firewall) Allowed(ctx context.Context) (func(int, string) bool, error) {
	output, err := f.Runner.Output(ctx, "ufw", "show", "added")
	if err != nil {
		return nil, err
	}
	rules := parseUFWAdded(string(output))
	return func(port int, proto string) bool {
		return slices.ContainsFunc(rules, func(rule ufwRule) bool { return rule.allows(port, proto) })
	}, nil
}

func (f Firewall) Show(ctx context.Context, rules bool) error {
	if !rules && service.DetectFirewall() == "firewalld" {
		return f.Runner.Run(ctx, "firewall-cmd", "--list-all")
	}
	args := []string{"status", "verbose"}
	if rules {
		active, err := f.Active(ctx)
		if err != nil {
			return err
		}
		args = []string{"show", "added"}
		if active {
			args = []string{"status", "numbered"}
		}
	}
	return f.Runner.Run(ctx, "ufw", args...)
}

func (f Firewall) Open(ctx context.Context, ranges []PortRange) error {
	var result error
	for _, p := range ranges {
		err := f.Runner.Run(ctx, "ufw", "allow", p.String())
		result = errors.Join(result, err)
	}
	return result
}

// Close removes allowed rules for the requested specifications, preserving SSH access.
func (f Firewall) Close(ctx context.Context, ranges []PortRange, ssh []int, authorize func(string) bool) error {
	var result error
	for _, p := range ranges {
		target := p.String()
		if p.Protocol != "udp" && slices.ContainsFunc(ssh, func(n int) bool { return p.First <= n && n <= p.Last }) && !authorize(target) {
			continue
		}
		variants := []string{target}
		if p.Protocol == "" {
			variants = append(variants, target+"/tcp", target+"/udp")
		}
		for _, target := range variants {
			out, err := f.Runner.CombinedOutput(ctx, "ufw", "delete", "allow", target)
			resultText := strings.ToLower(string(out))
			if err != nil && !strings.Contains(resultText, "non-existent") {
				result = errors.Join(result, fmt.Errorf("delete UFW rule %s: %w", target, err))
			}
			fmt.Fprint(f.Output, string(out))
			if f.Localize != nil && err == nil && strings.Contains(resultText, "rule deleted") {
				fmt.Fprintln(f.Output, f.Localize("已删除放行规则:"), target)
			}
		}
	}
	return result
}

type numberedRule struct {
	text string
	ssh  bool
}

var numberedUFWRule = regexp.MustCompile(`^\[\s*([0-9]+)\s*\]\s*(.+?)\s+(ALLOW|LIMIT|DENY|REJECT)\s+(IN|OUT|FWD)\b.*$`)

func parseNumberedRules(output string, ssh []int) map[int]numberedRule {
	rows := make(map[int]numberedRule)
	for line := range strings.SplitSeq(output, "\n") {
		m := numberedUFWRule.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		target := strings.ReplaceAll(m[2], "-", ":")
		// Normalize only numeric intervals. The application profile name is kept intact.
		fields := strings.Fields(m[2])
		match := func(spec string) bool {
			base, proto, _ := strings.Cut(spec, "/")
			return slices.ContainsFunc(ssh, func(p int) bool { return (ufwRule{base, proto}).allows(p, "tcp") })
		}
		protected := (m[3] == "ALLOW" || m[3] == "LIMIT") && m[4] == "IN" &&
			(match(target) || match(m[2]) || slices.Contains(fields, "Anywhere") || slices.ContainsFunc(fields, match))
		rows[n] = numberedRule{line, protected}
	}
	return rows
}

func (f Firewall) CloseNumbers(ctx context.Context, input string, ssh []int, authorize func(string) bool) error {
	var numbers []int
	clean := strings.Join(strings.Fields(input), "")
	for part := range strings.SplitSeq(clean, ",") {
		n, err := strconv.Atoi(part)
		if strings.Trim(part, "0123456789") != "" || err != nil || n < 1 {
			return fmt.Errorf("invalid UFW rule number %q", part)
		}
		numbers = append(numbers, n)
	}
	slices.Sort(numbers)
	numbers = slices.Compact(numbers)
	slices.Reverse(numbers)
	active, err := f.Active(ctx)
	if err != nil {
		return err
	}
	if !active {
		if f.Localize != nil {
			return fmt.Errorf("%s", f.Localize("防火墙未启用时 ufw 不显示规则编号，请改用「按端口」删除"))
		}
		return fmt.Errorf("UFW rule numbers are only available while the firewall is active")
	}
	getRules := func() (map[int]numberedRule, error) {
		out, err := f.Runner.Output(ctx, "ufw", "status", "numbered")
		return parseNumberedRules(string(out), ssh), err
	}
	rules, err := getRules()
	if err != nil {
		return err
	}
	for _, n := range numbers {
		rule, exists := rules[n]
		if !exists {
			if f.Localize != nil {
				fmt.Fprintln(f.Output, "#"+strconv.Itoa(n), f.Localize("不存在，已跳过"))
			} else {
				fmt.Fprintf(f.Output, "UFW rule %d was not found\n", n)
			}
			continue
		}
		if rule.ssh && !authorize(rule.text) {
			continue
		}
		current, err := getRules()
		if err != nil {
			return err
		}
		if current[n].text != rule.text {
			return fmt.Errorf("UFW rule %d changed before deletion", n)
		}
		if err := f.Runner.Run(ctx, "ufw", "--force", "delete", strconv.Itoa(n)); err != nil {
			return err
		}
		if f.Localize != nil {
			fmt.Fprintln(f.Output, f.Localize("已删除放行规则:"), "#"+strconv.Itoa(n))
		}
	}
	return nil
}

// PrepareEnable admits SSH and managed services and reports other unfiltered listeners.
func (f Firewall) PrepareEnable(ctx context.Context, registry Registry) (bool, error) {
	if err := registry.SyncFirewall(ctx, "ufw"); err != nil {
		return false, err
	}
	defaultYes := true
	if f.Runner.Run(ctx, "systemctl", "is-active", "--quiet", "firewalld") == nil {
		if f.Localize != nil {
			fmt.Fprintln(f.Output, f.Localize("检测到 firewalld 正在运行，与 ufw 同时启用会互相覆盖规则，请只保留一个"))
		} else {
			fmt.Fprintln(f.Output, "firewalld is active")
		}
		defaultYes = false
	}
	rules, _ := f.Runner.Output(ctx, "iptables", "-S", "INPUT")
	if strings.Contains(string(rules), "-j FWIN") {
		if f.Localize != nil {
			fmt.Fprintln(f.Output, f.Localize("检测到 cnblock 的端口防火墙链 FWIN 已挂在 INPUT 上：两套入站防火墙会叠加（两边都放行才通），建议只保留一套（cnblock fw off，或不启用 ufw）"))
		} else {
			fmt.Fprintln(f.Output, "The FWIN chain is active on INPUT")
		}
		defaultYes = false
	}
	if f.Localize != nil {
		if _, err := exec.LookPath("docker"); err == nil {
			fmt.Fprintln(f.Output, f.Localize("提示：Docker 用 -p 发布的端口走 FORWARD 链，不受 ufw 入站规则限制"))
		}
	}
	added, err := f.Runner.Output(ctx, "ufw", "show", "added")
	if err != nil {
		return false, err
	}
	allowed := parseUFWAdded(string(added))
	listeners, err := f.Runner.Output(ctx, "ss", "-H", "-tulnp")
	if err != nil {
		fmt.Fprintln(f.Output, "Unable to inspect public listeners")
		return false, nil
	}
	seen := make(map[Reservation]bool)
	unallowed := false
	for line := range strings.SplitSeq(string(listeners), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || (fields[0] != "tcp" && fields[0] != "udp") {
			continue
		}
		endpoint := fields[4]
		ip, _, _ := strings.Cut(endpoint, "%")
		if ip == endpoint {
			ip = endpoint[:strings.LastIndexByte(endpoint, ':')+1]
			ip = strings.TrimSuffix(ip, ":")
		}
		address, _ := netip.ParseAddr(strings.Trim(ip, "[]"))
		if address.Unmap().IsLoopback() || address.IsLinkLocalUnicast() {
			continue
		}
		proto, port := fields[0], portNumber(endpointPort(endpoint))
		if port == 0 || (proto == "udp" && slices.Contains([]int{68, 323, 546, 5353, 5355}, port)) {
			continue
		}
		entry := Reservation{Port: port, Proto: proto}
		if seen[entry] {
			continue
		}
		seen[entry] = true
		if !slices.ContainsFunc(allowed, func(rule ufwRule) bool { return rule.allows(port, proto) }) {
			defaultYes = false
			if f.Localize == nil {
				fmt.Fprintf(f.Output, "Public listener without an allow rule %s\n", entry.Spec())
				continue
			}
			if !unallowed {
				fmt.Fprintln(f.Output, f.Localize("以下端口正在对外监听，但还没有在防火墙里放行（启用后外部将无法访问）："))
			}
			unallowed = true
			fmt.Fprintln(f.Output, " ", entry.Spec())
		}
	}
	if unallowed {
		fmt.Fprintln(f.Output, f.Localize("需要对外提供服务的端口，请用「3) 放行端口」添加后再启用"))
	}
	return defaultYes, nil
}

func (f Firewall) SetActive(ctx context.Context, active bool) error {
	args := []string{"disable"}
	if active {
		args = []string{"--force", "enable"}
	}
	if err := f.Runner.Run(ctx, "ufw", args...); err != nil {
		return err
	}
	current, err := f.Active(ctx)
	if err == nil && active != current {
		return fmt.Errorf("UFW did not reach the requested state")
	}
	return err
}

func UFWInstalled() bool {
	_, err := exec.LookPath("ufw")
	return err == nil
}

// CloseManaged removes approved rules from installed UFW and active firewalld.
// It preserves SSH and avoids reloading or altering an inactive firewalld.
func (f Firewall) CloseManaged(ctx context.Context, ranges []PortRange, ssh []int) error {
	var result error
	if UFWInstalled() {
		result = f.Close(ctx, ranges, ssh, func(string) bool { return false })
	}
	_, firewalld := ActiveFirewallBackends(ctx)
	if firewalld {
		for _, r := range ranges {
			if r.Protocol != "udp" && slices.ContainsFunc(ssh, func(port int) bool { return r.First <= port && port <= r.Last }) {
				continue
			}
			arg := "--remove-port=" + r.String()
			result = errors.Join(result, f.Runner.Run(ctx, "firewall-cmd", "--permanent", arg))
			result = errors.Join(result, f.Runner.Run(ctx, "firewall-cmd", arg))
		}
	}
	return result
}
