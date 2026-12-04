package main

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/egress"
)

func (g guide) repairEgressPaste(raw string) (string, egress.Connection, error) {
	base, query, _ := strings.Cut(raw, "?")
	if _, err := egress.Parse(base); err != nil {
		return "", egress.Connection{}, err
	}
	type field struct {
		key, warning string
		valid        func(string) bool
	}
	oneOf := func(a, b string) func(string) bool {
		return func(s string) bool { return s == a || s == b }
	}
	rate := func(s string) bool {
		_, err := strconv.ParseUint(s, 10, 31)
		return err == nil
	}
	fields := []field{
		{"grade", "连接串里的 grade 不合法（仅支持 full / core），已重置为 full", oneOf("full", "core")},
		{"cipher", "连接串里的 cipher 不合法（仅支持 chacha / aes），已重置为 chacha", oneOf("chacha", "aes")},
		{"sni", "连接串里的 SNI 格式不合法，已忽略", config.IsSafeHost},
		{"pin", "连接串里的 pin 不是 64 位小写十六进制，已忽略", func(s string) bool {
			return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
		}},
		{"dial", "连接串里的 dial 不是合法 IP，已重置为 auto", validDial(0)},
		{"dial4", "连接串里的 dial4 不是合法 IPv4，已重置为 auto", validDial(4)},
		{"dial6", "连接串里的 dial6 不是合法 IPv6，已重置为 auto", validDial(6)},
		{"rate", "连接串里的上行限速不合法，已重置为 0", rate},
		{"etar", "连接串里的下行限速不合法，已重置为 0", rate},
	}
	// Decode each recognized value independently, so a bad escape does not discard the rest.
	values := make(map[string]string)
	for part := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(part, "=")
		values[key] = value
	}
	params := url.Values{}
	if morph, ok := values["morph"]; ok {
		params.Set("morph", morph)
	}
	for _, field := range fields {
		if rawValue := values[field.key]; rawValue != "" {
			value, err := url.QueryUnescape(rawValue)
			if err != nil || !field.valid(value) {
				g.print(field.warning)
				continue
			}
			params.Set(field.key, value)
		}
	}
	if params.Get("morph") == "0" {
		params.Del("grade")
		params.Del("cipher")
	}
	if params.Get("dial4") != "" && params.Get("dial4") != "auto" || params.Get("dial6") != "" && params.Get("dial6") != "auto" {
		params.Del("dial")
	}
	if encoded := params.Encode(); encoded != "" {
		base += "?" + encoded
	}
	connection, err := egress.Parse(base)
	return base, connection, err
}

func (n nowhereCLI) refreshEgressBinary(ctx context.Context, uri string, g guide) (bool, error) {
	if !nowhere.Installed() {
		return false, nil
	}
	current, _ := nowhere.Version(ctx)
	version, err := netdl.ParseVersion(current)
	if err != nil || version.Major() != 3 {
		g.print("本机现有二进制版本过低或无法识别（Egress 需要兼容的 Nowhere v3），将下载最新版")
		return true, nil
	}
	connection, err := egress.Parse(uri)
	if err != nil {
		return false, err
	}
	required := nowhere.EgressMinimumTag(connection)
	minimum, _ := netdl.ParseVersion(required)
	if version.Compare(minimum) < 0 {
		label := map[string]string{
			"v3.5.0": "Morph grade=core 需要 Nowhere",
			"v3.4.0": "Morph cipher=aes 需要 Nowhere",
			"v3.3.0": "TLS 载体的 Egress 需要 Nowhere",
		}[required]
		fmt.Fprintln(g.out, g.loc.T(label), "≥", required, g.loc.T("当前版本:"), current, g.loc.T("将下载最新版"))
		return true, nil
	}
	fmt.Fprintf(g.out, g.loc.T("已检测到 Nowhere 二进制 %s")+"\n", current)
	keep, err := g.confirm("如果现有二进制兼容，是否跳过下载直接使用？", true)
	if keep && err == nil {
		fmt.Fprintln(g.out, g.loc.T("复用现有二进制:"), current)
	}
	return !keep, err
}
