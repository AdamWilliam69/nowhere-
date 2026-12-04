package xray

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/service"
)

type NodeOptions struct {
	Tag, Type, Name, Listen, SNI, Fingerprint, Domain, Path, Padding string
	Method, Origin, Certificate, Key, Issuer, Email, Encryption      string
	DNS                                                              acme.DNSOptions
	ReuseCertificate                                                 bool
	Port, ClientPort                                                 int
}

type NodeEdit struct {
	Name, SNI, Fingerprint, Path, Padding string
	Port                                  int
	RotateShortIDs, RotateXHTTP, RotatePQ bool
}

type NodeInfo struct {
	Tag  string `json:"tag"`
	Type string `json:"type"`
	Name string `json:"name"`
	Port int    `json:"port"`
}

// CertificateSetupError reports a certificate failure before a node is published.
type CertificateSetupError struct{ Err error }

func (e *CertificateSetupError) Error() string { return e.Err.Error() }
func (e *CertificateSetupError) Unwrap() error { return e.Err }

var paddingPattern = regexp.MustCompile(`^[0-9]{1,4}(?:-[0-9]{1,4})?$`)
var encryptionPattern = regexp.MustCompile(`^mlkem768x25519plus\.[a-z]+\.[0-9a-z-]+\.[A-Za-z0-9_.-]+$`)
var pqPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,}$`)

func Nodes() ([]NodeInfo, error) {
	records, err := loadNodes()
	info := make([]NodeInfo, 0, len(records))
	for _, n := range records {
		info = append(info, NodeInfo{n.tag, n.settings["N_TYPE"], n.settings["N_NAME"], parsePort(n.settings["N_PORT"])})
	}
	return info, err
}

// NodeSettings returns the parsed node settings for the interactive config report.
func NodeSettings(tag string) (map[string]string, error) {
	n, err := readNode(tag)
	return n.settings, err
}

func readNode(tag string) (node, error) {
	if !validTag(tag) {
		return node{}, fmt.Errorf("invalid Xray node tag")
	}
	values, err := config.ParseSafeEnvFile(filepath.Join(nodeDir, tag+".env"), nil)
	if err != nil {
		return node{}, err
	}
	return node{tag, values}, nil
}

// CheckNodePort checks the listeners a new node would need.
func CheckNodePort(ctx context.Context, kind string, port int) error {
	n := node{settings: map[string]string{"N_TYPE": kind, "N_PORT": strconv.Itoa(port)}}
	return checkListeners(ctx, listeners([]node{n}, nil), nil, nil)
}

// SuggestNodePort keeps the preferred port when free, otherwise checks temporary ports.
func SuggestNodePort(ctx context.Context, kind string, preferred int) (int, error) {
	if CheckNodePort(ctx, kind, preferred) == nil {
		return preferred, nil
	}
	for range 8 {
		socket, err := net.ListenTCP("tcp", &net.TCPAddr{})
		if err != nil {
			return 0, err
		}
		port := socket.Addr().(*net.TCPAddr).Port
		if err := socket.Close(); err != nil {
			return 0, err
		}
		if CheckNodePort(ctx, kind, port) == nil {
			return port, nil
		}
	}
	return 0, fmt.Errorf("could not suggest an available Xray port")
}

func AddNode(ctx context.Context, ctl service.Controller, options NodeOptions) (string, error) {
	if (options.Type == "vision" || options.Type == "xhttp-reality") && (options.SNI == "" || options.SNI == "auto") {
		options.SNI = selectRealitySite(ctx)
	}
	if err := normalizeNode(&options); err != nil {
		return "", err
	}
	err := withConfig(ctx, func(gid int) error {
		if options.Tag == "" {
			options.Tag = options.Type + "-" + randomHex(4)
		}
		for _, path := range []string{filepath.Join(nodeDir, options.Tag+".env"), fragmentPath(options.Tag)} {
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("Xray node %s already exists", options.Tag)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		n := node{options.Tag, map[string]string{
			"N_TAG": options.Tag, "N_TYPE": options.Type, "N_PORT": strconv.Itoa(options.Port),
			"N_NAME": options.Name, "N_FP": options.Fingerprint, "N_DOMAIN": options.Domain,
			"N_SNI": options.SNI, "N_ORIGIN": options.Origin, "N_CERT_SRC": options.Certificate,
			"N_KEY_SRC": options.Key,
		}}
		if n.settings["N_NAME"] == "" {
			n.settings["N_NAME"] = n.tag
		}
		if err := CheckNodePort(ctx, options.Type, options.Port); err != nil {
			return err
		}
		if options.Type == "xhttp-tls" && options.Certificate == "" {
			cert, err := acme.IssueWithDNS(ctx, ctl, options.Issuer, options.Domain, options.Email, options.DNS)
			if err != nil {
				return &CertificateSetupError{err}
			}
			n.settings["N_CERT_SRC"], n.settings["N_KEY_SRC"], n.settings["N_CERT_METHOD"] = cert.Chain, cert.Key, options.Issuer
		}
		if options.ReuseCertificate {
			existing := acme.Certificate{Chain: options.Certificate, Key: options.Key}
			if remaining, matches := existing.RemainingValidity(options.Domain, time.Now()); !matches || remaining < acme.MinimumReuseValidity {
				return &CertificateSetupError{fmt.Errorf("the selected certificate no longer matches or has less than 15 days left")}
			}
			switch existing {
			case acme.ManagedCertificate("letsencrypt-http", options.Domain):
				n.settings["N_CERT_METHOD"] = acme.CertbotMethod(options.Domain)
			case acme.ManagedCertificate("letsencrypt-dns", options.Domain):
				n.settings["N_CERT_METHOD"] = "letsencrypt-dns"
			}
		}
		document, err := newNodeFragment(ctx, &n, options)
		if err != nil {
			return err
		}
		changes, err := prepareCertificate(n, gid, 30, time.Now())
		if err != nil {
			if options.Type == "xhttp-tls" {
				return &CertificateSetupError{err}
			}
			return err
		}
		if len(changes) > 0 && ctl.Progress != nil {
			cert.ReportSystemChain(changes[0].after, ctl.Report)
		}
		return publishNode(ctx, ctl, n, gid, document, changes)
	})
	return options.Tag, err
}

func normalizeNode(o *NodeOptions) error {
	if o.Tag != "" && !validTag(o.Tag) || strings.ContainsAny(o.Name, "\r\n\x00") {
		return fmt.Errorf("invalid Xray node tag or name")
	}
	if o.Listen == "" {
		o.Listen = DefaultListen()
	}
	addr, err := netip.ParseAddr(strings.Trim(o.Listen, "[]"))
	if err != nil || addr.Zone() != "" {
		return fmt.Errorf("invalid Xray listen address")
	}
	o.Listen = addr.String()
	switch o.Type {
	case "vision", "xhttp-reality":
		o.SNI = strings.ToLower(o.SNI)
		if !config.IsValidDomain(o.SNI) {
			return fmt.Errorf("a valid REALITY server name is required")
		}
	case "xhttp-tls", "xhttp-cdn":
		o.Domain = strings.ToLower(o.Domain)
		if !config.IsValidDomain(o.Domain) {
			return fmt.Errorf("a valid TLS domain is required")
		}
		if o.Certificate == "" && o.Key != "" || o.Certificate != "" && o.Key == "" {
			return fmt.Errorf("supply both certificate and private key paths")
		}
		if o.Type == "xhttp-tls" && o.Issuer == "" {
			o.Issuer = "letsencrypt-http"
		}
		if o.Type == "xhttp-cdn" {
			if o.ClientPort == 0 {
				o.ClientPort = 443
			}
			if !validPort(o.ClientPort) {
				return fmt.Errorf("invalid CDN client port")
			}
			if o.Origin == "" {
				o.Origin = "tls"
			}
			if o.Origin != "tls" && o.Origin != "plain" {
				return fmt.Errorf("CDN origin must be tls or plain")
			}
		}
	case "venc", "ss2022":
	default:
		return fmt.Errorf("choose vision, xhttp-reality, xhttp-tls, xhttp-cdn, venc or ss2022")
	}
	if !validPort(o.Port) {
		return fmt.Errorf("invalid Xray listen port")
	}
	if o.Fingerprint == "" {
		o.Fingerprint = defaultFingerprint(o.Type == "vision" || o.Type == "xhttp-reality")
	}
	if !validFingerprint(o.Fingerprint) {
		return fmt.Errorf("invalid uTLS fingerprint")
	}
	if err := checkXHTTP(o.Path, o.Padding); err != nil {
		return err
	}
	switch o.Encryption {
	case "", "none":
		if o.Type == "venc" {
			o.Encryption = "pq"
		}
	case "pq", "x25519":
		if o.Type == "vision" || o.Type == "ss2022" {
			return fmt.Errorf("VLESS Encryption requires an XHTTP VLESS node")
		}
	default:
		return fmt.Errorf("choose none, pq or x25519 for VLESS Encryption")
	}
	return nil
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

func validFingerprint(fp string) bool {
	return slices.Contains([]string{"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}, fp)
}

func checkXHTTP(path, padding string) error {
	if path != "" && (!strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n\x00")) {
		return fmt.Errorf("XHTTP path must begin with /")
	}
	if padding != "" {
		if !paddingPattern.MatchString(padding) {
			return fmt.Errorf("invalid XHTTP padding range")
		}
		start, stop, found := strings.Cut(padding, "-")
		if found && parsePort(start) > parsePort(stop) {
			return fmt.Errorf("XHTTP padding range must increase")
		}
	}
	return nil
}

func randomHex(length int) string {
	value := make([]byte, length)
	rand.Read(value)
	return hex.EncodeToString(value)
}

func randomPath() string { return "/" + randomHex(9) }

func randomPadding() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(241))
	return fmt.Sprintf("%d-%d", 60+n.Int64(), 840+n.Int64())
}

func rotateReality(values map[string]string, settings map[string]any) {
	ids := []string{randomHex(5), randomHex(8)}
	values["N_SID"], values["N_SIDS"], values["N_SPX"] = ids[0], strings.Join(ids, ","), randomPath()
	settings["shortIds"] = ids
}

func generatedPair(ctx context.Context, command, authentication, first, second string, pattern *regexp.Regexp) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := (execx.Runner{}).Output(ctx, binary, command)
	if err != nil {
		return "", "", err
	}
	selected := authentication == ""
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(out), "\n") {
		key, val, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		if key == "Authentication" {
			selected = strings.Contains(val, authentication)
			continue
		}
		if selected {
			key = strings.ToLower(strings.TrimSpace(strings.Trim(key, "\"")))
			if key == first || key == second {
				values[key] = strings.Trim(strings.TrimSpace(val), "\", ")
			}
		}
	}
	if !pattern.MatchString(values[first]) || !pattern.MatchString(values[second]) {
		return "", "", fmt.Errorf("Xray %s did not return usable keys", command)
	}
	return values[first], values[second], nil
}

func newNodeFragment(ctx context.Context, n *node, options NodeOptions) ([]byte, error) {
	values := n.settings
	settings := make(map[string]any)
	inbound := map[string]any{
		"tag": n.tag, "listen": options.Listen, "port": options.Port, "protocol": "vless", "settings": settings,
		"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
	}
	if options.Type == "ss2022" {
		if options.Method == "" {
			options.Method = "2022-blake3-aes-128-gcm"
		}
		size := 32
		switch options.Method {
		case "2022-blake3-aes-128-gcm":
			size = 16
		case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		default:
			return nil, fmt.Errorf("unsupported Shadowsocks 2022 method")
		}
		key := make([]byte, size)
		rand.Read(key)
		values["N_METHOD"], values["N_PASS"] = options.Method, base64.StdEncoding.EncodeToString(key)
		settings["method"], settings["password"], settings["network"] = options.Method, values["N_PASS"], "tcp,udp"
		inbound["protocol"] = "shadowsocks"
		return formatted(map[string]any{"inbounds": []any{inbound}})
	}
	id := make([]byte, 16)
	rand.Read(id)
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	values["N_UUID"] = fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	client := map[string]string{"id": values["N_UUID"]}
	settings["clients"], settings["decryption"] = []any{client}, "none"
	if options.Encryption != "" && options.Encryption != "none" {
		auth := "ML-KEM-768"
		if options.Encryption == "x25519" {
			auth = "X25519"
		}
		dec, enc, err := generatedPair(ctx, "vlessenc", auth, "decryption", "encryption", encryptionPattern)
		if err != nil {
			return nil, err
		}
		settings["decryption"], values["N_ENC"] = dec, enc
	}
	stream := map[string]any{"network": "tcp", "security": "none"}
	inbound["streamSettings"] = stream
	if options.Type == "vision" {
		client["flow"] = "xtls-rprx-vision"
	} else {
		if options.Path == "" {
			options.Path = randomPath()
		}
		if options.Padding == "" {
			options.Padding = randomPadding()
		}
		values["N_PATH"], values["N_XPAD"] = options.Path, options.Padding
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{"path": options.Path, "mode": "auto", "extra": map[string]any{"xPaddingBytes": options.Padding}}
	}
	switch options.Type {
	case "vision", "xhttp-reality":
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		values["N_PBK"] = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
		reality := map[string]any{
			"show": false, "target": net.JoinHostPort(options.SNI, "443"), "xver": 0, "serverNames": []string{options.SNI},
			"privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()), "maxTimeDiff": 60000,
		}
		rotateReality(values, reality)
		if seed, verify, err := generatedPair(ctx, "mldsa65", "", "seed", "verify", pqPattern); err == nil {
			reality["mldsa65Seed"], values["N_PQV"] = seed, verify
		}
		stream["security"], stream["realitySettings"] = "reality", reality
	case "xhttp-cdn", "xhttp-tls":
		if options.Type == "xhttp-cdn" {
			values["N_CPORT"] = strconv.Itoa(options.ClientPort)
		}
		if options.Origin != "plain" {
			tls := map[string]any{"alpn": []string{"h2", "http/1.1"}, "certificates": []map[string]string{{
				"certificateFile": filepath.Join(certDir, n.tag, "fullchain.pem"), "keyFile": filepath.Join(certDir, n.tag, "privkey.pem"),
			}}}
			if options.Type == "xhttp-tls" {
				tls["serverName"] = options.Domain
			}
			stream["security"], stream["tlsSettings"] = "tls", tls
		}
	}
	return formatted(map[string]any{"inbounds": []any{inbound}})
}

func publishNode(ctx context.Context, ctl service.Controller, n node, gid int, document []byte, changes []fileChange) error {
	fragment, err := stageFile(fragmentPath(n.tag), 0o640, gid, document)
	if err != nil {
		return err
	}
	values, err := stageEnv(filepath.Join(nodeDir, n.tag+".env"), n.settings)
	if err != nil {
		return err
	}
	if err := applyConfiguration(ctx, ctl, gid, append(changes, fragment, values)); err != nil {
		return err
	}
	syncPorts(ctx, ctl)
	return nil
}

func DeleteNode(ctx context.Context, ctl service.Controller, tag string) error {
	return withConfig(ctx, func(gid int) error {
		if _, err := readNode(tag); err != nil {
			return err
		}
		var changes []fileChange
		for _, filename := range []string{"fullchain.pem", "privkey.pem"} {
			change, err := stageFile(filepath.Join(certDir, tag, filename), 0o640, gid, nil)
			if err != nil {
				return err
			}
			changes = append(changes, change)
		}
		return publishNode(ctx, ctl, node{tag: tag}, gid, nil, changes)
	})
}

func EditNode(ctx context.Context, ctl service.Controller, tag string, options NodeEdit) error {
	return withConfig(ctx, func(gid int) error {
		n, err := readNode(tag)
		if err != nil {
			return err
		}
		change, err := stageFile(fragmentPath(tag), 0o640, gid, nil)
		if err != nil {
			return err
		}
		var document map[string]any
		decoder := json.NewDecoder(bytes.NewReader(change.before))
		decoder.UseNumber()
		if !json.Valid(change.before) || decoder.Decode(&document) != nil {
			return fmt.Errorf("Xray node %s has invalid JSON", tag)
		}
		inbounds, _ := document["inbounds"].([]any)
		if len(inbounds) != 1 {
			return fmt.Errorf("Xray node %s must have a single inbound", tag)
		}
		inbound, ok := inbounds[0].(map[string]any)
		if !ok {
			return fmt.Errorf("Xray node %s has an invalid inbound", tag)
		}
		stream, _ := inbound["streamSettings"].(map[string]any)
		reality, _ := stream["realitySettings"].(map[string]any)
		xhttp, _ := stream["xhttpSettings"].(map[string]any)
		if options.SNI != "" || options.RotateShortIDs || options.RotatePQ {
			if reality == nil {
				return fmt.Errorf("these changes require a REALITY node")
			}
			if options.SNI != "" {
				if options.SNI == "auto" {
					options.SNI = selectRealitySite(ctx)
				}
				if !config.IsValidDomain(options.SNI) {
					return fmt.Errorf("invalid REALITY server name")
				}
				n.settings["N_SNI"] = options.SNI
				reality["target"], reality["serverNames"] = net.JoinHostPort(options.SNI, "443"), []string{options.SNI}
			}
			if options.RotateShortIDs {
				rotateReality(n.settings, reality)
			}
			if options.RotatePQ {
				seed, verify, err := generatedPair(ctx, "mldsa65", "", "seed", "verify", pqPattern)
				if err != nil {
					return err
				}
				reality["mldsa65Seed"], n.settings["N_PQV"] = seed, verify
			}
		}
		if options.RotateXHTTP {
			options.Path, options.Padding = randomPath(), randomPadding()
		}
		if options.Path != "" || options.Padding != "" {
			if xhttp == nil {
				return fmt.Errorf("these changes require an XHTTP node")
			}
			if err := checkXHTTP(options.Path, options.Padding); err != nil {
				return err
			}
			if options.Path != "" {
				n.settings["N_PATH"], xhttp["path"] = options.Path, options.Path
			}
			if options.Padding != "" {
				extra, _ := xhttp["extra"].(map[string]any)
				if extra == nil {
					extra = make(map[string]any)
					xhttp["extra"] = extra
				}
				n.settings["N_XPAD"], extra["xPaddingBytes"] = options.Padding, options.Padding
			}
		}
		if options.Port != 0 {
			if !validPort(options.Port) {
				return fmt.Errorf("invalid Xray listen port")
			}
			previous := listeners([]node{n}, nil)
			n.settings["N_PORT"], inbound["port"] = strconv.Itoa(options.Port), options.Port
			if err := checkListeners(ctx, listeners([]node{n}, nil), previous, nil); err != nil {
				return err
			}
		}
		if options.Fingerprint != "" {
			if !validFingerprint(options.Fingerprint) {
				return fmt.Errorf("invalid uTLS fingerprint")
			}
			n.settings["N_FP"] = options.Fingerprint
		}
		if options.Name != "" {
			if strings.ContainsAny(options.Name, "\r\n\x00") {
				return fmt.Errorf("invalid Xray node name")
			}
			n.settings["N_NAME"] = options.Name
		}
		data, err := formatted(document)
		if err != nil {
			return err
		}
		return publishNode(ctx, ctl, n, gid, data, nil)
	})
}

func Links(tag, host string) ([]string, error) {
	nodes, err := loadNodes()
	if err != nil {
		return nil, err
	}
	if host == "" {
		values, err := state()
		if err != nil {
			return nil, err
		}
		host = values["XRAY_PUBLIC_HOST"]
	}
	var out []string
	for _, n := range nodes {
		if tag != "" && tag != n.tag {
			continue
		}
		link, err := nodeLink(n, host)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	if tag != "" && len(out) == 0 {
		return nil, fmt.Errorf("Xray node %s was not found", tag)
	}
	return out, nil
}

func nodeLink(n node, host string) (string, error) {
	v := n.settings
	kind, port := v["N_TYPE"], v["N_PORT"]
	if kind == "xhttp-cdn" {
		host, port = v["N_DOMAIN"], v["N_CPORT"]
	}
	if !config.IsSafeHost(host) || parsePort(port) == 0 {
		return "", fmt.Errorf("invalid link endpoint for Xray node %s", n.tag)
	}
	name := v["N_NAME"]
	if name == "" {
		name = n.tag
	}
	link := url.URL{Scheme: "vless", User: url.User(v["N_UUID"]), Host: net.JoinHostPort(strings.Trim(host, "[]"), port), Fragment: name}
	if kind == "ss2022" {
		link.Scheme = "ss"
		link.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(v["N_METHOD"] + ":" + v["N_PASS"])))
		return link.String(), nil
	}
	q := url.Values{}
	q.Set("encryption", v["N_ENC"])
	if q.Get("encryption") == "" {
		q.Set("encryption", "none")
	}
	if kind == "vision" {
		q.Set("type", "tcp")
		q.Set("flow", "xtls-rprx-vision")
		q.Set("headerType", "none")
	} else {
		q.Set("type", "xhttp")
		q.Set("path", v["N_PATH"])
		q.Set("mode", "auto")
		if v["N_XPAD"] != "" {
			extra, _ := json.Marshal(map[string]string{"xPaddingBytes": v["N_XPAD"]})
			q.Set("extra", string(extra))
		}
	}
	fp := v["N_FP"]
	if fp == "" {
		fp = "chrome"
	}
	switch kind {
	case "vision", "xhttp-reality":
		q.Set("security", "reality")
		q.Set("fp", fp)
		q.Set("sni", v["N_SNI"])
		q.Set("pbk", v["N_PBK"])
		q.Set("sid", v["N_SID"])
		q.Set("support-x25519mlkem768", "true")
		for param, key := range map[string]string{"spx": "N_SPX", "pqv": "N_PQV"} {
			if v[key] != "" {
				q.Set(param, v[key])
			}
		}
	case "xhttp-tls", "xhttp-cdn":
		q.Set("security", "tls")
		q.Set("sni", v["N_DOMAIN"])
		q.Set("host", v["N_DOMAIN"])
		q.Set("fp", fp)
		q.Set("alpn", "h2")
		if kind == "xhttp-cdn" {
			q.Set("mode", "packet-up")
		}
	case "venc":
		q.Set("security", "none")
	default:
		return "", fmt.Errorf("unknown Xray node type %s", kind)
	}
	link.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return link.String(), nil
}
