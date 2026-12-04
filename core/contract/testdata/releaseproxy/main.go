// release-proxy serves isolated HTTPS contract fixtures through CONNECT on loopback.
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const caddyTag = "v2.99.88"
const cloudflaredTag = "2026.88.1"
const realmTag = "v2.99.7"
const xrayTag = "v26.52.2"
const snellTag = "v6.0.0b2"
const nowhereTag = "v3.5.2"

type asset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest,omitempty"`
	Size   int    `json:"size,omitempty"`
}

func main() {
	log.SetFlags(0)
	switch filepath.Base(os.Args[0]) {
	case "caddy":
		if len(os.Args) < 2 {
			os.Exit(1)
		}
		switch os.Args[1] {
		case "version":
			fmt.Println(caddyTag)
		case "validate":
			return
		default:
			os.Exit(1)
		}
		return
	case "xray":
		if len(os.Args) < 2 {
			os.Exit(1)
		}
		switch os.Args[1] {
		case "version":
			fmt.Println("Xray " + strings.TrimPrefix(xrayTag, "v"))
		case "mldsa65":
			fmt.Println("Seed: " + strings.Repeat("x", 40))
			fmt.Println("Verify: " + strings.Repeat("y", 40))
		case "vlessenc":
			fmt.Println("Authentication: ML-KEM-768")
			fmt.Println(`"decryption": "mlkem768x25519plus.native.600s.secret"`)
			fmt.Println(`"encryption": "mlkem768x25519plus.native.0rtt.public"`)
			fmt.Println("Authentication: X25519")
			fmt.Println(`"decryption": "mlkem768x25519plus.native.600s.xsecret"`)
			fmt.Println(`"encryption": "mlkem768x25519plus.native.0rtt.xpublic"`)
		case "run":
			dir := os.Getenv("XRAY_LOCATION_ASSET")
			data, err := os.ReadFile(filepath.Join(dir, "geoip.dat"))
			if err != nil || string(data) != "new geo data" || os.Getenv("FAIL_XRAY_VALIDATE") == "1" {
				os.Exit(1)
			}
		default:
			os.Exit(1)
		}
		return
	case "nowhere", "nowhere.previous":
		if len(os.Args) < 2 {
			os.Exit(1)
		}
		switch os.Args[1] {
		case "--version":
			fmt.Println("nowhere " + strings.TrimPrefix(nowhereTag, "v"))
		case "fingerprint":
			fmt.Println("fingerprint:", strings.Repeat("a", 64))
		case "probe":
			if len(os.Args) != 4 || os.Getenv("NOW_HANDSHAKE_TIMEOUT") == "auto" {
				os.Exit(2)
			}
			fmt.Println(os.Args[2])
			if strings.Contains(os.Args[2], "@public.example.test/") {
				fmt.Println("TRANSPORT_FAILED")
				os.Exit(1)
			}
			fmt.Println("OK", os.Args[3])
		default:
			os.Exit(1)
		}
		return
	case "snell-server":
		fmt.Fprintln(os.Stderr, "Snell Server "+snellTag)
		os.Exit(1)
	case "realm":
		fmt.Println("realm " + strings.TrimPrefix(realmTag, "v"))
		return
	case "cloudflared", "cloudflared-linux-amd64", "cloudflared-linux-arm64", "cloudflared-linux-arm":
		if len(os.Args) > 1 && os.Args[1] == "--no-autoupdate" {
			fmt.Println(strings.Join(os.Args[1:], " "))
			return
		}
		fmt.Println("cloudflared version " + cloudflaredTag)
		return
	}
	if len(os.Args) != 2 {
		log.Fatal("usage: release-proxy <fixture-directory>")
	}
	if err := serve(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func serve(dir string) error {
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	payload, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	arch := runtime.GOARCH
	caddyArch := arch
	if arch == "arm" {
		caddyArch = "armv7"
	}
	caddyName := "caddy_2.99.88_linux_" + caddyArch + ".tar.gz"
	tunnelName := "cloudflared-linux-" + arch
	caddy, err := bundle("caddy", payload)
	if err != nil {
		return err
	}
	targets := map[string][]byte{}
	register := func(prefix, tag, notes string, files map[string][]byte) error {
		assets := make([]asset, 0, len(files))
		for name, data := range files {
			download := "/" + prefix + "/releases/download/" + tag + "/" + name
			entry := asset{Name: name, URL: "https://github.com" + download, Size: len(data)}
			if prefix == "zhboner/realm" || prefix == "XTLS/Xray-core" {
				entry.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
			}
			if prefix == "zhboner/realm" && strings.HasSuffix(name, "-musl.tar.gz") {
				// Leave the advertised checksum intact while corrupting this variant.
				data = []byte("corrupt musl build")
			}
			assets = append(assets, entry)
			targets["github.com"+download] = data
		}
		encoded, err := json.Marshal(map[string]any{"tag_name": tag, "body": notes, "assets": assets})
		if err != nil {
			return err
		}
		targets["api.github.com/repos/"+prefix+"/releases/latest"] = encoded
		return nil
	}
	caddySum := []byte(fmt.Sprintf("%x  %s\n", sha512.Sum512(caddy), caddyName))
	if err := register("caddyserver/caddy", caddyTag, "", map[string][]byte{caddyName: caddy}); err != nil {
		return err
	}
	// The standalone SHA-512 list is available even when absent from release metadata.
	targets["github.com/caddyserver/caddy/releases/download/"+caddyTag+"/caddy_2.99.88_checksums.txt"] = caddySum
	tunnelNotes := fmt.Sprintf("| %s | %x |", tunnelName, sha256.Sum256(payload))
	if err := register("cloudflare/cloudflared", cloudflaredTag, tunnelNotes, map[string][]byte{tunnelName: payload}); err != nil {
		return err
	}

	realmArch := "x86_64"
	if arch == "arm64" {
		realmArch = "aarch64"
	}
	realm, err := bundle("realm", payload)
	if err != nil {
		return err
	}
	realmPrefix := "realm-" + realmArch + "-unknown-linux-"
	if err := register("zhboner/realm", realmTag, "", map[string][]byte{
		realmPrefix + "musl.tar.gz": realm, realmPrefix + "gnu.tar.gz": realm,
	}); err != nil {
		return err
	}

	xrayName := map[string]string{
		"amd64": "Xray-linux-64.zip", "arm64": "Xray-linux-arm64-v8a.zip", "386": "Xray-linux-32.zip", "arm": "Xray-linux-arm32-v7a.zip",
	}[arch]
	xray, err := zipBundle(map[string][]byte{"xray": payload, "geoip.dat": []byte("new geo data")})
	if err != nil {
		return err
	}
	xrayChecksum := []byte(fmt.Sprintf("SHA2-256(%s)= %x\n", xrayName, sha256.Sum256(xray)))
	if err := register("XTLS/Xray-core", xrayTag, "", map[string][]byte{xrayName: xray, xrayName + ".dgst": xrayChecksum}); err != nil {
		return err
	}
	xrayPath := "api.github.com/repos/XTLS/Xray-core/releases"
	var release map[string]any
	if err := json.Unmarshal(targets[xrayPath+"/latest"], &release); err != nil {
		return err
	}
	release["prerelease"] = true
	all, err := json.Marshal([]map[string]any{
		{"tag_name": "v99.1.0", "draft": true},
		{"tag_name": "v26.51.7"},
		release,
	})
	if err != nil {
		return err
	}
	targets[xrayPath] = all
	targets[xrayPath+"/tags/"+xrayTag], err = json.Marshal(release)
	if err != nil {
		return err
	}
	delete(targets, xrayPath+"/latest")

	snellArch := map[string]string{"amd64": "amd64", "arm64": "aarch64", "386": "i386", "arm": "armv7l"}[arch]
	snell, err := zipBundle(map[string][]byte{"snell-server": payload})
	if err != nil {
		return err
	}
	targets["dl.nssurge.com/snell/snell-server-"+snellTag+"-linux-"+snellArch+".zip"] = snell
	targets["kb.nssurge.com/surge-knowledge-base/release-notes/snell.md"] = []byte(
		"https://dl.nssurge.com/snell/snell-server-v7.0.0-linux-" + snellArch + ".zip\n" +
			"https://dl.nssurge.com/snell/snell-server-" + snellTag + "-linux-" + snellArch + ".zip")

	nowhere, err := bundle("nowhere", payload)
	if err != nil {
		return err
	}
	nowherePrefix := "nowhere-" + realmArch + "-unknown-linux-"
	nowhereSums := fmt.Sprintf("%x  *./%sgnu.tar.gz\n%x  %smusl.tar.gz\n",
		sha256.Sum256(nowhere), nowherePrefix, sha256.Sum256(nowhere), nowherePrefix)
	if err := register("NodePassProject/Nowhere", nowhereTag, "", map[string][]byte{
		nowherePrefix + "gnu.tar.gz": nowhere, nowherePrefix + "musl.tar.gz": nowhere, "SHA256SUMS": []byte(nowhereSums),
	}); err != nil {
		return err
	}
	releasePath := "api.github.com/repos/NodePassProject/Nowhere/releases"
	targets[releasePath+"/tags/"+nowhereTag] = targets[releasePath+"/latest"]
	targets[releasePath] = append(append([]byte{'['}, targets[releasePath+"/latest"]...), ']')

	if source := os.Getenv("TEST_ADAM_CANDIDATE"); source != "" {
		data, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		name := "adam-core-linux-" + arch
		tag := "nowhereV9.1"
		digest := sha256.Sum256(data)
		if os.Getenv("TEST_BAD_ADAM_DIGEST") == "1" {
			digest[0] ^= 1
		}
		sum := []byte(fmt.Sprintf("%x  %s\n", digest, name))
		if err := register("siyep/nowhere-", tag, "", map[string][]byte{name: data, name + ".sha256": sum}); err != nil {
			return err
		}
		release := "api.github.com/repos/siyep/nowhere-/releases"
		targets[release+"/tags/"+tag] = targets[release+"/latest"]
	}

	const tcpfit = `#!/bin/sh
VERSION="fixture-1"
printf '%s\n' "$*"
`
	const tcpfitHost = "raw.githubusercontent.com/Kylin010/tcpfit/main/"
	targets[tcpfitHost+"tcpfit.sh"] = []byte(tcpfit)
	targets[tcpfitHost+"SHA256SUMS"] = []byte(fmt.Sprintf("%x  tcpfit.sh\n", sha256.Sum256([]byte(tcpfit))))

	tlsConfig, certPEM, err := fixtureTLS()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), certPEM, 0o600); err != nil {
		return err
	}
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listen.Close()
	if err := os.WriteFile(filepath.Join(dir, "address"), []byte(listen.Addr().String()), 0o600); err != nil {
		return err
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "api.github.com:443", "github.com:443", "kb.nssurge.com:443", "dl.nssurge.com:443", "raw.githubusercontent.com:443":
		default:
			http.Error(w, "unsupported fixture host", http.StatusBadGateway)
			return
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		hijack, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "cannot establish fixture connection", http.StatusBadGateway)
			return
		}
		conn, rw, err := hijack.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err := rw.Flush(); err != nil {
			return
		}
		secure := tls.Server(conn, tlsConfig)
		request, err := http.ReadRequest(bufio.NewReader(secure))
		if err != nil {
			return
		}
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			return
		}
		host, _, _ := strings.Cut(request.Host, ":")
		data, found := targets[host+request.URL.Path]
		status := http.StatusOK
		if !found {
			status = http.StatusNotFound
		}
		response := http.Response{
			StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Close: true,
			Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Request: request,
		}
		_ = response.Write(secure)
	})}
	return server.Serve(listen)
}

func bundle(name string, data []byte) ([]byte, error) {
	var output bytes.Buffer
	gz := gzip.NewWriter(&output)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(data); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func zipBundle(members map[string][]byte) ([]byte, error) {
	var output bytes.Buffer
	zw := zip.NewWriter(&output)
	for name, data := range members {
		entry, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := entry.Write(data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func fixtureTLS() (*tls.Config, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Adam release fixtures"},
		DNSNames: []string{"api.github.com", "github.com", "kb.nssurge.com", "dl.nssurge.com", "raw.githubusercontent.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
