// release-proxy serves isolated HTTPS contract fixtures through CONNECT on loopback.
package main

import (
	"archive/tar"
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
	case "realm":
		fmt.Println("realm " + strings.TrimPrefix(realmTag, "v"))
		return
	case "cloudflared", "cloudflared-linux-amd64", "cloudflared-linux-arm64", "cloudflared-linux-arm":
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
			if prefix == "zhboner/realm" {
				entry.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
				if strings.HasSuffix(name, "-musl.tar.gz") {
					// Leave the advertised checksum intact while corrupting this variant.
					data = []byte("corrupt musl build")
				}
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
	if err := register("caddyserver/caddy", caddyTag, "", map[string][]byte{caddyName: caddy, "caddy_2.99.88_checksums.txt": caddySum}); err != nil {
		return err
	}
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
		case "api.github.com:443", "github.com:443":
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
		if request.Method != http.MethodGet {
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
			Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)),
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

func fixtureTLS() (*tls.Config, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Adam release fixtures"},
		DNSNames: []string{"api.github.com", "github.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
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
