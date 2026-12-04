package contract

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const containerCaseEnv = "ADAM_CONTRACT_CASE"

// The simulated update must be newer than the development build under test.
const contractTag = "nowhereV9.1"
const legacySource = "4a29e18b8fab8355dad232d9b49b0d86c408dd1d:nowhere-install.sh"
const legacyDigest = "af4c5720cb57fe7ec3913badb509ef34ffa9e429c17b760705788c2fbdaac896"

func TestContracts(t *testing.T) {
	images := strings.Fields(os.Getenv("ADAM_CONTRACT_IMAGES"))
	if len(images) == 0 {
		t.Skip("set ADAM_CONTRACT_IMAGES to run the Docker contracts")
	}
	assets := prepareAssets(t)
	for _, image := range images {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			for _, suite := range suites {
				t.Run(suite.name, func(t *testing.T) {
					for _, contract := range suite.cases {
						t.Run(contract.name, func(t *testing.T) {
							runInContainer(t, assets, image, contract.name)
						})
					}
				})
			}
		})
	}
}

func runInContainer(t *testing.T, assets, image, name string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "docker", "run", "--rm", "--network=none",
		"--mount", "type=bind,source="+assets+",target=/fixtures,readonly",
		"--env", containerCaseEnv+"="+name,
		image, "/fixtures/contract.test", "-test.v", "-test.run=^TestContainerCase$", "-test.timeout=5m")
	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	t.Log(strings.TrimSpace(string(data)))
}

func TestContainerCase(t *testing.T) {
	name := os.Getenv(containerCaseEnv)
	if name == "" {
		t.Skip("run by TestContracts")
	}
	if os.Geteuid() != 0 || !fileIs("/.dockerenv", "-e") {
		t.Fatal("contract fixtures require root in a disposable Docker container")
	}
	if lang, ok := strings.CutPrefix(name, "sandbox-install-"); ok {
		contractSandboxInstall(t, lang)
		return
	}
	for _, suite := range suites {
		for _, test := range suite.cases {
			if test.name == name {
				test.run(t, test.args)
				return
			}
		}
	}
	t.Fatalf("unknown contract fixture %q", name)
}

func prepareAssets(t *testing.T) string {
	t.Helper()
	f := newFixture(t)
	assets := t.TempDir()
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	staticEnv := []string{"CGO_ENABLED=0", "GOOS=linux"}
	runBuild(f, staticEnv, goBin, "test", "-buildvcs=false", "-c", "-trimpath",
		"-ldflags=-s -w", "-o", filepath.Join(assets, "contract.test"), ".")
	runBuild(f, staticEnv, goBin, "build", "-buildvcs=false", "-trimpath",
		"-ldflags=-s -w", "-o", filepath.Join(assets, "release-proxy"), "./testdata/releaseproxy")
	runBuild(f, staticEnv, goBin, "build", "-buildvcs=false", "-trimpath",
		"-ldflags=-s -w", "-o", filepath.Join(assets, "adam-core"), "../cmd/adam")
	runBuild(f, nil, goBin, "run", "-buildvcs=false", "../cmd/repotool", "stage", contractTag, filepath.Join(assets, "transition"))

	history := f.command("git", "show", legacySource)
	f.success(history)
	equal(f, digest(history.stdout), legacyDigest)
	f.write(filepath.Join(assets, "legacy-manager"), history.stdout)

	certs := filepath.Join(assets, "cert-fixture")
	f.mkdir(certs)
	makeCertificate(f, certs, 90)
	shortCert := filepath.Join(assets, "cert-fixture-expiring")
	f.mkdir(shortCert)
	makeCertificate(f, shortCert, 14)
	return assets
}

func runBuild(f *fixture, env []string, name string, args ...string) {
	f.t.Helper()
	cmd := exec.CommandContext(f.t.Context(), name, args...)
	cmd.Env = append(os.Environ(), env...)
	f.success(execute(cmd, true))
}

func makeCertificate(f *fixture, dir string, validDays int) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.check(err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "portal.example.test"},
		DNSNames:     []string{"portal.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	f.check(err)
	privateDER, err := x509.MarshalECPrivateKey(key)
	f.check(err)
	f.write(filepath.Join(dir, "fullchain.pem"), encodePEM("CERTIFICATE", der))
	f.write(filepath.Join(dir, "privkey.pem"), encodePEM("EC PRIVATE KEY", privateDER))
}

func encodePEM(kind string, der []byte) string {
	var b bytes.Buffer
	if err := pem.Encode(&b, &pem.Block{Type: kind, Bytes: der}); err != nil {
		panic(fmt.Errorf("encode fixture PEM: %w", err))
	}
	return b.String()
}
