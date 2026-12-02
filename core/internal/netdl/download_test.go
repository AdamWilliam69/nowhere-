package netdl

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifiedDownload(t *testing.T) {
	const payload = "asset contents"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://"+r.Host+"/asset", http.StatusFound)
			return
		}
		io.WriteString(w, payload)
	}))
	defer server.Close()
	client := New()
	client.http.Transport = server.Client().Transport

	dst := filepath.Join(t.TempDir(), "asset")
	if err := os.WriteFile(dst, []byte("old contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(payload)))
	for _, check := range []struct {
		path, sha string
		max       int64
	}{
		{"/redirect", sum, 128},
		{"/asset", sum, 1},
		{"/asset", strings.Repeat("0", 64), 128},
	} {
		err := client.Download(context.Background(), server.URL+check.path, dst, check.sha, check.max)
		if err == nil {
			t.Fatalf("expected download rejection for %+v", check)
		}
		if data, err := os.ReadFile(dst); err != nil || string(data) != "old contents" {
			t.Fatalf("failed download changed destination: %q, %v", data, err)
		}
	}

	if err := client.Download(context.Background(), server.URL+"/asset", dst, sum, int64(len(payload))); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != payload {
		t.Fatalf("download = %q, %v", got, err)
	}
	tests, err := os.ReadDir(filepath.Dir(dst))
	if err != nil || len(tests) != 1 {
		t.Fatalf("download left temp files: %v, %v", tests, err)
	}
}

func TestVerifyELF(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyELF(path); err != nil {
		t.Fatal(err)
	}
	notBinary := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notBinary, []byte("not a binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyELF(notBinary); err == nil {
		t.Fatal("accepted a non-ELF file")
	}
}

func TestGitHubAuthorizationStaysOnInitialAPIRequest(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "example_test_token")
	client := New()
	var calls []string
	client.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls = append(calls, req.URL.Host+" "+req.Header.Get("Authorization"))
		resp := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}
		if req.URL.Host == "api.github.com" {
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "https://assets.api.github.com/file")
		}
		return resp, nil
	})
	for _, address := range []string{"https://api.github.com/repos/example/repo", "https://github.com/example/repo", "https://api.github.com:8443/"} {
		if _, err := client.Read(context.Background(), address, 20); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"api.github.com Bearer example_test_token", "assets.api.github.com ", "github.com ", "api.github.com:8443 "}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("received wrong authorization scopes across %d calls", len(calls))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
