package netdl

import (
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

var githubTokenFormat = regexp.MustCompile(`^[A-Za-z0-9_.-]{10,256}$`)

func ValidGitHubToken(token string) bool {
	return githubTokenFormat.MatchString(token)
}

func configuredGitHubToken() string {
	if token := os.Getenv("GITHUB_TOKEN"); ValidGitHubToken(token) {
		return token
	}
	values, err := config.ParseSafeEnvFile(config.MaintenancePath, nil)
	if err == nil && ValidGitHubToken(values["GITHUB_TOKEN"]) {
		return values["GITHUB_TOKEN"]
	}
	return ""
}

func gitHubAPI(u *url.URL) bool {
	return strings.EqualFold(u.Hostname(), "api.github.com") && (u.Port() == "" || u.Port() == "443")
}
