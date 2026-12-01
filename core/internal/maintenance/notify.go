package maintenance

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
)

const NotifyPath = "/etc/adam/notify.env"

var (
	telegramToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)
	telegramChat  = regexp.MustCompile(`^-?[0-9]+$`)
)

type Notifier struct {
	values map[string]string
	client *http.Client
}

func LoadNotifier(path string) (Notifier, error) {
	values, err := config.ParseSafeEnvFile(path, nil)
	if os.IsNotExist(err) {
		return Notifier{}, nil
	}
	if err != nil {
		return Notifier{}, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return Notifier{values: values, client: client}, nil
}

// Send delivers a configured alert without including credential-bearing URLs in errors.
func (n Notifier) Send(ctx context.Context, title, body string, force bool) error {
	if !force && n.values["NOTIFY_ENABLED"] != "1" {
		return nil
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "vps"
	}
	host, _, _ = strings.Cut(host, ".")
	head := "[" + host + "] " + title
	text := head + "\n" + body
	var dest string
	var payload map[string]string
	kind := n.values["NOTIFY_TYPE"]
	switch kind {
	case "telegram":
		token, chat := n.values["NOTIFY_TG_TOKEN"], n.values["NOTIFY_TG_CHAT_ID"]
		if !telegramToken.MatchString(token) || !telegramChat.MatchString(chat) {
			return fmt.Errorf("invalid Telegram notification settings")
		}
		dest = "https://api.telegram.org/bot" + token + "/sendMessage"
		payload = map[string]string{"chat_id": chat, "text": text}
	case "bark":
		dest = strings.TrimSuffix(n.values["NOTIFY_BARK_URL"], "/")
		payload = map[string]string{"title": head, "body": body}
	case "webhook":
		dest = n.values["NOTIFY_WEBHOOK_URL"]
		payload = map[string]string{"host": host, "title": title, "body": body, "text": text}
	default:
		return fmt.Errorf("no notification provider configured")
	}
	u, err := url.Parse(dest)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(dest, "\\\"\r\n") {
		return fmt.Errorf("invalid %s notification endpoint", kind)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest, bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("invalid %s notification request", kind)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s notification request failed", kind)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s notification returned HTTP %d", kind, resp.StatusCode)
	}
	return nil
}
