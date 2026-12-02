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

func NotificationStatus() (string, bool, error) {
	values, err := readSettingsFile(NotifyPath)
	return values["NOTIFY_TYPE"], values["NOTIFY_ENABLED"] == "1", err
}

func SaveNotification(ctx context.Context, provider, secret, chat string) error {
	var lease maintenanceLease
	if err := lease.take(ctx, 30*time.Second); err != nil {
		return err
	}
	defer lease.close()
	values, err := readSettingsFile(NotifyPath)
	if err != nil {
		return err
	}
	if provider == "toggle" {
		if values["NOTIFY_ENABLED"] == "1" {
			values["NOTIFY_ENABLED"] = "0"
		} else {
			values["NOTIFY_ENABLED"] = "1"
		}
		return writeSettingsFile(NotifyPath, values)
	}
	switch provider {
	case "telegram":
		if !telegramToken.MatchString(secret) || !telegramChat.MatchString(chat) {
			return fmt.Errorf("invalid Telegram token or chat ID")
		}
		values["NOTIFY_TG_TOKEN"], values["NOTIFY_TG_CHAT_ID"] = secret, chat
	case "bark", "webhook":
		u, err := url.Parse(secret)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			strings.ContainsAny(secret, "'\\\"\r\n\t ") {
			return fmt.Errorf("invalid %s notification endpoint", provider)
		}
		key := "NOTIFY_WEBHOOK_URL"
		if provider == "bark" {
			key = "NOTIFY_BARK_URL"
		}
		values[key] = secret
	default:
		return fmt.Errorf("unknown notification provider %q", provider)
	}
	values["NOTIFY_TYPE"], values["NOTIFY_ENABLED"] = provider, "1"
	return writeSettingsFile(NotifyPath, values)
}
