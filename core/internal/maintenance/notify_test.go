package maintenance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNotifierPayloadAndRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private-test-token" {
			http.Redirect(w, r, "/should-not-visit", http.StatusTemporaryRedirect)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if r.URL.Path != "/webhook" || body["title"] != "service down" || body["body"] != "check the unit" {
			t.Errorf("unexpected notification %s %v", r.URL.Path, body)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	n := Notifier{client: client, values: map[string]string{"NOTIFY_ENABLED": "1", "NOTIFY_TYPE": "webhook", "NOTIFY_WEBHOOK_URL": server.URL + "/webhook"}}
	if err := n.Send(context.Background(), "service down", "check the unit", false); err != nil {
		t.Fatal(err)
	}
	n.values["NOTIFY_WEBHOOK_URL"] = server.URL + "/private-test-token"
	err := n.Send(context.Background(), "test", "test", false)
	if err == nil || !strings.Contains(err.Error(), "307") || strings.Contains(err.Error(), "private-test-token") {
		t.Fatalf("invalid redirect error %v", err)
	}
}
