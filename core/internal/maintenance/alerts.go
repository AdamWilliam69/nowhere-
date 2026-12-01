package maintenance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
)

type Alert struct {
	Title string
	Body  string
}

// CertificateAlerts inspects the three managed certificate families.
func CertificateAlerts(root string, now time.Time) []Alert {
	rows := cert.ManagedStatus(root, filepath.Join(root, "/etc/nowhere"), now)
	var alerts []Alert
	for _, row := range rows {
		if row.TLSMode != "2" {
			continue
		}
		label := row.Service + " " + row.Domain
		switch row.SyncState {
		case "runtime-missing":
			alerts = append(alerts, Alert{"Certificate Runtime Copy Missing", label + ": " + row.RuntimeCert})
		case "source-missing":
			alerts = append(alerts, Alert{"Certificate Missing Warning", label + ": " + row.SourceCert})
		case "drift":
			alerts = append(alerts, Alert{"Certificate Sync Drift", label + ": " + row.RuntimeCert})
		}
		if row.SyncState != "runtime-missing" && row.Fingerprint != "" && row.RuntimeDays < 14 {
			alerts = append(alerts, Alert{"Certificate Expiry Warning", fmt.Sprintf("%s runtime certificate expires in %d days", label, row.RuntimeDays)})
		}
		if row.SourceCert != "" && row.SourceCert != row.RuntimeCert {
			if days, err := cert.ExpiryDays(row.SourceCert, now); err != nil {
				if row.SyncState != "source-missing" {
					alerts = append(alerts, Alert{"Certificate Missing Warning", label + ": " + row.SourceCert})
				}
			} else if days < 14 {
				alerts = append(alerts, Alert{"Certificate Expiry Warning", fmt.Sprintf("%s source certificate expires in %d days", label, days)})
			}
		}
	}
	return alerts
}

func CheckCertificates(ctx context.Context, output io.Writer, root string) error {
	if root == "" {
		root = "/"
	}
	alerts := CertificateAlerts(root, time.Now())
	if root != "/" {
		for _, alert := range alerts {
			fmt.Fprintf(output, "[%s] %s\n", alert.Title, alert.Body)
		}
		return nil
	}
	notify, err := LoadNotifier(NotifyPath)
	if err != nil {
		return err
	}
	var result error
	for _, alert := range alerts {
		line := fmt.Sprintf("[%s] %s", alert.Title, alert.Body)
		fmt.Fprintln(output, line)
		result = errors.Join(result, AppendEvent(ctx, LogPath, line, time.Now()))
		if err := notify.Send(ctx, alert.Title, alert.Body, false); err != nil {
			result = errors.Join(result, AppendEvent(ctx, LogPath, err.Error(), time.Now()), err)
		}
	}
	return result
}
