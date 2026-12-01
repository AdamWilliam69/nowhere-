package cert

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/siyep/nowhere-/core/internal/service"
)

// SyncNowhere synchronizes the current Portal pair. The live caller owns the maintenance lock.
func SyncNowhere(ctx context.Context, cfgDir string, control service.Controller) error {
	st, values, ok := NowhereStatus(cfgDir, time.Now())
	if !ok || st.TLSMode != "2" || st.SourceCert == "" || st.SourceCert == st.RuntimeCert {
		return nil
	}
	key := values["KEY_PEM_RUNTIME_VALUE"]
	dir := filepath.Dir(st.RuntimeCert)
	certDir := filepath.Join(cfgDir, "certs")
	if (dir != certDir && dir != filepath.Join(certDir, "active")) ||
		st.RuntimeCert != filepath.Join(dir, "fullchain.pem") || key != filepath.Join(dir, "privkey.pem") {
		return fmt.Errorf("invalid managed Nowhere certificate destinations")
	}
	sync := func() (bool, error) {
		return SyncCertCopy(st.SourceCert, values["KEY_PEM_VALUE"], st.RuntimeCert, key, "nowhere")
	}
	if control.Init == "none" {
		_, err := sync()
		return err
	}

	pending := filepath.Join(cfgDir, ".cert-restart-pending")
	marker, err := os.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	alreadyPending := os.IsExist(err)
	if err != nil && !alreadyPending {
		return err
	}
	if marker != nil {
		if err := marker.Close(); err != nil {
			return err
		}
	}
	changed, err := sync()
	if err != nil {
		if !alreadyPending {
			return errors.Join(err, os.Remove(pending))
		}
		return err
	}
	if changed || alreadyPending {
		if err := control.Control(ctx, "restart", "nowhere"); err != nil {
			return err
		}
	}
	return os.Remove(pending)
}
