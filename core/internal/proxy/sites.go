package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Site struct {
	ID     string            `json:"id"`
	Values map[string]string `json:"values"`
}

type DuplicateSiteError struct{ ID string }

func (e *DuplicateSiteError) Error() string {
	return fmt.Sprintf("Caddy site %s already uses the selected domain and port", e.ID)
}

func Sites() ([]Site, error) {
	return sitesIn(caddySites)
}

func sitesIn(dir string) ([]Site, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sites []Site
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".env")
		if !ok || !siteName.MatchString(id) || !entry.Type().IsRegular() {
			continue
		}
		values, err := config.ParseSafeEnvFile(filepath.Join(dir, entry.Name()), nil)
		if err != nil {
			return nil, err
		}
		sites = append(sites, Site{id, values})
	}
	return sites, nil
}

// SiteCounts counts the configured and enabled Caddy sites under root.
func SiteCounts(root string) (enabled, total int, err error) {
	sites, err := sitesIn(filepath.Join(root, caddySites))
	for _, site := range sites {
		if site.Values["SITE_ENABLED"] == "1" {
			enabled++
		}
	}
	return enabled, len(sites), err
}

func ChangeSite(ctx context.Context, control service.Controller, action, id string, changes map[string]string, confirm ports.ConfirmOccupied) (string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	if !executable(caddyBin) {
		return "", fmt.Errorf("Caddy is not installed")
	}
	sites, err := Sites()
	if err != nil {
		return "", err
	}
	find := func(id string) int { return slices.IndexFunc(sites, func(s Site) bool { return s.ID == id }) }
	if action == "add" {
		for i := 1; ; i++ {
			id = fmt.Sprintf("s%02d", i)
			if find(id) < 0 {
				break
			}
		}
	}
	if !siteName.MatchString(id) {
		return "", fmt.Errorf("invalid Caddy site ID")
	}
	var prior map[string]string
	if index := find(id); index >= 0 {
		prior = sites[index].Values
	}
	if action != "add" && prior == nil {
		return "", fmt.Errorf("Caddy site %s does not exist", id)
	}
	var settings map[string]string
	if action != "delete" {
		settings = map[string]string{"SITE_ID": id, "SITE_MODE": "https", "SITE_ENABLED": "1", "SITE_INSECURE": "0"}
		for key, value := range prior {
			settings[key] = value
		}
		for key, value := range changes {
			settings[key] = value
		}
		if action == "toggle" {
			if prior["SITE_ENABLED"] == "1" {
				settings["SITE_ENABLED"] = "0"
			} else {
				settings["SITE_ENABLED"] = "1"
			}
		}
		settings["SITE_DOMAIN"] = strings.ToLower(strings.TrimSpace(settings["SITE_DOMAIN"]))
		settings["SITE_UPSTREAM"] = strings.TrimSuffix(strings.TrimSpace(settings["SITE_UPSTREAM"]), "/")
		if !slices.Contains([]string{"", "http", "https", "remote"}, settings["SITE_MODE"]) {
			return "", fmt.Errorf("invalid Caddy site mode")
		}
		if settings["SITE_MODE"] == "http" && settings["SITE_PORT"] == "" {
			settings["SITE_PORT"] = "80"
		}
		if _, err := renderSite(id, settings); err != nil {
			return "", err
		}
		if err := checkSite(ctx, id, sites, settings, confirm); err != nil {
			return "", err
		}
	}
	for _, directory := range []string{caddyDir, caddySites} {
		if err := ensureDirectory(directory, 0o750); err != nil {
			return "", err
		}
	}
	path := filepath.Join(caddySites, id+".env")
	before, err := readManaged(path, 65536)
	if err != nil {
		return "", err
	}
	if settings == nil {
		err = replaceManaged(path, nil, 0)
	} else {
		err = config.WriteSafeEnvAtomic(path, settings, 0o750, 0o600)
	}
	if err != nil {
		return "", err
	}
	if err := repairCaddyLocked(ctx, control); err != nil {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		err = errors.Join(err, replaceManaged(path, before, 0o600), repairCaddyLocked(recovery, control))
		return "", err
	}
	return id, syncPorts(ctx)
}

func checkSite(ctx context.Context, id string, sites []Site, values map[string]string, confirm ports.ConfirmOccupied) error {
	type address struct {
		host string
		http bool
		port int
	}
	endpoint := func(v map[string]string) address {
		port, _ := strconv.Atoi(v["SITE_PORT"])
		if port == 0 {
			port = 80
		}
		return address{strings.ToLower(v["SITE_DOMAIN"]), v["SITE_MODE"] == "http", port}
	}
	target := endpoint(values)
	for _, site := range sites {
		if site.ID == id {
			continue
		}
		other := endpoint(site.Values)
		if other.host != target.host {
			continue
		}
		if target.http && other.http && target.port != other.port {
			continue
		}
		if target.http != other.http {
			http := target
			if other.http {
				http = other
			}
			if http.port != 80 && http.port != 443 {
				continue
			}
		}
		return &DuplicateSiteError{ID: site.ID}
	}
	if values["SITE_ENABLED"] != "1" {
		return nil
	}
	registry := ports.CollectListeners(ports.Discover(ctx, ""))
	numbers := []int{80, 443}
	if target.http {
		numbers = []int{target.port}
	}
	for _, number := range numbers {
		if slices.ContainsFunc(registry.Entries, func(e ports.Reservation) bool { return e.Service == "caddy" && e.Port == number && e.Proto == "tcp" }) {
			continue
		}
		owner, conflict := registry.CheckConflict(number, "tcp", "caddy")
		if conflict && confirm == nil {
			return fmt.Errorf("TCP port %d is owned by %s", number, owner)
		}
		busy, err := ports.ListeningOther(ctx, number, "tcp", "caddy")
		if err != nil {
			return err
		}
		if busy {
			if confirm == nil {
				return fmt.Errorf("TCP port %d is already listening", number)
			}
			if err := confirm.Check(number, "tcp"); err != nil {
				return err
			}
		} else if conflict {
			return fmt.Errorf("TCP port %d is owned by %s", number, owner)
		}
	}
	return nil
}

func SiteJSON(sites []Site) ([]byte, error) {
	if sites == nil {
		sites = []Site{}
	}
	return json.Marshal(sites)
}
