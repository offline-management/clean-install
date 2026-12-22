package agent

import (
	"context"
	"errors"
	"time"

	api "offline.management/diskimager/internal/uploadapi"
)

const maxSuggestions = 20

// kickMissing asks the watcher to look for devices without drivers now.
func (a *Agent) kickMissing() {
	select {
	case a.missingKick <- struct{}{}:
	default:
	}
}

// missingWatcher reports devices without drivers and keeps the portal's
// suggestions for the tray.
func (a *Agent) missingWatcher(ctx context.Context) {
	t := time.NewTimer(10 * time.Second) // first look soon after start
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.missingKick:
			sleep(ctx, 5*time.Second) // let Windows finish setting up the device
		}
		next := a.cfg.MissingEvery
		if err := a.checkMissing(ctx); err != nil && ctx.Err() == nil {
			a.cfg.Logf("devices without drivers: %v", err)
			next = min(next, 5*time.Minute)
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(next)
	}
}

func (a *Agent) checkMissing(ctx context.Context) error {
	a.mu.Lock()
	registered, token := a.st.DeviceID != "", a.st.Token
	a.mu.Unlock()
	if !registered {
		return nil
	}
	if a.cfg.Scan != nil {
		devs, err := a.cfg.Scan(ctx)
		if err != nil {
			return err
		}
		resp, err := a.cfg.Client.WithDevice(token).ReportScan(ctx, devs)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.scan, a.scannedAt = resp, time.Now()
		a.mu.Unlock()
		a.cfg.Logf("scan: %d devices; %d missing drivers and %d updates offered", len(devs), resp.Missing, resp.Updates)
	}
	if a.cfg.FindMissing == nil {
		return nil
	}
	devs, err := a.cfg.FindMissing(ctx)
	if err != nil {
		return err
	}
	sug, err := a.cfg.Client.WithDevice(token).ReportMissing(ctx, devs)
	if err != nil {
		return err
	}
	if len(sug) > maxSuggestions {
		sug = sug[:maxSuggestions]
	}
	a.mu.Lock()
	before := len(a.suggestions)
	a.suggestions = sug
	a.mu.Unlock()
	if len(sug) != before {
		a.cfg.Logf("devices without drivers: %d found, %d with an approved driver", len(devs), len(sug))
	}
	return nil
}

// ErrNotSuggested is returned for a driver the portal did not offer.
var ErrNotSuggested = errors.New("that driver is not offered for this PC (any more)")

// RequestDriver asks the portal to install a suggested driver, at the
// request of user at the PC.
func (a *Agent) RequestDriver(ctx context.Context, instanceID, packageID, user string) error {
	a.mu.Lock()
	idx := -1
	for i, s := range a.suggestions {
		if s.InstanceID == instanceID && s.PackageID == packageID {
			idx = i
		}
	}
	token := a.st.Token
	a.mu.Unlock()
	if idx < 0 {
		return ErrNotSuggested
	}
	if err := a.cfg.Client.WithDevice(token).RequestInstall(ctx, api.InstallRequest{InstanceID: instanceID, PackageID: packageID, User: user}); err != nil {
		return err
	}
	a.mu.Lock()
	for i := range a.suggestions {
		if a.suggestions[i].PackageID == packageID {
			a.suggestions[i].Pending = true
		}
	}
	a.mu.Unlock()
	a.cfg.Logf("driver %s requested by %s for %s", packageID, user, instanceID)
	a.wake() // fetch the new assignment now
	return nil
}
