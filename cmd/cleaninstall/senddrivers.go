//go:build windows

package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"offline.management/diskimager/internal/cloud"
	"offline.management/diskimager/internal/inventory"
	"offline.management/diskimager/internal/winsys"
)

// Sending a copy of the PC's drivers to the website: only when the person
// left that choice ticked on the PC's page (the stick plan says so, and
// the website refuses the upload otherwise), once per run, after a stick
// was written. Only the driver packages the stick carries (not printers'):
// no computer name, and no list of the PC's devices.

var sending struct {
	sync.Mutex
	wanted, running, done bool
	err                   string
}

// sendingState is what the window says about the upload ("" when there is
// nothing to say), and whether it is going on.
func sendingState() (string, bool) {
	sending.Lock()
	defer sending.Unlock()
	switch {
	case sending.running:
		return "Sending a copy of this PC's drivers, as you chose. Your stick is ready: you can use it now. Closing this window stops the sending.", true
	case sending.err != "":
		return "Your stick is ready. The copy of this PC's drivers was not sent: " + sending.err, false
	}
	return "", false
}

func sendDrivers(c *cloud.Client) {
	sending.Lock()
	if !sending.wanted || sending.running || sending.done {
		sending.Unlock()
		return
	}
	sending.running, sending.err = true, ""
	sending.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	err := uploadDrivers(ctx, c)
	sending.Lock()
	sending.running = false
	if err != nil {
		sending.err = err.Error()
		guiLog.Printf("drivers: not sent: %v", err)
	} else {
		sending.done = true
		guiLog.Printf("drivers: sent")
	}
	sending.Unlock()
}

// uploadDrivers zips the drivers as DiskImager's collection does
// (inventory.json and a folder per package) and uploads the zip.
func uploadDrivers(ctx context.Context, c *cloud.Client) error {
	zpath := filepath.Join(dataDir(), fmt.Sprintf("drivers-%d.zip", time.Now().UnixNano()))
	f, err := os.Create(zpath)
	if err != nil {
		return err
	}
	defer os.Remove(zpath)
	zw := zip.NewWriter(f)
	m := inventory.Manifest{OS: "Windows", Arch: runtime.GOARCH, ClientVersion: appVersion, CollectedAt: time.Now().UTC()}
	for _, d := range stickDrivers() {
		if ctx.Err() != nil {
			break
		}
		zdir := "drivers/" + d.name
		if err := winsys.ZipDir(zw, d.dir, zdir); err != nil {
			m.Warnings = append(m.Warnings, fmt.Sprintf("%s: %v", d.name, err))
			continue
		}
		m.Drivers = append(m.Drivers, inventory.Driver{PublishedName: d.name + ".inf", Dir: zdir, Inf: d.inf})
	}
	w, err := zw.Create(inventory.ManifestName)
	if err == nil {
		err = json.NewEncoder(w).Encode(m)
	}
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return err
	}
	if len(m.Drivers) == 0 {
		return nil
	}
	return c.UploadInventory(ctx, zpath)
}
