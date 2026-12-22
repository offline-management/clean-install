//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"offline.management/diskimager/internal/dimg"
	"offline.management/diskimager/internal/release"
	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/usbstick"
	"offline.management/diskimager/internal/winsys"
)

// The copy of the PC's original Windows on the stick (when the person
// chooses it): DiskImager's backup of the system disk, made with
// "DiskImager.exe capture-file", on the stick's second, NTFS partition as
// ci-backup\windows.dimg. It is read back and checked before
// ci-backup\backup.json is written: the stick offers to put back only a
// copy that was checked. Nothing of it goes to the website.

// releaseKey verifies the DiskImager download (base64 Ed25519).
var releaseKey string

const (
	backupDir  = "ci-backup"
	backupFile = "windows.dimg"
	// minCapture is the first DiskImager with "capture-file"; an older one
	// shows a hidden usage box and never ends.
	minCapture = "0.16.0"
	// captureQuiet: DiskImager says what it is doing at least this often.
	captureQuiet = 15 * time.Minute
)

// backupInfo is ci-backup\backup.json: what the copy is, and the PC and
// disk it came from (it is put back only on that PC).
type backupInfo struct {
	File    string        `json:"file"`
	Size    int64         `json:"size"`
	SHA256  string        `json:"sha256"`
	Disk    api.CIDisk    `json:"disk"`
	Machine api.CIMachine `json:"machine"`
	Windows string        `json:"windows"`
	Made    time.Time     `json:"made"`
}

// fetchDiskImager downloads DiskImager.exe from the website, checked
// against its signed release manifest.
func fetchDiskImager(ctx context.Context) (string, error) {
	c := win.agent()
	if c == nil {
		return "", errors.New("not connected to the website yet")
	}
	if releaseKey == "" {
		return "", errors.New("this Clean Install can't make backups (no release key built in)")
	}
	key, err := release.ParsePublicKey(releaseKey)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if _, _, err := c.Download(ctx, "/api/v1/releases/"+runtime.GOARCH+"/latest", &buf); err != nil {
		return "", fmt.Errorf("finding DiskImager: %w", err)
	}
	var m release.Manifest
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		return "", err
	}
	if err := m.Verify(key); err != nil {
		return "", err
	}
	if m.Arch != runtime.GOARCH || !release.ValidVersion(m.Version) {
		return "", fmt.Errorf("the website's DiskImager (%s, %s) is not for this PC", m.Version, m.Arch)
	}
	if release.Newer(minCapture, m.Version) {
		return "", fmt.Errorf("the website's DiskImager (%s) can't copy Windows yet: write the stick without the copy, or try again later", m.Version)
	}
	exe := filepath.Join(dataDir(), "DiskImager.exe")
	if err := c.DownloadFile(ctx, "/api/v1/releases/"+runtime.GOARCH+"/"+m.Version+"/DiskImager.exe", exe, m.Size, m.SHA256); err != nil {
		return "", fmt.Errorf("downloading DiskImager: %w", err)
	}
	return exe, nil
}

// writeBackup copies the PC's Windows to root (the stick's NTFS volume),
// checks the copy, and records it. It returns the copy's size.
func writeBackup(ctx context.Context, root string, f *api.CIFacts) (int64, error) {
	setStick(func(s *api.USBWrite) { s.State, s.Done, s.Total, s.Rate, s.Step = "backup", 0, 0, 0, "Starting" })
	exe, err := fetchDiskImager(ctx)
	if err != nil {
		return 0, err
	}
	defer os.Remove(exe)
	dir := filepath.Join(root, backupDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	img := filepath.Join(dir, backupFile)
	cctx, stop := context.WithCancel(ctx)
	defer stop()
	quiet := time.AfterFunc(captureQuiet, stop) // reset by every line it prints
	defer quiet.Stop()
	cmd := winsys.HiddenCmd(cctx, exe, "capture-file", img)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	// If Clean Install is closed or killed, DiskImager must not run on alone.
	if err := winsys.KillWithMe(cmd.Process.Pid); err != nil {
		guiLog.Printf("stick: DiskImager may outlive Clean Install: %v", err)
	}
	stick.Lock()
	stick.samples = nil
	stick.Unlock()
	var last, fail string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		quiet.Reset(captureQuiet)
		l := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(l, "PHASE "):
			step := strings.TrimPrefix(l, "PHASE ")
			setStick(func(s *api.USBWrite) { s.Step = step })
		case strings.HasPrefix(l, "PROGRESS "):
			var done, total int64
			if _, err := fmt.Sscan(strings.TrimPrefix(l, "PROGRESS "), &done, &total); err == nil && total > 0 {
				setStick(func(s *api.USBWrite) { s.Total = total })
				setProgress(done)
			}
		case strings.HasPrefix(l, "OK "):
			last = l
		case strings.HasPrefix(l, "ERROR "):
			fail = strings.TrimPrefix(l, "ERROR ")
		}
	}
	werr := cmd.Wait()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if cctx.Err() != nil {
		return 0, fmt.Errorf("the backup of this PC stopped: DiskImager said nothing for %d minutes", int(captureQuiet.Minutes()))
	}
	if fail != "" || werr != nil || last == "" {
		return 0, fmt.Errorf("the backup of this PC could not be made: %s", nonEmptyStr(fail, fmt.Sprint(werr)))
	}
	fields := strings.Fields(last)
	size, _ := strconv.ParseInt(fields[1], 10, 64)
	guiLog.Printf("stick: backup %s made", usbstick.Human(size))

	// Read it all back from the stick: what is put back later is this.
	setStick(func(s *api.USBWrite) { s.State, s.Done, s.Total, s.Rate, s.Step = "checking", 0, size, 0, "" })
	stick.Lock()
	stick.samples = nil
	stick.Unlock()
	if _, err := dimg.Verify(img, nil, func(done, _ int64) { setProgress(done) }); err != nil {
		return 0, fmt.Errorf("the backup on the stick is damaged (%v): try another stick", err)
	}
	info := backupInfo{File: backupFile, Size: size, SHA256: fields[2], Disk: f.Disk, Machine: f.Machine,
		Windows: strings.TrimSpace(f.ProductName + " " + f.DisplayVersion), Made: time.Now().UTC()}
	// "Open my old files" (this program) opens the copy on any Windows PC.
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if err := copyFile(ctx, self, filepath.Join(root, oldFilesExe), make([]byte, 1<<20), func(int64) {}); err != nil {
		return 0, fmt.Errorf("copying Open my old files: %w", err)
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	if err := writeFile(filepath.Join(dir, "backup.json"), b); err != nil {
		return 0, err
	}
	return size, nil
}

func nonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
