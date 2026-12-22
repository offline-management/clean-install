//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/winsys"
)

// Windows comes from Microsoft: the person downloads the ISO from its
// site, and Clean Install watches the Downloads folders for it. Each ISO
// is hashed (the portal accepts only Microsoft's downloads, by SHA-256)
// and its install image read (which editions it holds) once; the results
// are kept in isos.json, by path, size and time, so running again doesn't
// read 7 GB again.

const (
	minISOSize = 2 << 30
	// isoSettle is how long an ISO must be left alone before it is read:
	// one being copied in is still changing.
	isoSettle = 20 * time.Second
)

type isoEntry struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
	ISO     api.CIISO `json:"iso"`
}

var isos struct {
	sync.Mutex
	loaded   bool
	byPath   map[string]*isoEntry
	checking string
}

func isoCachePath() string { return filepath.Join(dataDir(), "isos.json") }

func loadISOCacheLocked() {
	if isos.loaded {
		return
	}
	isos.loaded = true
	isos.byPath = map[string]*isoEntry{}
	b, err := os.ReadFile(isoCachePath())
	if err != nil {
		return
	}
	var list []*isoEntry
	if json.Unmarshal(b, &list) == nil {
		for _, e := range list {
			isos.byPath[strings.ToLower(e.Path)] = e
		}
	}
}

func saveISOCacheLocked() {
	list := make([]*isoEntry, 0, len(isos.byPath))
	for _, e := range isos.byPath {
		list = append(list, e)
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	if err := os.WriteFile(isoCachePath(), b, 0o600); err != nil {
		guiLog.Printf("isos: saving: %v", err)
	}
}

// downloadDirs are the folders searched: this user's Downloads folder
// (wherever it is), and every user's (the administrator who approved
// Clean Install may not be the person using the PC).
func downloadDirs() []string {
	var dirs []string
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err == nil {
		dirs = append(dirs, p)
	}
	sd := os.Getenv("SystemDrive")
	if sd == "" {
		sd = "C:"
	}
	all, _ := filepath.Glob(filepath.Join(sd+`\`, "Users", "*", "Downloads"))
	dirs = append(dirs, all...)
	seen := map[string]bool{}
	var res []string
	for _, d := range dirs {
		if k := strings.ToLower(filepath.Clean(d)); !seen[k] {
			seen[k] = true
			res = append(res, d)
		}
	}
	return res
}

type isoFile struct {
	path string
	size int64
	mod  time.Time
}

// findISOFiles lists the ISOs in the Downloads folders large enough to
// be Windows. Browsers give a download its .iso name only once complete.
func findISOFiles() []isoFile {
	var res []isoFile
	for _, d := range downloadDirs() {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !strings.EqualFold(filepath.Ext(e.Name()), ".iso") || !e.Type().IsRegular() {
				continue
			}
			st, err := e.Info()
			if err != nil || st.Size() < minISOSize {
				continue
			}
			res = append(res, isoFile{filepath.Join(d, e.Name()), st.Size(), st.ModTime()})
		}
	}
	return res
}

// currentISOs are the ISOs read so far, and the one being read now.
func currentISOs() ([]api.CIISO, string) {
	isos.Lock()
	defer isos.Unlock()
	loadISOCacheLocked()
	var res []api.CIISO
	for _, e := range isos.byPath {
		if st, err := os.Stat(e.Path); err == nil && st.Size() == e.Size && st.ModTime().Equal(e.ModTime) {
			res = append(res, e.ISO)
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, isos.checking
}

// isoPath is the file of the ISO with this SHA-256, if it hasn't changed
// since it was read.
func isoPath(sha string) (string, error) {
	isos.Lock()
	defer isos.Unlock()
	loadISOCacheLocked()
	for _, e := range isos.byPath {
		if !strings.EqualFold(e.ISO.SHA256, sha) {
			continue
		}
		if st, err := os.Stat(e.Path); err == nil && st.Size() == e.Size && st.ModTime().Equal(e.ModTime) {
			return e.Path, nil
		}
	}
	return "", errors.New("the Windows download is not on this PC any more, or it changed: Clean Install checks it again")
}

// checkISOs reads the ISOs not read yet, telling changed (to report
// what it's reading too). It reports whether the list changed.
func checkISOs(ctx context.Context, changed func()) bool {
	files := findISOFiles()
	isos.Lock()
	loadISOCacheLocked()
	dirty := false
	present := map[string]bool{}
	var todo []isoFile
	for _, f := range files {
		k := strings.ToLower(f.path)
		present[k] = true
		if e := isos.byPath[k]; e != nil && e.Size == f.size && e.ModTime.Equal(f.mod) {
			continue
		}
		if time.Since(f.mod) < isoSettle {
			continue
		}
		todo = append(todo, f)
	}
	for k := range isos.byPath {
		if !present[k] {
			delete(isos.byPath, k)
			dirty = true
		}
	}
	if dirty {
		saveISOCacheLocked()
	}
	isos.Unlock()

	for _, f := range todo {
		name := filepath.Base(f.path)
		isos.Lock()
		isos.checking = name
		isos.Unlock()
		changed()
		guiLog.Printf("isos: reading %s (%s)", f.path, gbs(f.size))
		start := time.Now()
		iso := readISO(ctx, f.path)
		isos.Lock()
		isos.checking = ""
		if ctx.Err() == nil {
			isos.byPath[strings.ToLower(f.path)] = &isoEntry{Path: f.path, Size: f.size, ModTime: f.mod, ISO: iso}
			saveISOCacheLocked()
		}
		isos.Unlock()
		guiLog.Printf("isos: %s: sha256 %s, %d editions, %s %s %s, in %s %s", name, iso.SHA256, len(iso.Editions), iso.Language, iso.Arch, iso.Build,
			time.Since(start).Round(time.Second), iso.Error)
		dirty = true
	}
	return dirty
}

// readISO hashes an ISO and reads its install image.
func readISO(ctx context.Context, path string) api.CIISO {
	iso := api.CIISO{Name: filepath.Base(path)}
	f, err := os.Open(path)
	if err != nil {
		iso.Error = err.Error()
		return iso
	}
	st, _ := f.Stat()
	iso.Size = st.Size()
	h := sha256.New()
	_, err = io.Copy(h, &ctxReader{ctx: ctx, r: f})
	f.Close()
	if err != nil {
		iso.Error = "reading it: " + err.Error()
		return iso
	}
	iso.SHA256 = hex.EncodeToString(h.Sum(nil))
	if err := inspectISO(ctx, path, &iso); err != nil {
		iso.Error = err.Error()
	}
	return iso
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// mountISOScript mounts the ISO (unless it is already open in Explorer)
// and outputs its drive letter.
const mountISOScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$p = $env:CI_ISO
$img = Get-DiskImage -ImagePath $p
$mounted = $false
if (-not $img.Attached) {
  $img = Mount-DiskImage -ImagePath $p -StorageType ISO -Access ReadOnly -PassThru
  $mounted = $true
}
$letter = ''
for ($i = 0; $i -lt 20 -and -not $letter; $i++) {
  $letter = [string](Get-DiskImage -ImagePath $p | Get-Volume).DriveLetter
  if (-not $letter) { Start-Sleep -Milliseconds 500 }
}
Write-Output ('JSON ' + (ConvertTo-Json -Compress -InputObject @{ Letter = $letter; Mounted = $mounted }))
`

const dismountISOScript = `$ErrorActionPreference = 'Stop'
Dismount-DiskImage -ImagePath $env:CI_ISO | Out-Null
`

// mountISO opens the ISO as a drive, returning its root and a function
// that closes it again (unless it was open already).
func mountISO(ctx context.Context, path string) (string, func(), error) {
	env := []string{"CI_ISO=" + path}
	out, err := winsys.PowerShell(ctx, mountISOScript, env)
	if err != nil {
		return "", nil, fmt.Errorf("opening the ISO: %v", err)
	}
	var r struct {
		Letter  string
		Mounted bool
	}
	line := winsys.ReplyLine(out, "JSON ")
	if line == "" || json.Unmarshal([]byte(strings.TrimPrefix(line, "JSON ")), &r) != nil {
		return "", nil, fmt.Errorf("opening the ISO: %s", tail(out))
	}
	unmount := func() {
		if r.Mounted {
			c, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if _, err := winsys.PowerShell(c, dismountISOScript, env); err != nil {
				guiLog.Printf("isos: closing %s: %v", path, err)
			}
		}
	}
	if r.Letter == "" {
		unmount()
		return "", nil, errors.New("the opened ISO got no drive letter")
	}
	return r.Letter + `:\`, unmount, nil
}

// imageScript lists the editions of the install image $env:CI_WIM.
const imageScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$w = $env:CI_WIM
$eds = @()
foreach ($i in Get-WindowsImage -ImagePath $w) {
  $d = Get-WindowsImage -ImagePath $w -Index $i.ImageIndex
  $eds += @{ Index = [int]$i.ImageIndex; EditionID = [string]$d.EditionId; Name = [string]$i.ImageName
    Language = [string]($d.Languages | Select-Object -First 1); Arch = [int]$d.Architecture; Version = [string]$d.Version }
}
Write-Output ('JSON ' + (ConvertTo-Json -Compress -Depth 4 -InputObject @{ Editions = $eds }))
`

// installImage is the install image on a Windows ISO's drive.
func installImage(root string) (string, error) {
	for _, n := range []string{"install.wim", "install.esd"} {
		p := filepath.Join(root, "sources", n)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("it has no sources\\install.wim or install.esd: it isn't a Windows installation ISO")
}

// inspectISO reads the editions, language, architecture and build of the
// ISO's install image.
func inspectISO(ctx context.Context, path string, iso *api.CIISO) error {
	root, unmount, err := mountISO(ctx, path)
	if err != nil {
		return err
	}
	defer unmount()
	wim, err := installImage(root)
	if err != nil {
		return err
	}
	out, err := winsys.PowerShell(ctx, imageScript, []string{"CI_WIM=" + wim})
	if err != nil {
		return fmt.Errorf("reading its editions: %v", err)
	}
	line := winsys.ReplyLine(out, "JSON ")
	var r struct {
		Editions []struct {
			Index                              int
			EditionID, Name, Language, Version string
			Arch                               int
		}
	}
	if line == "" || json.Unmarshal([]byte(strings.TrimPrefix(line, "JSON ")), &r) != nil {
		return fmt.Errorf("reading its editions: %s", tail(out))
	}
	for i, e := range r.Editions {
		iso.Editions = append(iso.Editions, api.CIEdition{Index: e.Index, EditionID: e.EditionID, Name: e.Name})
		if i == 0 {
			iso.Language = strings.TrimSpace(strings.TrimSuffix(e.Language, "(Default)"))
			iso.Arch = map[int]string{0: "x86", 9: "amd64", 12: "arm64"}[e.Arch]
			iso.Build = strings.TrimPrefix(e.Version, "10.0.")
		}
	}
	if len(iso.Editions) == 0 {
		return errors.New("its install image has no editions")
	}
	return nil
}

func gbs(n int64) string { return fmt.Sprintf("%.1f GB", float64(n)/1e9) }

// lastFacts is the PC as last read, sent again with the ISOs when they
// change.
var lastFacts struct {
	sync.Mutex
	f *api.CIFacts
}

// watchISOs looks for Windows downloads every few seconds while Clean
// Install runs, and tells the page what it finds.
func watchISOs(ctx context.Context) {
	report := func() {
		lastFacts.Lock()
		var f api.CIFacts
		ok := lastFacts.f != nil
		if ok {
			f = *lastFacts.f
		}
		lastFacts.Unlock()
		c := win.agent()
		if !ok || c == nil {
			return
		}
		f.ISOs, f.Checking = currentISOs()
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := c.CIFacts(rctx, f); err != nil {
			guiLog.Printf("isos: reporting: %v", err)
		}
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		if checkISOs(ctx, report) {
			report()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
