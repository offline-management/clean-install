//go:build windows

package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/cloud"
	"offline.management/diskimager/internal/inventory"
	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/windisk"
	"offline.management/diskimager/internal/winsys"
)

// factsScript reads which Windows this is and its region settings. The
// firmware's product key is only tested for, never output.
const factsScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$fw = $false
try { $fw = [bool](Get-CimInstance SoftwareLicensingService).OA3xOriginalProductKey } catch {}
$lang = ''
try { $lang = [Globalization.CultureInfo]::GetCultureInfo([int]$os.OSLanguage).Name } catch {}
$il = ''
try { $il = [string](Get-WinUserLanguageList)[0].InputMethodTips[0] } catch {}
$geo = 0
try { $geo = [int](Get-WinHomeLocation).GeoId } catch {}
Write-Output ('JSON ' + (ConvertTo-Json -Compress -InputObject @{
  ProductName = [string]$cv.ProductName; EditionID = [string]$cv.EditionID; DisplayVersion = [string]$cv.DisplayVersion
  Build = [int]$cv.CurrentBuild; Language = $lang; FirmwareKey = $fw
  Maker = [string]$cs.Manufacturer; Model = [string]$cs.Model; ComputerName = [string]$env:COMPUTERNAME
  TimeZone = [string](Get-TimeZone).Id; Locale = [string](Get-Culture).Name; InputLocale = $il; GeoID = $geo }))
`

// readFacts reads the PC: its Windows, system disk, Wi-Fi and drivers.
func readFacts(ctx context.Context) (*api.CIFacts, error) {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out, err := winsys.PowerShell(pctx, factsScript, nil)
	if err != nil {
		return nil, err
	}
	line := winsys.ReplyLine(out, "JSON ")
	if line == "" {
		return nil, fmt.Errorf("no reply reading the PC: %s", strings.TrimSpace(out))
	}
	var f api.CIFacts
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "JSON ")), &f); err != nil {
		return nil, fmt.Errorf("reading the PC: %w", err)
	}
	f.Arch = runtime.GOARCH
	if f.Build >= 22000 {
		f.ProductName = strings.Replace(f.ProductName, "Windows 10", "Windows 11", 1)
	}
	if d, err := systemDisk(); err != nil {
		f.Warnings = append(f.Warnings, "the system disk: "+err.Error())
	} else {
		f.Disk = *d
	}
	si := winsys.SMBIOSSystem()
	f.Machine = api.CIMachine{UUID: si.UUID, Serial: strings.TrimSpace(si.Serial)}
	w, profile, err := currentWifi(ctx)
	if err != nil {
		f.Warnings = append(f.Warnings, "Wi-Fi: "+err.Error())
	}
	f.Wifi = w
	wifi.Lock()
	wifi.profile = profile
	wifi.Unlock()
	for _, d := range stickDrivers() {
		f.Drivers = append(f.Drivers, d.label)
	}
	return &f, nil
}

// sendFacts is the agent's collection: read the PC and send it.
func sendFacts(ctx context.Context, c *cloud.Client, setTask func(string)) (string, error) {
	setTask("Looking at this PC")
	f, err := readFacts(ctx)
	if err != nil {
		return "", err
	}
	lastFacts.Lock()
	lastFacts.f = f
	lastFacts.Unlock()
	sent := *f
	sent.ISOs, sent.Checking = currentISOs()
	if err := c.CIFacts(ctx, sent); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s, %d drivers", f.ProductName, len(f.Drivers)), nil
}

// wifi is the Wi-Fi profile (with its password) of the network the PC is
// on: it stays on this PC, and goes only onto the stick.
var wifi struct {
	sync.Mutex
	profile string
}

func wifiProfile() string {
	wifi.Lock()
	defer wifi.Unlock()
	return wifi.profile
}

// systemDisk identifies the disk Windows runs from, and the space its
// volumes use (what a backup of it takes, at most).
func systemDisk() (*api.CIDisk, error) {
	w, err := windows.GetWindowsDirectory()
	if err != nil {
		return nil, err
	}
	v, err := windisk.VolumeGUIDPath(w)
	if err != nil {
		return nil, err
	}
	exts, err := windisk.VolumeDiskExtents(v)
	if err != nil {
		return nil, err
	}
	if len(exts) != 1 {
		return nil, fmt.Errorf("Windows' volume spans %d disks", len(exts))
	}
	d, _, err := windisk.Probe(exts[0].Disk)
	if err != nil {
		return nil, err
	}
	cd := &api.CIDisk{Model: d.Model, Serial: strings.TrimSpace(d.Serial), Size: d.Size, Bus: d.Bus}
	vols, _ := windisk.VolumesTouching(exts[0].Disk)
	for _, v := range vols {
		var free, total uint64
		if windows.GetDiskFreeSpaceEx(u16(v.GUIDPath), nil, &total, &free) == nil && total >= free {
			cd.Used += int64(total - free)
		}
	}
	return cd, nil
}

// currentWifi is the Wi-Fi network the PC is connected to, and its
// profile as Windows exports it (password included). Nil when the PC is
// not on Wi-Fi.
func currentWifi(ctx context.Context) (*api.CIWifi, string, error) {
	out, err := winsys.HiddenCmd(ctx, winsys.System32("netsh.exe"), "wlan", "show", "interfaces").Output()
	if err != nil {
		return nil, "", nil // no Wi-Fi service or adapter
	}
	ssid := connectedSSID(string(out))
	if ssid == "" {
		return nil, "", nil
	}
	dir, err := os.MkdirTemp(dataDir(), "wlan-")
	if err != nil {
		return &api.CIWifi{SSID: ssid}, "", err
	}
	defer os.RemoveAll(dir)
	if out, err := winsys.HiddenCmd(ctx, winsys.System32("netsh.exe"), "wlan", "export", "profile", "key=clear", "folder="+dir).CombinedOutput(); err != nil {
		return &api.CIWifi{SSID: ssid}, "", fmt.Errorf("exporting the profile: %v: %s", err, strings.TrimSpace(string(out)))
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.xml"))
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err == nil && profileSSID(b) == ssid {
			return &api.CIWifi{SSID: ssid, HasProfile: true}, string(b), nil
		}
	}
	return &api.CIWifi{SSID: ssid}, "", fmt.Errorf("no saved profile for %q", ssid)
}

// connectedSSID picks the SSID out of "netsh wlan show interfaces" (the
// "SSID" label is not translated; "BSSID" is a different line).
func connectedSSID(out string) string {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.TrimSpace(k) == "SSID" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// profileSSID is the network name in a WLAN profile.
func profileSSID(b []byte) string {
	var p struct {
		SSID []struct {
			Name string `xml:"name"`
		} `xml:"SSIDConfig>SSID"`
	}
	if xml.Unmarshal(b, &p) != nil || len(p.SSID) == 0 {
		return ""
	}
	return p.SSID[0].Name
}

type stickDriver struct {
	dir, name, label string // the driver store folder, oemN, "Class: Provider"
	inf              string // the INF's file name in dir
}

// stickDrivers are the PC's third-party driver packages the stick carries:
// all but printers'.
func stickDrivers() []stickDriver {
	winDir, _ := windows.GetSystemWindowsDirectory()
	infs, _ := filepath.Glob(filepath.Join(winDir, "INF", "oem*.inf"))
	var res []stickDriver
	for _, inf := range infs {
		pub := filepath.Base(inf)
		store, err := winsys.DriverStoreINF(pub)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(store)
		if err != nil {
			continue
		}
		info := inventory.ParseINF(b)
		c := strings.ToLower(info.Class)
		if c == "printer" || c == "printqueue" {
			continue
		}
		label := strings.TrimSpace(info.Class + ": " + info.Provider)
		res = append(res, stickDriver{dir: filepath.Dir(store), name: strings.TrimSuffix(strings.ToLower(pub), ".inf"), label: label, inf: filepath.Base(store)})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].label < res[j].label })
	return res
}
