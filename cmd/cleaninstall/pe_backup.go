//go:build windows

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"offline.management/diskimager/internal/dimg"
	"offline.management/diskimager/internal/gpt"
	"offline.management/diskimager/internal/restore"
	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/usbstick"
	"offline.management/diskimager/internal/windisk"
	"offline.management/diskimager/internal/winsys"
)

// Windows PE commands for the stick's install script (internal/unattend
// install.cmd): the PC lock, a replacement disk, and putting the copy of
// the original Windows back.

// readTarget reads the stick's ci\target.json.
func readTarget(path string) (api.CITarget, error) {
	var t api.CITarget
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &t)
	}
	return t, err
}

// errOtherPC: the stick was made for another PC; nothing may be done.
var errOtherPC = errors.New("this stick was made for another computer: make a stick for this one on its own page")

// samePC checks the PC is the one the stick was made for, by its
// firmware identity (a stick made before it was recorded is not checked).
func samePC(want api.CIMachine) error {
	if want.UUID == "" && want.Serial == "" {
		return nil
	}
	si := winsys.SMBIOSSystem()
	if !strings.EqualFold(strings.TrimSpace(si.UUID), strings.TrimSpace(want.UUID)) ||
		!strings.EqualFold(strings.TrimSpace(si.Serial), strings.TrimSpace(want.Serial)) {
		return errOtherPC
	}
	return nil
}

func probeDisks() []usbstick.Disk {
	var disks []usbstick.Disk
	for n := 0; n < 64; n++ {
		if d, _, err := windisk.Probe(n); err == nil {
			disks = append(disks, *d)
		}
	}
	return disks
}

// peNewDisk runs when this PC's disk was not found, after the person (on
// support's word) typed the hidden word on the stop screen: on the PC the
// stick was made for, it lets them choose the PC's new disk, records it on
// the stick as the one to use, and writes "set DISK=<n>" to outPath.
func peNewDisk(targetPath, outPath, word string) int {
	if !newDiskWord(word) {
		return 1 // anything else typed on the stop screen: turn off
	}
	t, err := readTarget(targetPath)
	if err == nil {
		err = samePC(t.Machine)
	}
	if err != nil {
		fmt.Println("\n  " + err.Error())
		return 1
	}
	var inner []usbstick.Disk
	for _, d := range probeDisks() {
		if d.Bus != "USB" {
			inner = append(inner, d)
		}
	}
	if len(inner) == 0 {
		fmt.Println("\n  No disk is in this PC (apart from USB disks).")
		return 1
	}
	fmt.Println("\n  REPLACEMENT DISK")
	fmt.Println("  The stick was made for a disk with serial number " + normSerial(t.Serial) + ".")
	fmt.Println("  The disks in this PC now:")
	fmt.Println()
	for _, d := range inner {
		fmt.Printf("    %d   %s, %s, serial %s\n", d.Number, d.Model, usbstick.Human(d.Size), nonEmptyStr(normSerial(d.Serial), "(none)"))
	}
	in := bufio.NewReader(os.Stdin)
	fmt.Print("\n  Type the number of the new disk, then press Enter: ")
	line, _ := in.ReadString('\n')
	n, err := strconv.Atoi(strings.TrimSpace(line))
	var pick *usbstick.Disk
	for i := range inner {
		if err == nil && inner[i].Number == n {
			pick = &inner[i]
		}
	}
	if pick == nil {
		fmt.Println("  That is not one of the disks. Nothing was changed.")
		return 1
	}
	fmt.Printf("\n  Everything on disk %d (%s, %s) will be erased.\n", pick.Number, pick.Model, usbstick.Human(pick.Size))
	fmt.Print("  Type ERASE and press Enter to use it: ")
	line, _ = in.ReadString('\n')
	if strings.TrimSpace(line) != "ERASE" {
		fmt.Println("  Nothing was changed.")
		return 1
	}
	if s := normSerial(t.Serial); s != "" {
		t.Replaced = append(t.Replaced, s)
	}
	t.Model, t.Serial, t.Size, t.Bus = pick.Model, strings.TrimSpace(pick.Serial), pick.Size, pick.Bus
	b, _ := json.Marshal(t)
	if err := os.WriteFile(targetPath, b, 0o644); err != nil {
		fmt.Println("  The stick could not be updated: " + err.Error())
		return 1
	}
	if err := os.WriteFile(outPath, []byte(fmt.Sprintf("set DISK=%d\r\nset NEWDISK=%s\r\n", pick.Number, batchSafe(normSerial(pick.Serial)))), 0o644); err != nil {
		return 1
	}
	return 0
}

// newDiskWordSHA256 is the SHA-256 of the hidden word (lower case) that
// support gives a person whose PC has a new disk; only its hash is on the
// stick.
const newDiskWordSHA256 = "5338de65873f4f6262b7d172c1392b8108823eced28d4d651f02d7767f47d8d5"

func newDiskWord(s string) bool {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(s))))
	return hex.EncodeToString(h[:]) == newDiskWordSHA256
}

// batchSafe drops characters that cmd's set treats specially.
func batchSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("&|<>^%!()\"\r\n", r) {
			return ' '
		}
		return r
	}, s)
}

// findBackup finds the stick's checked copy of the original Windows
// (ci-backup\backup.json on any drive).
func findBackup() (string, *backupInfo) {
	for c := 'C'; c <= 'Z'; c++ {
		p := string(c) + `:\` + backupDir + `\backup.json`
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var info backupInfo
		if json.Unmarshal(b, &info) == nil && info.File != "" {
			return p, &info
		}
	}
	return "", nil
}

// peHasBackup writes "set BACKUP=<backup.json>" and its date and Windows
// to outPath when the stick holds a copy this PC may put back.
func peHasBackup(targetPath, outPath string) int {
	res := ""
	if p, info := findBackup(); info != nil {
		if t, err := readTarget(targetPath); err == nil && samePC(t.Machine) == nil && samePC(info.Machine) == nil {
			res = fmt.Sprintf("set BACKUP=%s\r\nset BACKUPWHAT=%s, copied %s\r\n", p, batchSafe(info.Windows), info.Made.Local().Format("2006-01-02"))
		}
	}
	if err := os.WriteFile(outPath, []byte(res), 0o644); err != nil {
		return 1
	}
	return 0
}

// alignedDisk writes to a disk device in whole sectors.
type alignedDisk struct {
	f      *os.File
	sector int64
}

func (d alignedDisk) ReadAt(p []byte, off int64) (int, error) { return d.f.ReadAt(p, off) }

func (d alignedDisk) WriteAt(p []byte, off int64) (int, error) {
	if off%d.sector != 0 || int64(len(p))%d.sector != 0 {
		return 0, fmt.Errorf("write of %d bytes at %d is not in whole %d-byte sectors", len(p), off, d.sector)
	}
	return d.f.WriteAt(p, off)
}

// peRestore puts the copy of the original Windows (backup.json) back on
// disk n, which install.cmd has cleaned, checking every record as it is
// written. The partition table is fitted to a larger replacement disk.
// It writes "set ESP=<i>" and "set WINPART=<j>" (partition numbers) to
// outPath, for bcdboot.
func peRestore(backupJSON string, n int, outPath string) int {
	fail := func(format string, args ...any) int {
		fmt.Printf("\n  "+format+"\n", args...)
		return 1
	}
	b, err := os.ReadFile(backupJSON)
	if err != nil {
		return fail("The copy could not be read: %v", err)
	}
	var info backupInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return fail("The copy's description is damaged: %v", err)
	}
	if err := samePC(info.Machine); err != nil {
		return fail("%v", err)
	}
	img := filepath.Join(filepath.Dir(backupJSON), info.File)
	meta, err := dimg.ReadMetadata(img)
	if err != nil {
		return fail("The copy could not be read: %v", err)
	}
	layout, err := restore.ParseLayout(meta)
	if err != nil {
		return fail("The copy's disk layout could not be read: %v", err)
	}
	d, _, err := windisk.Probe(n)
	if err != nil {
		return fail("Disk %d could not be read: %v", n, err)
	}
	if d.Size < layout.Disk.Size {
		return fail("This disk (%s) is smaller than the one the copy came from (%s).", usbstick.Human(d.Size), usbstick.Human(layout.Disk.Size))
	}
	f, err := os.OpenFile(fmt.Sprintf(`\\.\PhysicalDrive%d`, n), os.O_RDWR, 0)
	if err != nil {
		return fail("Disk %d could not be opened: %v", n, err)
	}
	defer f.Close()
	sector := max(layout.Disk.LogicalSectorSize, 512)
	disk := alignedDisk{f, sector}
	last := -1
	_, err = dimg.Verify(img, disk, func(done, total int64) {
		if total > 0 {
			if p := int(done * 100 / total); p != last && p%5 == 0 {
				last = p
				fmt.Printf("\r  Putting back your Windows: %d%%  ", p)
			}
		}
	})
	fmt.Println()
	if err != nil {
		return fail("The copy could not be put back: %v", err)
	}
	res := ""
	if layout.Disk.PartitionStyle == "GPT" {
		tb, err := gpt.Read(disk, sector, d.Size)
		if err != nil {
			return fail("The restored partition table could not be read: %v", err)
		}
		if d.Size != layout.Disk.Size {
			if err := tb.Fit(d.Size); err == nil {
				err = tb.Write(disk)
			}
			if err != nil {
				return fail("The partition table could not be fitted to this disk: %v", err)
			}
		}
		var esp, win, used int
		var winSize uint64
		for _, e := range tb.Entries {
			if !e.Used() {
				continue
			}
			used++ // diskpart numbers the partitions in table order
			switch {
			case e.Type == gpt.ESPType && esp == 0:
				esp = used
			case e.Type == gpt.BasicDataType && e.Last-e.First > winSize:
				win, winSize = used, e.Last-e.First
			}
		}
		if esp > 0 && win > 0 {
			res = fmt.Sprintf("set ESP=%d\r\nset WINPART=%d\r\n", esp, win)
		}
	}
	if err := os.WriteFile(outPath, []byte(res), 0o644); err != nil {
		return 1
	}
	return 0
}
