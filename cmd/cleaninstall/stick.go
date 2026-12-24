//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/usbstick"
	"offline.management/diskimager/internal/windisk"
	"offline.management/diskimager/internal/winsys"
)

// The stick: one FAT32 partition (every UEFI PC boots it), holding the
// files of the Windows ISO the person downloaded from Microsoft (its
// install image split by DISM into parts under 4 GB), this PC's files from
// the portal (the answer files and scripts), its Wi-Fi profile (which
// never leaves the PC otherwise), its drivers (not printers') under
// ci\drivers, and this program as ci\ci.exe for Windows PE. FAT32
// volumes Windows formats are 32 GB at most, so on a larger stick the rest
// stays unused, unless the stick also carries a copy of the PC's
// Windows (backup.go): that goes on a second, NTFS partition.

const (
	stickLabel   = "CLEANINSTAL" // FAT32 labels: 11 characters
	backupLabel  = "My old Windows"
	maxFAT32MB   = 32 * 1024
	minStickSize = 8 << 30
	// fat32Max is FAT32's largest file; splitMB the parts of an install
	// image larger than that.
	fat32Max = 4<<30 - 1
	splitMB  = 3800
)

var stick struct {
	sync.Mutex
	st      *api.USBWrite
	running bool
	cancel  context.CancelFunc
	samples []sample // recent progress, for the speed
}

type sample struct {
	at   time.Time
	done int64
}

// setProgress records how much is written, and the speed over the last
// half minute.
func setProgress(done int64) {
	stick.Lock()
	now := time.Now()
	stick.samples = append(stick.samples, sample{now, done})
	// Three minutes: a backup's speed swings as empty parts of the disk are
	// skipped, and a 30-second rate made "minutes left" jump up and down.
	for len(stick.samples) > 1 && now.Sub(stick.samples[0].at) > 3*time.Minute {
		stick.samples = stick.samples[1:]
	}
	first := stick.samples[0]
	if span := now.Sub(first.at); span >= 5*time.Second {
		stick.st.Rate = int64(float64(done-first.done) / span.Seconds())
	}
	stick.st.Done, stick.st.At = done, now
	stick.Unlock()
}

// stopStick stops writing the stick (the page's "Stop writing").
func stopStick() {
	stick.Lock()
	if stick.cancel != nil {
		stick.cancel()
	}
	stick.Unlock()
}

func setStick(f func(*api.USBWrite)) {
	stick.Lock()
	f(stick.st)
	stick.st.At = time.Now()
	stick.Unlock()
}

// usbStatus is what the page shows: the sticks plugged in, and the stick
// being written or the last one.
func usbStatus() ([]api.USBStick, *api.USBWrite) {
	var res []api.USBStick
	for _, d := range windisk.USBDisks(minStickSize, dataDir()) {
		res = append(res, api.USBStick{ID: d.ID, Name: usbstick.Describe(d), Refused: d.Refused, Size: d.Size})
	}
	return res, stickState()
}

// stickState is the stick being written, or the last one (nil: none).
func stickState() *api.USBWrite {
	stick.Lock()
	defer stick.Unlock()
	if stick.st == nil {
		return nil
	}
	c := *stick.st
	return &c
}

// startStick starts writing the stick with this ID (the page's "Write");
// "<id>:backup" also puts a copy of the PC's Windows on it.
func startStick(arg string) error {
	id, opt, _ := strings.Cut(arg, ":")
	backup := opt == "backup"
	stick.Lock()
	if stick.running {
		stick.Unlock()
		return errors.New("a stick is already being written")
	}
	stick.running = true
	stick.st = &api.USBWrite{State: "downloading", At: time.Now(), Backup: backup}
	ctx, cancel := context.WithCancel(context.Background())
	stick.cancel, stick.samples = cancel, nil
	stick.Unlock()
	go func() {
		start := time.Now()
		res, err := writeStick(ctx, id, backup)
		stopped := ctx.Err() != nil // before cancel(), which sets it always
		if stopped {
			err = errors.New("stopped")
		}
		cancel()
		c := win.agent()
		stick.Lock()
		stick.running, stick.cancel = false, nil
		if stopped {
			stick.st.State, stick.st.Error = "cancelled", ""
		} else if err != nil {
			stick.st.State, stick.st.Error = "failed", err.Error()
		} else {
			stick.st.State = "done"
		}
		stick.st.At = time.Now()
		stick.Unlock()
		if err != nil {
			guiLog.Printf("stick: %v", err)
		}
		if c != nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			res.OK, res.Drivers, res.Seconds = err == nil, len(stickDrivers()), int64(time.Since(start).Seconds())
			if err != nil {
				res.Error = err.Error()
			}
			if e := c.CIWritten(ctx, res); e != nil {
				guiLog.Printf("stick: reporting: %v", e)
			}
			cancel()
			if err == nil {
				sendDrivers(c)
			}
		}
	}()
	return nil
}

// writeStick writes the stick; what it reports to the website (the
// stick's ID, size and backup) is filled in as far as it got.
func writeStick(ctx context.Context, id string, backup bool) (res api.CIWritten, err error) {
	c := win.agent()
	if c == nil {
		return res, errors.New("not connected to the website yet")
	}
	plan, err := c.CIStick(ctx)
	if err != nil {
		return res, err
	}
	res.StickID = plan.StickID
	sending.Lock()
	sending.wanted = plan.SendDrivers
	sending.Unlock()
	path, err := isoPath(plan.ISO.SHA256)
	if err != nil {
		return res, err
	}
	var facts *api.CIFacts
	if backup {
		lastFacts.Lock()
		facts = lastFacts.f
		lastFacts.Unlock()
		if api.CIBackupNeed(facts) == 0 {
			return res, errors.New("this PC's disk has not been measured yet: check the PC again, then write the stick")
		}
	}
	extra := stickExtra()
	need := api.CIStickNeed(plan.ISO.Size, facts, backup) + extra
	disk, err := findStick(id, need)
	if err != nil {
		return res, err
	}
	res.Size = disk.Size
	if disk.Size < need {
		return res, fmt.Errorf("this stick is %s; with the backup of this PC it needs %s", usbstick.Human(disk.Size), usbstick.Human(need))
	}
	setStick(func(s *api.USBWrite) { s.Disk = usbstick.Describe(*disk) })

	root, ntfs, err := formatStick(ctx, id, plan.ISO.Size+1<<30+extra, backup)
	if err != nil {
		return res, err
	}
	guiLog.Printf("stick: %s formatted, volume %s %s", usbstick.Describe(*disk), root, ntfs)
	err = fillStick(ctx, root, ntfs, path, plan, facts, &res)
	return res, err
}

// fillStick puts Windows, this PC's files and drivers, ci.exe and (with
// ntfs) the copy of the PC's Windows on the stick. The file that starts the
// install (autounattend.xml) goes on last: a stick that was not finished
// never erases anything.
func fillStick(ctx context.Context, root, ntfs, path string, plan *api.CIStickPlan, facts *api.CIFacts, res *api.CIWritten) error {
	// Windows, from the ISO: a copy in the admin-only data folder, checked
	// as it is copied, because the file found may belong to another user
	// of this PC, who could change it after it was first checked.
	path, err := copyISOChecked(ctx, path, plan.ISO.SHA256)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	iso, unmount, err := mountISO(ctx, path)
	if err != nil {
		return err
	}
	defer unmount()
	if err := copyISO(ctx, iso, root); err != nil {
		return fmt.Errorf("copying Windows to the stick: %w", err)
	}
	if err := boot2023(ctx, iso, root); err != nil {
		return err
	}

	// This PC's files, drivers, and this program.
	setStick(func(s *api.USBWrite) { s.State = "verifying" })
	const starter = "autounattend.xml"
	for name, content := range plan.Files {
		if name == starter {
			continue
		}
		p, err := stickPath(root, name)
		if err != nil {
			return err
		}
		if err := writeFile(p, []byte(content)); err != nil {
			return err
		}
	}
	if plan.Wifi {
		if profile := wifiProfile(); profile != "" {
			if err := writeFile(filepath.Join(root, "ci", "scripts", "ci-wifi.xml"), []byte(profile)); err != nil {
				return err
			}
		}
	}
	for _, d := range stickDrivers() {
		if err := copyDir(d.dir, filepath.Join(root, "ci", "drivers", d.name)); err != nil {
			guiLog.Printf("stick: driver %s: %v", d.name, err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := winsys.CopyFile(exe, filepath.Join(root, "ci", "ci.exe")); err != nil {
		return err
	}
	if ntfs != "" {
		n, err := writeBackup(ctx, ntfs, facts)
		if err != nil {
			return err
		}
		res.Backup = n
	}
	if content, ok := plan.Files[starter]; ok {
		if err := writeFile(filepath.Join(root, starter), []byte(content)); err != nil {
			return err
		}
	}
	return nil
}

// stickExtra is the room this PC's drivers and this program take on the
// stick, each file rounded up to a whole 64 KiB cluster. Drivers vary a
// lot (a laptop's can be several GB), so they are measured.
func stickExtra() int64 {
	const cl = 64 << 10
	var n int64
	add := func(size int64) { n += (size + cl - 1) / cl * cl }
	for _, d := range stickDrivers() {
		filepath.WalkDir(d.dir, func(_ string, e os.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				if fi, err := e.Info(); err == nil {
					add(fi.Size())
				}
			}
			return nil
		})
	}
	if exe, err := os.Executable(); err == nil {
		if fi, err := os.Stat(exe); err == nil {
			add(2 * fi.Size()) // ci.exe, and its .new while it is copied
		}
	}
	return n
}

// findStick finds the USB stick with this ID, if it may be written.
func findStick(id string, need int64) (*usbstick.Disk, error) {
	for _, d := range windisk.USBDisks(need, dataDir()) {
		if d.ID != id {
			continue
		}
		if d.Refused != "" {
			return nil, fmt.Errorf("that USB stick can't be used: %s", d.Refused)
		}
		return &d, nil
	}
	return nil, errors.New("that USB stick is not plugged in any more")
}

// formatStick erases the stick with this ID and makes one FAT32 volume on
// it, returning its root. With backup, the FAT32 volume is only as large as
// Windows needs (fat bytes), and the rest is a second, NTFS volume for the
// copy of the PC's Windows (ntfs: its root). The stick is looked up again
// right before: a USB disk Windows doesn't use, the same one the person
// chose.
func formatStick(ctx context.Context, id string, fat int64, backup bool) (root, ntfs string, err error) {
	d, err := findStick(id, fat)
	if err != nil {
		return "", "", err
	}
	n := d.Number
	mb := d.Size>>20 - 2
	if backup {
		mb = fat >> 20
	}
	if mb > maxFAT32MB {
		mb = maxFAT32MB
	}
	script := fmt.Sprintf("select disk %d\nclean\nconvert mbr\ncreate partition primary size=%d\nformat quick fs=fat32 label=%s\nactive\nassign\n", n, mb, stickLabel)
	if backup {
		script += fmt.Sprintf("create partition primary\nformat quick fs=ntfs label=\"%s\"\nassign\n", backupLabel)
	}
	sp := filepath.Join(dataDir(), "diskpart.txt")
	if err := os.WriteFile(sp, []byte(script), 0o600); err != nil {
		return "", "", err
	}
	defer os.Remove(sp)
	pctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	out, err := winsys.HiddenCmd(pctx, winsys.System32("diskpart.exe"), "/s", sp).CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", "", fmt.Errorf("diskpart could not format the stick: %s", tail(string(out)))
		}
		return "", "", err
	}
	// The new volumes appear a moment later.
	for i := 0; i < 30; i++ {
		root, ntfs = "", ""
		vols, _ := windisk.VolumesTouching(n)
		for _, v := range vols {
			p := v.GUIDPath
			if len(v.Paths) > 0 {
				p = v.Paths[0]
			}
			switch {
			case strings.EqualFold(v.FileSystem, "FAT32"):
				root = p
			case strings.EqualFold(v.FileSystem, "NTFS"):
				ntfs = p
			}
		}
		if root != "" && (!backup || ntfs != "") {
			return root, ntfs, nil
		}
		time.Sleep(time.Second)
	}
	return "", "", errors.New("the stick's new volume did not appear")
}

// copyISO copies the ISO's files to the stick; an install image FAT32
// can't hold is split by DISM into install.swm, install2.swm, ...
func copyISO(ctx context.Context, iso, root string) error {
	type file struct {
		rel  string
		size int64
	}
	var files []file
	var total int64
	err := filepath.WalkDir(iso, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		st, err := e.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(iso, p)
		files = append(files, file{rel, st.Size()})
		total += st.Size()
		return nil
	})
	if err != nil {
		return err
	}
	setStick(func(s *api.USBWrite) { s.State, s.Done, s.Total = "writing", 0, total })
	start := time.Now()
	var done int64
	buf := make([]byte, 4<<20)
	for _, f := range files {
		src, dst := filepath.Join(iso, f.rel), filepath.Join(root, f.rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		t := time.Now()
		if f.size > fat32Max {
			if err := splitImage(ctx, src, filepath.Join(filepath.Dir(dst), "install.swm"), done); err != nil {
				return err
			}
		} else if err := copyFile(ctx, src, dst, buf, func(n int64) { setProgress(done + n) }); err != nil {
			return err
		}
		if f.size >= 64<<20 { // the big files decide the time; see usbtest.go
			guiLog.Printf("stick: %s, %s in %.0f s (%.1f MB/s)%s", f.rel, usbstick.Human(f.size), time.Since(t).Seconds(),
				speed(f.size, time.Since(t)), map[bool]string{true: ", split by DISM", false: ""}[f.size > fat32Max])
		}
		done += f.size
		setProgress(done)
	}
	guiLog.Printf("stick: %d files, %s in %.0f s (%.1f MB/s)", len(files), usbstick.Human(total), time.Since(start).Seconds(), speed(total, time.Since(start)))
	return nil
}

// copyFile copies src to dst, reporting bytes copied; files on the ISO
// are read-only, the copies are not.
func copyFile(ctx context.Context, src, dst string, buf []byte, progress func(int64)) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	var n int64
	last := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			out.Close()
			return err
		}
		k, rerr := in.Read(buf)
		if k > 0 {
			if _, err := out.Write(buf[:k]); err != nil {
				out.Close()
				return err
			}
			n += int64(k)
			if time.Since(last) > time.Second {
				last = time.Now()
				progress(n)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			out.Close()
			return rerr
		}
	}
	return out.Close()
}

// splitImage has DISM split the install image into parts FAT32 holds,
// reporting progress by the parts' sizes.
func splitImage(ctx context.Context, img, swm string, base int64) error {
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			parts, _ := filepath.Glob(filepath.Join(filepath.Dir(swm), "install*.swm"))
			var n int64
			for _, p := range parts {
				if st, err := os.Stat(p); err == nil {
					n += st.Size()
				}
			}
			setProgress(base + n)
		}
	}()
	defer close(stop)
	out, err := winsys.HiddenCmd(ctx, winsys.System32("dism.exe"), "/English", "/Split-Image", "/ImageFile:"+img,
		"/SWMFile:"+swm, fmt.Sprintf("/FileSize:%d", splitMB)).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("DISM could not split the install image: %v: %s", err, tail(string(out)))
	}
	return nil
}

// stickPath maps a slash-separated relative name to a path under root,
// refusing anything that would leave it.
func stickPath(root, name string) (string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(name, `\`, "/"))
	if clean == "/" || strings.Contains(name, "..") || strings.ContainsAny(name, ":") {
		return "", fmt.Errorf("bad file name on the stick: %q", name)
	}
	return filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(clean, "/"))), nil
}

func writeFile(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(dst, rel)
		if e.IsDir() {
			return os.MkdirAll(t, 0o755)
		}
		if strings.EqualFold(filepath.Ext(p), ".pnf") {
			return nil // Windows' cache of the INF, not part of the driver
		}
		return winsys.CopyFile(p, t)
	})
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		s = "…" + s[len(s)-600:]
	}
	return s
}

// copyISOChecked copies the ISO at src into the data folder, which only
// SYSTEM and Administrators can write, and checks the copy's SHA-256.
func copyISOChecked(ctx context.Context, src, sha string) (string, error) {
	// A new name each time: a copy left open by a run that was killed (still
	// mounted) can't be deleted until Windows restarts, and must not block.
	old, _ := filepath.Glob(filepath.Join(dataDir(), "stick*.iso"))
	for _, f := range old {
		os.Remove(f)
	}
	dst := filepath.Join(dataDir(), fmt.Sprintf("stick-%d.iso", time.Now().UnixNano()))
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), &ctxReader{ctx, in})
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), sha) {
		err = errors.New("the Windows download changed after it was checked; Clean Install checks it again")
	}
	if err != nil {
		os.Remove(dst)
		return "", fmt.Errorf("copying the Windows download (it needs as much free space on this PC as the download's size): %w", err)
	}
	return dst, nil
}
