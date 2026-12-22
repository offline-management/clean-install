//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/usbstick"
	"offline.management/diskimager/internal/windisk"
	"offline.management/diskimager/internal/winsys"
)

// usbTest measures a USB stick the ways Clean Install and DiskImager write
// it, to find why a write is slow (the stick, the port, or our method):
//
//	clean-install.exe usbtest            information and read speeds only
//	clean-install.exe usbtest erase N    also write tests: ERASES disk N
//
// It prints to a console and saves a report next to the program.
func usbTest(args []string) int {
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	if r, _, _ := k32.NewProc("AttachConsole").Call(uintptr(^uint32(0))); r == 0 {
		k32.NewProc("AllocConsole").Call()
	}
	con, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		con = os.Stdout
	}
	exe, _ := os.Executable()
	rp := filepath.Join(filepath.Dir(exe), "usbtest-"+time.Now().Format("20060102-150405")+".txt")
	// O_EXCL, and the admin-only data folder as the other place: this runs
	// as administrator, and must not write through a file or link someone
	// put there first.
	rf, err := os.OpenFile(rp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if winsys.SecureDir(dataDir()) == nil {
			rp = filepath.Join(dataDir(), filepath.Base(rp))
			rf, _ = os.OpenFile(rp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}
	}
	var out io.Writer = con
	if rf != nil {
		out = io.MultiWriter(con, rf)
		defer rf.Close()
	}
	p := func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }
	done := func(code int) int {
		p("\nReport saved: %s", rp)
		fmt.Fprintln(con, "Press Enter to close.")
		if in, err := os.Open("CONIN$"); err == nil {
			fmt.Fscanln(in)
			in.Close()
		}
		return code
	}

	p("Clean Install %s USB test, %s", appVersion, time.Now().Format(time.RFC1123))
	p("PC: %s", winsys.SMBIOSSystem().Hardware())
	if !windows.GetCurrentProcessToken().IsElevated() {
		p("Run it as administrator.")
		return done(1)
	}
	p("Command: usbtest %s", strings.Join(args, " "))
	// "erase 1", "-erase 1", "/erase:1" and "erase=1" all name disk 1.
	erase := -1
	if f := strings.FieldsFunc(strings.ToLower(strings.Join(args, " ")), func(r rune) bool { return strings.ContainsRune(" -/:=", r) }); len(f) == 2 && f[0] == "erase" {
		if n, err := strconv.Atoi(f[1]); err == nil {
			erase = n
		}
	}
	sticks := windisk.USBDisks(0, dataDir())
	if len(sticks) == 0 {
		p("No USB disk is plugged in.")
		return done(1)
	}
	var d *usbstick.Disk
	for i, s := range sticks {
		p("USB disk %d: %s, serial %q, %d-byte sectors%s", s.Number, usbstick.Describe(s), s.Serial, s.Sector,
			map[bool]string{true: ", can't be used: " + s.Refused, false: ""}[s.Refused != ""])
		if s.Number == erase || (erase < 0 && len(sticks) == 1) {
			d = &sticks[i]
		}
	}
	if d == nil {
		p("Name the disk: clean-install.exe usbtest erase <number>")
		return done(1)
	}

	// What Windows says about the stick and the USB controllers.
	info, err := winsys.PowerShell(context.Background(), `
$n = [int]$env:CI_DISK
Get-Disk -Number $n | Format-List FriendlyName,SerialNumber,BusType,Size,PartitionStyle,FirmwareVersion
Get-PhysicalDisk | Where-Object DeviceId -eq "$n" | Get-StorageAdvancedProperty | Format-List
Get-PnpDevice -PresentOnly | Where-Object { $_.Class -eq 'USB' -and $_.FriendlyName -match 'Host Controller|Hub' } | Format-Table -AutoSize FriendlyName,Status
`, []string{"CI_DISK=" + strconv.Itoa(d.Number)})
	p("\n--- Windows' view ---\n%s%v", strings.TrimSpace(info), errText(err))

	// Reads change nothing. A USB 2 link tops out near 40 MB/s.
	p("\n--- Raw reads (the stick as it is) ---")
	rd, err := openDisk(d.Number, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		p("opening disk %d: %v", d.Number, err)
		return done(1)
	}
	span := min(256<<20, d.Size/4) &^ (16<<20 - 1)
	best := 0.0
	for i, c := range []int{1 << 20, 8 << 20} {
		r := rawTest(rd, false, int64(i)*span, span, c)
		p("read %s in %s pieces: %s", usbstick.Human(span), usbstick.Human(int64(c)), r)
		best = max(best, r.mbps)
	}
	windows.CloseHandle(rd)
	switch {
	case best < 45:
		p("=> Reads under 45 MB/s: the stick is probably linked at USB 2 speed (port, cable, hub, or the stick itself).")
	default:
		p("=> Reads over 45 MB/s: the stick is linked at USB 3 speed.")
	}
	if erase < 0 && diagOnly != "" {
		fmt.Fprintf(con, "\nThe write tests ERASE the stick. Type %d and press Enter to run them, or just press Enter to stop: ", d.Number)
		if in, err := os.Open("CONIN$"); err == nil {
			var line string
			fmt.Fscanln(in, &line)
			in.Close()
			if n, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
				erase = n
			}
		}
		p("Answer: erase %d", erase)
	}
	if erase != d.Number {
		p("\nWrite tests erase the stick. To run them: clean-install.exe usbtest erase %d", d.Number)
		return done(0)
	}
	if d.Refused != "" {
		p("\nNot writing: %s", d.Refused)
		return done(1)
	}

	ctx := context.Background()
	p("\n--- Raw writes (DiskImager writes 1 MB pieces this way) ---")
	if out, err := diskpart(ctx, fmt.Sprintf("select disk %d\nclean\n", d.Number)); err != nil {
		p("diskpart clean: %v: %s", err, tail(out))
		return done(1)
	}
	var wd windows.Handle
	for try := 0; try < 10; try++ {
		if wd, err = openDisk(d.Number, windows.GENERIC_READ|windows.GENERIC_WRITE, 0); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		p("opening disk %d for writing: %v", d.Number, err)
		return done(1)
	}
	span = min(512<<20, d.Size/4) &^ (16<<20 - 1)
	for i, c := range []int{1 << 20, 4 << 20, 16 << 20} {
		r := rawTest(wd, true, 64<<20+int64(i)*span, span, c)
		p("write %s in %s pieces: %s", usbstick.Human(span), usbstick.Human(int64(c)), r)
	}
	windows.CloseHandle(wd)

	p("\n--- FAT32 file copies (Clean Install copies the ISO's files this way) ---")
	root, _, err := formatStick(ctx, d.ID, 0, false)
	if err != nil {
		p("formatting: %v", err)
		return done(1)
	}
	p("formatted FAT32 at %s", root)
	size := min(int64(512<<20), d.Size/4)
	// In the admin-only data folder, not the Temp folder (see above).
	if err := winsys.SecureDir(dataDir()); err != nil {
		p("making a test file on this PC: %v", err)
		return done(1)
	}
	src := filepath.Join(dataDir(), "ci-usbtest.bin")
	defer os.Remove(src)
	t := time.Now()
	if err := randomFile(src, size); err != nil {
		p("making a test file on this PC: %v", err)
		return done(1)
	}
	p("test file of %s made on this PC's disk at %.0f MB/s", usbstick.Human(size), speed(size, time.Since(t)))
	dst := filepath.Join(root, "ci-usbtest.bin")
	for _, m := range []struct {
		name string
		copy func() error
	}{
		{"as today (4 MB writes)", func() error { return copyFile(ctx, src, dst, make([]byte, 4<<20), func(int64) {}) }},
		{"space reserved first", func() error { return copyReserved(src, dst, size) }},
		{"Windows' CopyFileEx, unbuffered", func() error { return copyFileEx(src, dst) }},
	} {
		os.Remove(dst)
		t := time.Now()
		err := m.copy()
		took := time.Since(t)
		t = time.Now()
		if f, ferr := os.OpenFile(dst, os.O_WRONLY, 0); ferr == nil {
			f.Sync()
			f.Close()
		}
		flush := time.Since(t)
		if err != nil {
			p("%s: %v", m.name, err)
			continue
		}
		p("%s: %.1f MB/s (%.1f s, then %.1f s to flush)", m.name, speed(size, took+flush), took.Seconds(), flush.Seconds())
	}
	os.Remove(dst)
	p("\nThe stick is left empty, formatted FAT32 (label %s).", stickLabel)
	return done(0)
}

type rawResult struct {
	mbps     float64
	segments []float64 // MB/s per 128 MB: a drop shows the stick's cache filling
	err      error
}

func (r rawResult) String() string {
	if r.err != nil {
		return "failed: " + r.err.Error()
	}
	s := make([]string, len(r.segments))
	for i, v := range r.segments {
		s[i] = fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.1f MB/s (per 128 MB: %s)", r.mbps, strings.Join(s, " "))
}

// rawTest reads or writes span bytes from off in pieces of chunk, unbuffered
// and one at a time, flushing writes at the end.
func rawTest(h windows.Handle, write bool, off, span int64, chunk int) rawResult {
	buf := usbstick.Aligned(chunk)
	rand.Read(buf)
	var r rawResult
	start, seg := time.Now(), time.Now()
	for done := int64(0); done < span; done += int64(chunk) {
		o := off + done
		ov := windows.Overlapped{Offset: uint32(o), OffsetHigh: uint32(o >> 32)}
		var n uint32
		var err error
		if write {
			err = windows.WriteFile(h, buf, &n, &ov)
		} else {
			err = windows.ReadFile(h, buf, &n, &ov)
		}
		if err == nil && int(n) != chunk {
			err = fmt.Errorf("short transfer at %s", usbstick.Human(o))
		}
		if err != nil {
			r.err = err
			return r
		}
		if (done+int64(chunk))%(128<<20) == 0 {
			r.segments = append(r.segments, speed(128<<20, time.Since(seg)))
			seg = time.Now()
		}
	}
	if write {
		if err := windows.FlushFileBuffers(h); err != nil {
			r.err = err
			return r
		}
	}
	r.mbps = speed(span, time.Since(start))
	return r
}

func openDisk(n int, access, share uint32) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, n))
	return windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_NO_BUFFERING, 0)
}

func diskpart(ctx context.Context, script string) (string, error) {
	sp := filepath.Join(dataDir(), "diskpart-test.txt")
	if err := os.WriteFile(sp, []byte(script), 0o600); err != nil {
		return "", err
	}
	defer os.Remove(sp)
	out, err := winsys.HiddenCmd(ctx, winsys.System32("diskpart.exe"), "/s", sp).CombinedOutput()
	return string(out), err
}

func randomFile(p string, size int64) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	buf := make([]byte, 4<<20)
	rand.Read(buf)
	for n := int64(0); n < size; n += int64(len(buf)) {
		if _, err := f.Write(buf[:min(int64(len(buf)), size-n)]); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// copyReserved is copyFile with the file's space reserved first, so the
// file system allocates it once rather than at every write.
func copyReserved(src, dst string, size int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	const fileAllocationInfo = 5
	if err := windows.SetFileInformationByHandle(windows.Handle(out.Fd()), fileAllocationInfo, (*byte)(unsafe.Pointer(&size)), 8); err != nil {
		out.Close()
		return fmt.Errorf("reserving space: %w", err)
	}
	buf := make([]byte, 4<<20)
	for {
		n, rerr := in.Read(buf)
		if n > 0 {
			if _, err := out.Write(buf[:n]); err != nil {
				out.Close()
				return err
			}
		}
		if rerr == io.EOF {
			return out.Close()
		}
		if rerr != nil {
			out.Close()
			return rerr
		}
	}
}

func copyFileEx(src, dst string) error {
	s, _ := windows.UTF16PtrFromString(src)
	d, _ := windows.UTF16PtrFromString(dst)
	const copyFileNoBuffering = 0x1000
	r, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("CopyFileExW").Call(
		uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(d)), 0, 0, 0, copyFileNoBuffering)
	if r == 0 {
		return err
	}
	return nil
}

func speed(n int64, d time.Duration) float64 { return float64(n) / (1 << 20) / d.Seconds() }

func errText(err error) string {
	if err != nil {
		return "\n(" + err.Error() + ")"
	}
	return ""
}
