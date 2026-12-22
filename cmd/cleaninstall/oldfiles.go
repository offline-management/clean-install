//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/usbstick"
	"offline.management/diskimager/internal/vhdx"
	"offline.management/diskimager/internal/windisk"
	"offline.management/diskimager/internal/winsys"
)

// "Open my old files": a copy of this program on the stick's "My old
// Windows" partition, next to the copy of the PC's Windows. Run on any
// Windows PC, it is a three-step wizard: Next turns the copy into a
// temporary virtual disk (VHDX) on this PC's roomiest disk and attaches
// it, so the old files open as a drive; Finish closes the drive and
// deletes the temporary disk. The copy on the stick is only read.

const oldFilesExe = "Open my old files.exe"

// The wizard's pages.
const (
	ofReady = iota
	ofWorking
	ofOpen
	ofFailed
)

type oldFiles struct {
	img  string // the copy on the stick
	info backupInfo

	mu          sync.Mutex
	page        int
	done, total int64
	err         string
	need        int64  // space the temporary disk needs
	tmpRoot     string // the drive it goes on ("" when none has room)
	freeMost    int64
	tmpDir      string
	vdisk       windows.Handle
	drive       string // the old Windows' drive, e.g. E:\
	folder      string // what "Open my old files" opens
	cancel      context.CancelFunc
	opened      bool
}

// oldFilesHere is the wizard when this program runs from a stick's "My
// old Windows" partition, else nil.
func oldFilesHere() *oldFiles {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	dir := filepath.Join(filepath.Dir(exe), backupDir)
	b, err := os.ReadFile(filepath.Join(dir, "backup.json"))
	if err != nil {
		return nil
	}
	o := &oldFiles{}
	if json.Unmarshal(b, &o.info) != nil || o.info.File == "" || strings.ContainsAny(o.info.File, `\/:`) {
		return nil
	}
	o.img = filepath.Join(dir, o.info.File)
	o.need = oldFilesNeed(o.info)
	o.tmpRoot, o.freeMost = roomiestDrive(filepath.VolumeName(exe), o.need)
	return o
}

// oldFilesNeed is the space the temporary disk takes: the old Windows'
// files, uncompressed, with room for partly used blocks.
func oldFilesNeed(info backupInfo) int64 {
	if u := info.Disk.Used; u > 0 {
		return u + u/10 + 1<<30
	}
	return info.Size*3 + 1<<30
}

// roomiestDrive is the PC's fixed drive with the most free space (not the
// stick's), if it has need bytes free; and that free space.
func roomiestDrive(stick string, need int64) (string, int64) {
	best, most := "", int64(0)
	mask, _ := windows.GetLogicalDrives()
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if strings.EqualFold(root[:2], stick) || windows.GetDriveType(u16(root)) != windows.DRIVE_FIXED {
			continue
		}
		var free uint64
		if windows.GetDiskFreeSpaceEx(u16(root), &free, nil, nil) == nil && int64(free) > most {
			best, most = root, int64(free)
		}
	}
	if most < need {
		return "", most
	}
	return best, most
}

// view is what the window shows on the current page.
func (o *oldFiles) view() (heading, status, note, primary, secondary string, working, canPrimary bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	from := ""
	if !o.info.Made.IsZero() {
		from = " from " + o.info.Made.Local().Format("2 January 2006")
	}
	switch o.page {
	case ofReady:
		if o.tmpRoot == "" {
			return "Your old files", fmt.Sprintf("To open your old Windows%s, this PC needs about %s free on one of its disks. It has %s at most.",
					from, usbstick.Human(o.need), usbstick.Human(o.freeMost)),
				"Free up some space on this PC (or use a PC with more room), then open this again.", "Next", "Close", false, false
		}
		return "Your old files", fmt.Sprintf("This stick holds a copy of your old Windows%s. Press Next to open it as a drive and copy your files from it.", from),
			fmt.Sprintf("While it is open it uses up to %s on drive %s. Finish gives that space back. Nothing on the stick is changed.", usbstick.Human(o.need), o.tmpRoot[:1]),
			"Next", "Close", false, true
	case ofWorking:
		pct := ""
		if o.total > 0 {
			pct = fmt.Sprintf(": %d%%", o.done*100/o.total)
		}
		return "Opening your old files", "Getting your old files ready" + pct + ". Leave the stick in.",
			"This takes a few minutes, about as long as the copy took to make.", "Next", "Cancel", true, false
	case ofOpen:
		where := "on drive " + o.drive[:1]
		if o.folder != o.drive {
			where += ", in the folder " + strings.TrimPrefix(o.folder, o.drive)
		}
		note := "When you're done, press Finish: the drive closes and the space is given back. The copy on the stick stays."
		return "Your old files are open", "They are " + where + ". Copy what you need to this PC, for example into your Documents folder.",
			note, "Open my old files", "Finish", false, true
	}
	return "Your old files could not be opened", o.err, "Nothing on the stick was changed.", "", "Close", false, false
}

// primary is the main button: Next, or Open my old files.
func (o *oldFiles) primary() {
	o.mu.Lock()
	page := o.page
	o.mu.Unlock()
	switch page {
	case ofReady:
		o.start()
	case ofOpen:
		o.openFolder()
	}
}

func (o *oldFiles) openFolder() {
	o.mu.Lock()
	f := o.folder
	o.mu.Unlock()
	windows.ShellExecute(0, u16("open"), u16("explorer.exe"), u16(`"`+f+`"`), nil, windows.SW_SHOWNORMAL)
}

func (o *oldFiles) fail(err error) {
	o.mu.Lock()
	o.page, o.err = ofFailed, err.Error()
	o.mu.Unlock()
	guiLog.Printf("old files: %v", err)
	o.cleanup()
}

// start makes the temporary disk and opens it, in the background.
func (o *oldFiles) start() {
	ctx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	o.page, o.cancel = ofWorking, cancel
	o.tmpDir = filepath.Join(o.tmpRoot, "Clean Install old files")
	o.mu.Unlock()
	go func() {
		if err := o.open(ctx); err != nil {
			if ctx.Err() == nil {
				o.fail(err)
			}
			return
		}
		o.mu.Lock()
		o.page = ofOpen
		o.mu.Unlock()
		o.openFolder()
	}()
}

func (o *oldFiles) open(ctx context.Context) error {
	// Only administrators can read the temporary disk: it holds someone's
	// files. A leftover from a run that was cut off is replaced.
	os.RemoveAll(o.tmpDir)
	if err := winsys.SecureDir(o.tmpDir); err != nil {
		return err
	}
	f, err := os.Open(o.img)
	if err != nil {
		return fmt.Errorf("the copy on the stick can't be read: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	o.mu.Lock()
	o.total = st.Size()
	o.mu.Unlock()
	vhd := filepath.Join(o.tmpDir, "Old Windows.vhdx")
	if _, err := vhdx.FromDimgNewIDs(&ctxReader{ctx, f}, st.Size(), vhd, func(done, _ int64) {
		o.mu.Lock()
		o.done = done
		o.mu.Unlock()
	}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("the copy on the stick is damaged (%v)", err)
	}
	h, n, err := attachVHDX(vhd)
	if err != nil {
		return fmt.Errorf("Windows could not open it as a drive: %w", err)
	}
	o.mu.Lock()
	o.vdisk = h
	o.mu.Unlock()
	// The copy was read through a shadow copy of the running Windows, so
	// it holds the files decrypted even if the PC used BitLocker.
	drive, err := oldWindowsDrive(ctx, n)
	if err != nil {
		return err
	}
	grantOldUsers(drive)
	o.mu.Lock()
	o.drive, o.folder = drive, oldUserFolder(drive)
	o.mu.Unlock()
	return nil
}

// oldWindowsDrive waits for the attached disk n's volumes and returns the
// drive of the old Windows (the one with a Users folder, else the first
// with a letter), giving letters to volumes Windows left without one.
func oldWindowsDrive(ctx context.Context, n int) (string, error) {
	var vols []windisk.Volume
	for i := 0; i < 60; i++ {
		vols, _ = windisk.VolumesTouching(n)
		lettered := 0
		for _, v := range vols {
			if letterOf(v) != "" {
				lettered++
			}
		}
		if lettered > 0 && i >= 4 || i == 40 {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	first := ""
	for _, v := range vols {
		d := letterOf(v)
		if d == "" && v.FileSystem != "FAT32" && v.FileSystem != "FAT" {
			d = giveLetter(v.GUIDPath)
		}
		if d == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(d, "Users")); err == nil {
			return d, nil
		}
		if first == "" {
			first = d
		}
	}
	if first != "" {
		return first, nil
	}
	return "", errors.New("Windows opened the copy but showed no drive for it")
}

func letterOf(v windisk.Volume) string {
	for _, p := range v.Paths {
		if len(p) == 3 && p[1] == ':' {
			return p
		}
	}
	return ""
}

// giveLetter mounts a volume at the last free drive letter.
func giveLetter(guidPath string) string {
	mask, _ := windows.GetLogicalDrives()
	for i := 25; i >= 3; i-- {
		if mask&(1<<i) != 0 {
			continue
		}
		d := string(rune('A'+i)) + `:\`
		if windows.SetVolumeMountPoint(u16(d), u16(guidPath)) == nil {
			return d
		}
		return ""
	}
	return ""
}

// oldUserFolder is the old Windows' only person's folder (Users\Sam), or
// Users when there were several.
func oldUserFolder(drive string) string {
	users := filepath.Join(drive, "Users")
	es, err := os.ReadDir(users)
	if err != nil {
		return drive
	}
	var people []string
	for _, e := range es {
		switch strings.ToLower(e.Name()) {
		case "public", "default", "default user", "all users", "defaultapppool", "wdagutilityaccount":
			continue
		}
		if strings.HasPrefix(strings.ToLower(e.Name()), "defaultuser") { // Windows setup's own account
			continue
		}
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			people = append(people, e.Name())
		}
	}
	if len(people) == 1 {
		return filepath.Join(users, people[0])
	}
	return users
}

// grantOldUsers lets the person signed in (INTERACTIVE) read the old
// personal folders: they belong to the old Windows' accounts, so Explorer
// would otherwise say "Access is denied". Only the temporary copy changes.
// The rights inherit down from each folder; folders that block
// inheritance stay as they were.
func grantOldUsers(drive string) {
	users := filepath.Join(drive, "Users")
	es, err := os.ReadDir(users)
	if err != nil {
		return
	}
	for _, e := range es {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		p := filepath.Join(users, e.Name())
		if out, err := winsys.HiddenCmd(context.Background(), "icacls.exe", p, "/grant", "*S-1-5-4:(OI)(CI)RX", "/C", "/Q").CombinedOutput(); err != nil {
			guiLog.Printf("old files: icacls %s: %v %s", p, err, out)
		}
	}
}

// canClose asks before stopping while the old files are being made
// ready; then closes the drive and deletes the temporary disk.
func (o *oldFiles) canClose(hwnd uintptr) bool {
	o.mu.Lock()
	page := o.page
	o.mu.Unlock()
	switch page {
	case ofWorking:
		if messageBox(hwnd, "Stop opening your old files?", appName, mbYesNo|mbIconWarning) != idYes {
			return false
		}
	}
	o.cleanup()
	return true
}

// cleanup closes the drive (closing the handle detaches it) and deletes
// the temporary disk.
func (o *oldFiles) cleanup() {
	o.mu.Lock()
	cancel, h, dir := o.cancel, o.vdisk, o.tmpDir
	o.cancel, o.vdisk = nil, 0
	o.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if h != 0 {
		windows.CloseHandle(h)
	}
	if dir != "" {
		for i := 0; i < 20; i++ { // the conversion may still be closing its file
			if os.RemoveAll(dir) == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
}

var (
	virtdisk                       = windows.NewLazySystemDLL("virtdisk.dll")
	procOpenVirtualDisk            = virtdisk.NewProc("OpenVirtualDisk")
	procAttachVirtualDisk          = virtdisk.NewProc("AttachVirtualDisk")
	procGetVirtualDiskPhysicalPath = virtdisk.NewProc("GetVirtualDiskPhysicalPath")
)

type virtualStorageType struct {
	DeviceID uint32
	VendorID windows.GUID
}

// attachVHDX attaches a VHDX until the returned handle is closed, and
// returns its disk number.
func attachVHDX(path string) (windows.Handle, int, error) {
	st := virtualStorageType{3, windows.GUID{Data1: 0xEC984AEC, Data2: 0xA0F9, Data3: 0x47E9, Data4: [8]byte{0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B}}}
	var h windows.Handle
	const accessAll = 0x003f0000
	if r, _, _ := procOpenVirtualDisk.Call(uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(u16(path))), accessAll, 0, 0, uintptr(unsafe.Pointer(&h))); r != 0 {
		return 0, 0, syscall.Errno(r)
	}
	// Without its own security descriptor the drive gets the VHDX file's,
	// which only administrators can read, and Explorer, running as the
	// person, could not open it: they get read access to the drive.
	sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;IU)")
	if err != nil {
		windows.CloseHandle(h)
		return 0, 0, err
	}
	params := [2]uint32{1, 0} // ATTACH_VIRTUAL_DISK_PARAMETERS, version 1
	if r, _, _ := procAttachVirtualDisk.Call(uintptr(h), uintptr(unsafe.Pointer(sd)), 0, 0, uintptr(unsafe.Pointer(&params)), 0); r != 0 {
		windows.CloseHandle(h)
		return 0, 0, syscall.Errno(r)
	}
	buf := make([]uint16, 260)
	size := uint32(len(buf) * 2)
	if r, _, _ := procGetVirtualDiskPhysicalPath.Call(uintptr(h), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&buf[0]))); r != 0 {
		windows.CloseHandle(h)
		return 0, 0, syscall.Errno(r)
	}
	p := windows.UTF16ToString(buf)
	n, err := strconv.Atoi(strings.TrimPrefix(p, `\\.\PhysicalDrive`))
	if err != nil {
		windows.CloseHandle(h)
		return 0, 0, fmt.Errorf("unexpected disk %q", p)
	}
	return h, n, nil
}
