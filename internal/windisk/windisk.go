//go:build windows

// Package windisk reads Windows disks and volumes: identity, size, bus,
// and which volumes lie on which disk. DiskImager and Clean Install use it
// to list USB sticks and to never touch the disks Windows runs from.
package windisk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/usbstick"
)

const (
	IoctlDiskGetDriveGeometryEx     = 0x000700A0
	IoctlDiskGetLengthInfo          = 0x0007405C
	IoctlVolumeGetVolumeDiskExtents = 0x00560000
	IoctlStorageQueryProperty       = 0x002D1400
)

// BusTypeNames names STORAGE_BUS_TYPE values.
var BusTypeNames = map[uint32]string{
	1: "SCSI", 2: "ATAPI", 3: "ATA", 4: "IEEE 1394", 5: "SSA", 6: "Fibre", 7: "USB",
	8: "RAID", 9: "iSCSI", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 14: "Virtual",
	15: "File-backed virtual", 16: "Storage Spaces", 17: "NVMe", 18: "SCM", 19: "UFS",
}

func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func le64(b []byte) int64  { return int64(binary.LittleEndian.Uint64(b)) }

// Extent is a piece of a volume on a disk.
type Extent struct {
	Disk   int
	Offset int64
	Length int64
}

func OpenDevice(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("opening %s: %w", path, err)
	}
	return h, nil
}

// IOCTL issues a buffered DeviceIoControl, growing the output buffer as needed.
func IOCTL(h windows.Handle, code uint32, in []byte, outSize int) ([]byte, error) {
	for {
		out := make([]byte, outSize)
		var ret uint32
		var inp, outp *byte
		if len(in) > 0 {
			inp = &in[0]
		}
		if len(out) > 0 { // none for controls that return nothing (lock, dismount)
			outp = &out[0]
		}
		err := windows.DeviceIoControl(h, code, inp, uint32(len(in)), outp, uint32(len(out)), &ret, nil)
		if (err == windows.ERROR_INSUFFICIENT_BUFFER || err == windows.ERROR_MORE_DATA) && outSize > 0 && outSize < 64<<20 {
			outSize *= 4
			continue
		}
		if err != nil {
			return nil, err
		}
		return out[:ret], nil
	}
}

func VolumePathRoot(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	if err := windows.GetVolumePathName(p, &buf[0], uint32(len(buf))); err != nil {
		return "", fmt.Errorf("finding volume of %s: %w", path, err)
	}
	return windows.UTF16ToString(buf), nil
}

// VolumeGUIDPath returns \\?\Volume{...}\ for the volume holding path.
func VolumeGUIDPath(path string) (string, error) {
	root, err := VolumePathRoot(path)
	if err != nil {
		return "", err
	}
	p, _ := windows.UTF16PtrFromString(root)
	buf := make([]uint16, 128)
	if err := windows.GetVolumeNameForVolumeMountPoint(p, &buf[0], uint32(len(buf))); err != nil {
		return "", fmt.Errorf("finding volume name of %s: %w", root, err)
	}
	return windows.UTF16ToString(buf), nil
}

func FileSystemOf(root string) (fs, label string, err error) {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", "", err
	}
	lb := make([]uint16, 261)
	fb := make([]uint16, 64)
	var serial, maxComp, flags uint32
	if err := windows.GetVolumeInformation(p, &lb[0], uint32(len(lb)), &serial, &maxComp, &flags, &fb[0], uint32(len(fb))); err != nil {
		return "", "", err
	}
	return windows.UTF16ToString(fb), windows.UTF16ToString(lb), nil
}

func VolumeDiskExtents(guidPath string) ([]Extent, error) {
	h, err := OpenDevice(strings.TrimSuffix(guidPath, `\`), 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	out, err := IOCTL(h, IoctlVolumeGetVolumeDiskExtents, nil, 256)
	if err != nil {
		return nil, err
	}
	if len(out) < 8 {
		return nil, errors.New("short disk extents reply")
	}
	n := int(le32(out))
	var exts []Extent
	for i := 0; i < n && 8+i*24+24 <= len(out); i++ {
		b := out[8+i*24:]
		exts = append(exts, Extent{Disk: int(le32(b)), Offset: le64(b[8:]), Length: le64(b[16:])})
	}
	return exts, nil
}

func VolumeMountPaths(guidPath string) []string {
	p, _ := windows.UTF16PtrFromString(guidPath)
	buf := make([]uint16, 1024)
	var n uint32
	if err := windows.GetVolumePathNamesForVolumeName(p, &buf[0], uint32(len(buf)), &n); err != nil {
		return nil
	}
	var paths []string
	for _, s := range strings.Split(string(utf16.Decode(buf[:n])), "\x00") {
		if s != "" {
			paths = append(paths, s)
		}
	}
	sort.Strings(paths)
	return paths
}

func CString(b []byte, off uint32) string {
	if off == 0 || int(off) >= len(b) {
		return ""
	}
	s := b[off:]
	if i := strings.IndexByte(string(s), 0); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(string(s))
}

// Volume is a volume with any part on a disk.
type Volume struct {
	GUIDPath string
	usbstick.Volume
}

// VolumesTouching lists the volumes with any part on disk n, and whether
// one of them also lies on another disk.
func VolumesTouching(n int) (vols []Volume, spanned bool) {
	buf := make([]uint16, 128)
	fh, err := windows.FindFirstVolume(&buf[0], uint32(len(buf)))
	if err != nil {
		return nil, false
	}
	defer windows.FindVolumeClose(fh)
	for {
		name := windows.UTF16ToString(buf)
		if exts, err := VolumeDiskExtents(name); err == nil {
			on, other := false, false
			for _, e := range exts {
				if e.Disk == n {
					on = true
				} else {
					other = true
				}
			}
			if on {
				v := Volume{GUIDPath: name, Volume: usbstick.Volume{Paths: VolumeMountPaths(name)}}
				v.FileSystem, v.Label, _ = FileSystemOf(name)
				vols = append(vols, v)
				spanned = spanned || other
			}
		}
		if err := windows.FindNextVolume(fh, &buf[0], uint32(len(buf))); err != nil {
			break
		}
	}
	return vols, spanned
}

// Probe reads a disk's identity, size, bus and volumes. It needs no
// partition layout it understands.
func Probe(n int) (d *usbstick.Disk, spanned bool, err error) {
	h, err := OpenDevice(fmt.Sprintf(`\\.\PhysicalDrive%d`, n), windows.GENERIC_READ)
	if err != nil {
		return nil, false, err
	}
	defer windows.CloseHandle(h)
	d = &usbstick.Disk{Number: n}
	q := make([]byte, 12) // StorageDeviceProperty, PropertyStandardQuery
	if out, err := IOCTL(h, IoctlStorageQueryProperty, q, 1024); err == nil && len(out) >= 32 {
		d.Model = strings.TrimSpace(CString(out, le32(out[12:])) + " " + CString(out, le32(out[16:])))
		d.Serial = CString(out, le32(out[24:]))
		d.Bus = BusTypeNames[le32(out[28:])]
		d.Removable = out[10] != 0 // STORAGE_DEVICE_DESCRIPTOR.RemovableMedia
	}
	if geo, err := IOCTL(h, IoctlDiskGetDriveGeometryEx, nil, 256); err == nil && len(geo) >= 32 {
		d.Sector = int(le32(geo[20:]))
		d.Size = le64(geo[24:])
	}
	if li, err := IOCTL(h, IoctlDiskGetLengthInfo, nil, 8); err == nil && len(li) >= 8 {
		d.Size = le64(li)
	}
	vols, spanned := VolumesTouching(n)
	for _, v := range vols {
		d.Volumes = append(d.Volumes, v.Volume)
	}
	return d, spanned, nil
}

// Protected are the disks holding Windows, the given paths, or a page,
// swap or hibernation file: never written, whatever their bus.
func Protected(paths ...string) map[int]bool {
	res := map[int]bool{}
	mark := func(path string) {
		v, err := VolumeGUIDPath(path)
		if err != nil {
			return
		}
		exts, _ := VolumeDiskExtents(v)
		for _, e := range exts {
			res[e.Disk] = true
		}
	}
	if w, err := windows.GetWindowsDirectory(); err == nil {
		mark(w)
	}
	if exe, err := os.Executable(); err == nil {
		mark(exe)
	}
	for _, p := range paths {
		mark(p)
	}
	mask, _ := windows.GetLogicalDrives()
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		for _, f := range []string{"pagefile.sys", "swapfile.sys", "hiberfil.sys"} {
			if _, err := os.Lstat(root + f); err == nil {
				mark(root)
			}
		}
	}
	return res
}

// USBDisks lists the USB disks, each checked for writing an image of
// imageSize bytes (0: any size): Refused says why one may not be written.
// protect are paths whose disks are never written.
func USBDisks(imageSize int64, protect ...string) []usbstick.Disk {
	protected := Protected(protect...)
	var out []usbstick.Disk
	for n := 0; n < 64; n++ {
		d, spanned, err := Probe(n)
		if err != nil || d.Bus != "USB" {
			continue
		}
		d.System = protected[n]
		if err := usbstick.Check(*d, imageSize); err != nil {
			d.Refused = err.Error()
		} else if spanned {
			d.Refused = "a volume on it spans other disks"
		}
		d.ID = usbstick.Fingerprint(*d)
		out = append(out, *d)
	}
	return out
}
