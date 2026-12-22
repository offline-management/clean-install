package main

import (
	"errors"
	"fmt"
	"strings"

	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/usbstick"
)

// chooseDisk picks the PC's own disk in Windows PE: the disk the stick
// erases. It must be the disk Clean Install saw Windows on: the same size
// and, when both report one, the same serial number, and not a USB disk.
// If the serial is not reported in Windows PE, the size must single it out
// among the PC's disks. Anything else is refused: a wrong guess would erase
// someone's other disk. Serials are compared as sameSerial does.
func chooseDisk(want api.CIDisk, disks []usbstick.Disk) (int, error) {
	if want.Size <= 0 {
		return -1, errors.New("the stick does not say which disk is this PC's")
	}
	var bySerial, bySize []usbstick.Disk
	for _, d := range disks {
		if d.Bus == "USB" || d.Size != want.Size {
			continue
		}
		bySize = append(bySize, d)
		if sameSerial(d.Serial, want.Serial) {
			bySerial = append(bySerial, d)
		}
	}
	switch {
	case len(bySerial) == 1:
		return bySerial[0].Number, nil
	case len(bySerial) > 1:
		return -1, errors.New("two disks have the serial number of this PC's disk")
	case len(bySize) == 1 && (normSerial(want.Serial) == "" || normSerial(bySize[0].Serial) == ""):
		return bySize[0].Number, nil
	case len(bySize) == 1:
		return -1, fmt.Errorf("the disk of this size has another serial number (%s, not %s): this stick was made for another PC", normSerial(bySize[0].Serial), normSerial(want.Serial))
	case len(bySize) > 1:
		return -1, errors.New("several disks are the size of this PC's disk, and their serial numbers don't tell which")
	}
	return -1, fmt.Errorf("no disk is the size of this PC's disk (%s): this stick was made for another PC", usbstick.Human(want.Size))
}

// sameSerial compares disk serial numbers as Windows reports them, which
// varies: NVMe serials come padded with spaces, and with the namespace
// after an underscore ("S5GX…          _00000001."), depending on the
// driver. Equal after normSerial, or equal up to an underscore.
func sameSerial(a, b string) bool {
	a, b = normSerial(a), normSerial(b)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	return strings.HasPrefix(b, a+"_")
}

// normSerial drops spaces and a trailing dot.
func normSerial(s string) string {
	return strings.TrimRight(strings.Join(strings.Fields(s), ""), ".")
}
