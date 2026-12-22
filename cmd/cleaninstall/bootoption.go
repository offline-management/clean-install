package main

import (
	"encoding/binary"
	"unicode/utf16"
)

// stickBootNumber is the Boot#### entry Clean Install writes for the stick.
// shortcut: a fixed number, overwritten each time; it would clobber another
// program's Boot0C1E, which nothing known uses. Upgrade: pick a free number
// from the Boot#### variables if that ever happens.
const stickBootNumber = 0x0C1E

// loadOption is a UEFI EFI_LOAD_OPTION that starts file (such as
// \EFI\BOOT\BOOTX64.EFI) from an MBR partition, found by the disk's
// signature: a short-form device path (an HD node first), as Windows uses
// for its own entries, so the firmware finds the stick on any port.
func loadOption(desc string, part uint32, startLBA, sectors uint64, mbrSig uint32, file string) []byte {
	le := binary.LittleEndian
	hd := make([]byte, 42)
	hd[0], hd[1] = 4, 1 // media device path, hard drive
	le.PutUint16(hd[2:], 42)
	le.PutUint32(hd[4:], part)
	le.PutUint64(hd[8:], startLBA)
	le.PutUint64(hd[16:], sectors)
	le.PutUint32(hd[24:], mbrSig) // signature[16]: an MBR's is its first 4 bytes
	hd[40], hd[41] = 1, 1         // MBR partition format, 32-bit MBR signature

	name := utf16z(file)
	fp := make([]byte, 4+len(name))
	fp[0], fp[1] = 4, 4 // media device path, file path
	le.PutUint16(fp[2:], uint16(len(fp)))
	copy(fp[4:], name)

	end := []byte{0x7f, 0xff, 4, 0}
	paths := append(append(hd, fp...), end...)

	d := utf16z(desc)
	b := make([]byte, 6, 6+len(d)+len(paths))
	le.PutUint32(b, 1) // LOAD_OPTION_ACTIVE
	le.PutUint16(b[4:], uint16(len(paths)))
	return append(append(b, d...), paths...)
}

// utf16z is s as NUL-terminated UTF-16LE.
func utf16z(s string) []byte {
	u := append(utf16.Encode([]rune(s)), 0)
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}
