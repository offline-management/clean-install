// Package gpt reads and rewrites GUID partition tables on a disk (or a
// disk image file): enough to fit a restored disk to a disk of another
// size and to move a partition.
package gpt

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"unicode/utf16"
)

// Disk is what a table is read from and written to.
type Disk interface {
	io.ReaderAt
	io.WriterAt
}

// Entry is a partition.
type Entry struct {
	Type, ID   [16]byte
	First      uint64 // first LBA
	Last       uint64 // last LBA, inclusive
	Attributes uint64
	Name       string
	raw        []byte
}

// Used reports whether the entry describes a partition.
func (e *Entry) Used() bool { return e.Type != [16]byte{} }

// Table is a disk's GPT.
type Table struct {
	SectorSize   int64
	DiskSectors  int64 // of the disk the table is on
	header       []byte
	EntriesLBA   uint64
	NumEntries   uint32
	EntrySize    uint32
	FirstUsable  uint64
	LastUsable   uint64
	Entries      []Entry // all slots, used or not
	entriesBytes int64
}

// RecoveryType is the GPT type of a Windows recovery (WinRE) partition.
var RecoveryType = guid("de94bba4-06d1-4d40-a16a-bfd50179d6ac")

// ESPType is the GPT type of an EFI system partition.
var ESPType = guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")

// BasicDataType is the GPT type of a Windows data (NTFS, FAT) partition.
var BasicDataType = guid("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")

// guid parses a GUID in its text form into GPT (mixed-endian) bytes.
func guid(s string) (g [16]byte) {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '-' {
			continue
		}
		var v byte
		fmt.Sscanf(s[i:i+2], "%02x", &v)
		b = append(b, v)
		i++
	}
	copy(g[:], b)
	g[0], g[1], g[2], g[3] = g[3], g[2], g[1], g[0]
	g[4], g[5] = g[5], g[4]
	g[6], g[7] = g[7], g[6]
	return g
}

// Read reads the primary GPT of a disk of diskSize bytes.
func Read(d Disk, sectorSize, diskSize int64) (*Table, error) {
	h := make([]byte, sectorSize)
	if _, err := d.ReadAt(h, sectorSize); err != nil {
		return nil, fmt.Errorf("reading the partition table: %w", err)
	}
	if string(h[:8]) != "EFI PART" {
		return nil, errors.New("no GPT partition table at the start of the disk")
	}
	hs := binary.LittleEndian.Uint32(h[12:])
	if hs < 92 || int64(hs) > sectorSize {
		return nil, errors.New("bad GPT header size")
	}
	t := &Table{SectorSize: sectorSize, DiskSectors: diskSize / sectorSize, header: h[:hs]}
	if crcOf(t.header, 16) != binary.LittleEndian.Uint32(h[16:]) {
		return nil, errors.New("GPT header checksum mismatch")
	}
	t.FirstUsable = binary.LittleEndian.Uint64(h[40:])
	t.LastUsable = binary.LittleEndian.Uint64(h[48:])
	t.EntriesLBA = binary.LittleEndian.Uint64(h[72:])
	t.NumEntries = binary.LittleEndian.Uint32(h[80:])
	t.EntrySize = binary.LittleEndian.Uint32(h[84:])
	if t.EntrySize < 128 || t.NumEntries == 0 || t.NumEntries > 1024 {
		return nil, errors.New("bad GPT entry array")
	}
	t.entriesBytes = int64(t.NumEntries) * int64(t.EntrySize)
	raw := make([]byte, t.entriesBytes)
	if _, err := d.ReadAt(raw, int64(t.EntriesLBA)*sectorSize); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(raw) != binary.LittleEndian.Uint32(h[88:]) {
		return nil, errors.New("GPT partition entries checksum mismatch")
	}
	for i := uint32(0); i < t.NumEntries; i++ {
		b := raw[i*t.EntrySize : (i+1)*t.EntrySize]
		e := Entry{First: binary.LittleEndian.Uint64(b[32:]), Last: binary.LittleEndian.Uint64(b[40:]),
			Attributes: binary.LittleEndian.Uint64(b[48:]), raw: append([]byte(nil), b...)}
		copy(e.Type[:], b[0:16])
		copy(e.ID[:], b[16:32])
		u := make([]uint16, 36)
		for j := range u {
			u[j] = binary.LittleEndian.Uint16(b[56+2*j:])
		}
		e.Name = string(utf16.Decode(u16bytes(u)))
		t.Entries = append(t.Entries, e)
	}
	return t, nil
}

func u16bytes(u []uint16) []uint16 {
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return u
}

func crcOf(header []byte, crcAt int) uint32 {
	c := append([]byte(nil), header...)
	binary.LittleEndian.PutUint32(c[crcAt:], 0)
	return crc32.ChecksumIEEE(c)
}

// entrySectors is the number of sectors the entry array takes.
func (t *Table) entrySectors() uint64 {
	return uint64((t.entriesBytes + t.SectorSize - 1) / t.SectorSize)
}

// Last returns the used entry that ends last on the disk.
func (t *Table) Last() *Entry {
	var last *Entry
	for i := range t.Entries {
		if e := &t.Entries[i]; e.Used() && (last == nil || e.Last > last.Last) {
			last = e
		}
	}
	return last
}

// Fit rewrites the table for a disk of diskSize bytes: the usable area
// ends before a new backup table at the end of the disk. All partitions
// must fit.
func (t *Table) Fit(diskSize int64) error {
	t.DiskSectors = diskSize / t.SectorSize
	lastUsable := uint64(t.DiskSectors) - 1 - t.entrySectors() - 1
	if l := t.Last(); l != nil && l.Last > lastUsable {
		return fmt.Errorf("partition %q ends past the end of a %d-byte disk", l.Name, diskSize)
	}
	t.LastUsable = lastUsable
	return nil
}

// Move relocates a partition's data to start at LBA first and updates
// its entry. Overlapping moves are copied in the safe direction.
func (t *Table) Move(d Disk, e *Entry, first uint64) error {
	n := e.Last - e.First + 1
	if first < t.FirstUsable || first+n-1 > t.LastUsable {
		return errors.New("the new place is outside the disk's usable area")
	}
	for i := range t.Entries {
		o := &t.Entries[i]
		if o != e && o.Used() && first <= o.Last && o.First <= first+n-1 {
			return fmt.Errorf("the new place overlaps partition %q", o.Name)
		}
	}
	const chunk = 4 << 20
	buf := make([]byte, chunk)
	src, dst, size := int64(e.First)*t.SectorSize, int64(first)*t.SectorSize, int64(n)*t.SectorSize
	copyAt := func(off int64) error {
		l := min(chunk, size-off)
		if _, err := d.ReadAt(buf[:l], src+off); err != nil {
			return err
		}
		_, err := d.WriteAt(buf[:l], dst+off)
		return err
	}
	if dst > src {
		for off := (size - 1) / chunk * chunk; off >= 0; off -= chunk {
			if err := copyAt(off); err != nil {
				return err
			}
		}
	} else {
		for off := int64(0); off < size; off += chunk {
			if err := copyAt(off); err != nil {
				return err
			}
		}
	}
	e.First, e.Last = first, first+n-1
	return nil
}

// NewIDs gives the disk and each partition a new random GUID, so that a
// copy of a disk can be online next to the disk itself (Windows keeps a
// disk whose GUID it already knows offline). Write saves them.
func (t *Table) NewIDs() {
	newGUID(t.header[56:72])
	for i := range t.Entries {
		if t.Entries[i].Used() {
			newGUID(t.Entries[i].ID[:])
		}
	}
}

// newGUID fills b (16 bytes, GPT's mixed-endian order) with a random
// version 4 GUID.
func newGUID(b []byte) {
	rand.Read(b)
	b[7] = b[7]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
}

// Write writes the protective MBR's size, the primary table and the
// backup table at the end of the disk.
func (t *Table) Write(d Disk) error {
	raw := make([]byte, t.entriesBytes)
	for i, e := range t.Entries {
		b := raw[uint32(i)*t.EntrySize : uint32(i+1)*t.EntrySize]
		copy(b, e.raw)
		copy(b[0:16], e.Type[:])
		copy(b[16:32], e.ID[:])
		binary.LittleEndian.PutUint64(b[32:], e.First)
		binary.LittleEndian.PutUint64(b[40:], e.Last)
		binary.LittleEndian.PutUint64(b[48:], e.Attributes)
	}
	last := uint64(t.DiskSectors) - 1
	backupEntries := last - t.entrySectors()
	ecrc := crc32.ChecksumIEEE(raw)

	header := func(my, alt, entries uint64) []byte {
		h := append([]byte(nil), t.header...)
		binary.LittleEndian.PutUint64(h[24:], my)
		binary.LittleEndian.PutUint64(h[32:], alt)
		binary.LittleEndian.PutUint64(h[48:], t.LastUsable)
		binary.LittleEndian.PutUint64(h[72:], entries)
		binary.LittleEndian.PutUint32(h[88:], ecrc)
		binary.LittleEndian.PutUint32(h[16:], crcOf(h, 16))
		sec := make([]byte, t.SectorSize)
		copy(sec, h)
		return sec
	}
	// Backup first: if writing stops halfway, the old primary still
	// describes a disk whose partitions are where they were.
	if _, err := d.WriteAt(raw, int64(backupEntries)*t.SectorSize); err != nil {
		return err
	}
	if _, err := d.WriteAt(header(last, 1, backupEntries), int64(last)*t.SectorSize); err != nil {
		return err
	}
	if _, err := d.WriteAt(raw, int64(t.EntriesLBA)*t.SectorSize); err != nil {
		return err
	}
	if _, err := d.WriteAt(header(1, last, t.EntriesLBA), t.SectorSize); err != nil {
		return err
	}
	// Protective MBR: the GPT partition covers the whole disk (capped).
	mbr := make([]byte, 512)
	if _, err := d.ReadAt(mbr, 0); err != nil {
		return err
	}
	if mbr[510] == 0x55 && mbr[511] == 0xAA && mbr[446+4] == 0xEE {
		binary.LittleEndian.PutUint32(mbr[446+12:], uint32(min(uint64(t.DiskSectors)-1, 0xFFFFFFFF)))
		if _, err := d.WriteAt(mbr, 0); err != nil {
			return err
		}
	}
	return nil
}
