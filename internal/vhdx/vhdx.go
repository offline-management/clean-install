// Package vhdx writes dynamic VHDX virtual disks (MS-VHDX v1) that Windows
// can attach directly. Data is written once at any disk offset; blocks that
// are never written (or only receive zeros) stay unallocated and read as
// zeros.
package vhdx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"unicode/utf16"

	"crypto/rand"
)

const (
	// BlockSize is the payload block size. Small blocks keep the file close
	// to the amount of data actually present.
	BlockSize = 2 << 20

	mb            = 1 << 20
	logOffset     = 1 * mb
	logLength     = 1 * mb
	metaOffset    = 2 * mb
	metaLength    = 1 * mb
	batOffset     = 3 * mb
	stateNotThere = 0
	stateFull     = 6
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// GUIDs from the specification (string form; stored mixed-endian).
var (
	guidBAT          = mustGUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
	guidMetadata     = mustGUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")
	guidFileParams   = mustGUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
	guidDiskSize     = mustGUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
	guidDiskID       = mustGUID("BECA12AB-B2E6-4523-93EF-C309E000C746")
	guidLogicalSect  = mustGUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
	guidPhysicalSect = mustGUID("CDA348C7-445D-4471-9CC9-E9885251C556")
)

// Writer builds a VHDX file. It is not safe for concurrent use.
type Writer struct {
	f          *os.File
	size       int64
	chunkRatio int64
	bat        []uint64
	next       int64 // file offset of the next new block
	closed     bool
}

// Create starts a VHDX of the given virtual size at path.
func Create(path string, size int64, logicalSector, physicalSector uint32) (*Writer, error) {
	if logicalSector != 512 && logicalSector != 4096 {
		return nil, fmt.Errorf("vhdx: logical sector size %d not supported", logicalSector)
	}
	if physicalSector != 512 && physicalSector != 4096 {
		physicalSector = 4096
	}
	if size <= 0 || size%int64(logicalSector) != 0 || size > 64<<40 {
		return nil, fmt.Errorf("vhdx: invalid disk size %d", size)
	}
	chunkRatio := (int64(1) << 23) * int64(logicalSector) / BlockSize
	blocks := (size + BlockSize - 1) / BlockSize
	entries := blocks + (blocks-1)/chunkRatio
	batLen := roundMB(entries * 8)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	w := &Writer{f: f, size: size, chunkRatio: chunkRatio, bat: make([]uint64, entries), next: batOffset + batLen}
	if err := w.writeFixed(logicalSector, physicalSector, batLen); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return w, nil
}

func roundMB(n int64) int64 { return (n + mb - 1) / mb * mb }

func (w *Writer) writeFixed(lss, pss uint32, batLen int64) error {
	// File type identifier.
	id := make([]byte, 64<<10)
	copy(id, "vhdxfile")
	for i, c := range utf16.Encode([]rune("offline.management DiskImager")) {
		binary.LittleEndian.PutUint16(id[8+2*i:], c)
	}
	if _, err := w.f.WriteAt(id, 0); err != nil {
		return err
	}
	// Headers. Both are valid; the second has the higher sequence number.
	fileWrite, dataWrite := randomGUID(), randomGUID()
	for i, off := range []int64{64 << 10, 128 << 10} {
		h := make([]byte, 4<<10)
		copy(h, "head")
		binary.LittleEndian.PutUint64(h[8:], uint64(i+1))
		copy(h[16:], fileWrite[:])
		copy(h[32:], dataWrite[:])
		// LogGuid (h[48:64]) stays zero: there is nothing to replay.
		binary.LittleEndian.PutUint16(h[64:], 0) // log version
		binary.LittleEndian.PutUint16(h[66:], 1) // version
		binary.LittleEndian.PutUint32(h[68:], logLength)
		binary.LittleEndian.PutUint64(h[72:], logOffset)
		binary.LittleEndian.PutUint32(h[4:], crc32.Checksum(h, crcTable))
		if _, err := w.f.WriteAt(h, off); err != nil {
			return err
		}
	}
	// Region tables.
	rt := make([]byte, 64<<10)
	copy(rt, "regi")
	binary.LittleEndian.PutUint32(rt[8:], 2)
	putRegion := func(at int, g [16]byte, off, length int64) {
		copy(rt[at:], g[:])
		binary.LittleEndian.PutUint64(rt[at+16:], uint64(off))
		binary.LittleEndian.PutUint32(rt[at+24:], uint32(length))
		binary.LittleEndian.PutUint32(rt[at+28:], 1) // required
	}
	putRegion(16, guidBAT, batOffset, batLen)
	putRegion(48, guidMetadata, metaOffset, metaLength)
	binary.LittleEndian.PutUint32(rt[4:], crc32.Checksum(rt, crcTable))
	for _, off := range []int64{192 << 10, 256 << 10} {
		if _, err := w.f.WriteAt(rt, off); err != nil {
			return err
		}
	}
	// Log region: zeros (written so the file has no hole there).
	if _, err := w.f.WriteAt(make([]byte, logLength), logOffset); err != nil {
		return err
	}
	// Metadata region.
	md := make([]byte, metaLength)
	copy(md, "metadata")
	const (
		isVirtualDisk = 2
		isRequired    = 4
	)
	diskID := randomGUID()
	items := []struct {
		id    [16]byte
		flags uint32
		data  []byte
	}{
		{guidFileParams, isRequired, le32s(BlockSize, 0)},
		{guidDiskSize, isVirtualDisk | isRequired, le64(uint64(w.size))},
		{guidDiskID, isVirtualDisk | isRequired, diskID[:]},
		{guidLogicalSect, isVirtualDisk | isRequired, le32s(lss)},
		{guidPhysicalSect, isVirtualDisk | isRequired, le32s(pss)},
	}
	binary.LittleEndian.PutUint16(md[10:], uint16(len(items)))
	dataAt := 64 << 10
	for i, it := range items {
		e := md[32+32*i:]
		copy(e, it.id[:])
		binary.LittleEndian.PutUint32(e[16:], uint32(dataAt))
		binary.LittleEndian.PutUint32(e[20:], uint32(len(it.data)))
		binary.LittleEndian.PutUint32(e[24:], it.flags)
		copy(md[dataAt:], it.data)
		dataAt += 64 // keep items apart
	}
	_, err := w.f.WriteAt(md, metaOffset)
	return err
}

// WriteAt writes disk data at a virtual disk offset.
func (w *Writer) WriteAt(p []byte, off int64) (int, error) {
	if w.closed {
		return 0, errors.New("vhdx: writer closed")
	}
	if off < 0 || off+int64(len(p)) > w.size {
		return 0, fmt.Errorf("vhdx: write at %d+%d is outside the %d-byte disk", off, len(p), w.size)
	}
	done := 0
	for done < len(p) {
		pos := off + int64(done)
		blk := pos / BlockSize
		in := pos % BlockSize
		n := int(min(int64(len(p)-done), BlockSize-in))
		span := p[done : done+n]
		idx := blk + blk/w.chunkRatio
		e := w.bat[idx]
		if e&7 != stateFull {
			if allZero(span) {
				done += n
				continue // unallocated blocks read as zeros
			}
			e = uint64(w.next/mb)<<20 | stateFull
			w.bat[idx] = e
			w.next += BlockSize
		}
		fileOff := int64(e>>20)*mb + in
		if _, err := w.f.WriteAt(span, fileOff); err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}

// ReadAt reads back disk data written so far (unwritten blocks read as
// zeros).
func (w *Writer) ReadAt(p []byte, off int64) (int, error) {
	if w.closed {
		return 0, errors.New("vhdx: writer closed")
	}
	if off < 0 || off+int64(len(p)) > w.size {
		return 0, fmt.Errorf("vhdx: read at %d+%d is outside the %d-byte disk", off, len(p), w.size)
	}
	done := 0
	for done < len(p) {
		pos := off + int64(done)
		blk, in := pos/BlockSize, pos%BlockSize
		n := int(min(int64(len(p)-done), BlockSize-in))
		span := p[done : done+n]
		if e := w.bat[blk+blk/w.chunkRatio]; e&7 != stateFull {
			clear(span)
		} else if _, err := w.f.ReadAt(span, int64(e>>20)*mb+in); err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}

// Close writes the block allocation table and closes the file.
func (w *Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	buf := make([]byte, len(w.bat)*8)
	for i, e := range w.bat {
		binary.LittleEndian.PutUint64(buf[8*i:], e)
	}
	_, err := w.f.WriteAt(buf, batOffset)
	if err == nil {
		err = w.f.Truncate(w.next) // a trailing unwritten block still exists
	}
	if err == nil {
		err = w.f.Sync()
	}
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Abort closes and deletes the unfinished file.
func (w *Writer) Abort() {
	if !w.closed {
		w.closed = true
		w.f.Close()
	}
	os.Remove(w.f.Name())
}

// FileSize is the size the finished file will have.
func (w *Writer) FileSize() int64 { return w.next }

func allZero(b []byte) bool {
	for len(b) >= 8 {
		if binary.LittleEndian.Uint64(b) != 0 {
			return false
		}
		b = b[8:]
	}
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func le32s(v ...uint32) []byte {
	b := make([]byte, 4*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b
}

func le64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }

func randomGUID() [16]byte {
	var g [16]byte
	rand.Read(g[:])
	g[7] = g[7]&0x0f | 0x40 // version 4 (byte 7 is the high byte of Data3)
	g[8] = g[8]&0x3f | 0x80
	return g
}

// mustGUID parses a GUID string into its on-disk (mixed-endian) form.
func mustGUID(s string) [16]byte {
	var b [16]byte
	var hex []byte
	for _, c := range []byte(s) {
		if c != '-' {
			hex = append(hex, c)
		}
	}
	if len(hex) != 32 {
		panic("bad GUID " + s)
	}
	var raw [16]byte
	for i := range 16 {
		fmt.Sscanf(string(hex[2*i:2*i+2]), "%02x", &raw[i])
	}
	// Data1 (4), Data2 (2), Data3 (2) little-endian; Data4 as is.
	b[0], b[1], b[2], b[3] = raw[3], raw[2], raw[1], raw[0]
	b[4], b[5] = raw[5], raw[4]
	b[6], b[7] = raw[7], raw[6]
	copy(b[8:], raw[8:])
	return b
}
