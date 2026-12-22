// Package usbstick writes the restore system's ISO to a USB stick: which
// disks may be written, and the write itself, checked by reading it back.
//
// The rules are strict on purpose. The person asking may know nothing about
// disks, so only a USB disk, not the one Windows runs from, and of a size a
// stick has, is ever offered; and the disk is identified again by its
// fingerprint just before writing, so a renumbered disk is never written.
package usbstick

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unsafe"
)

// MaxSize is the largest disk offered: sticks are smaller; external
// drives, which hold backups and files, are usually larger.
const MaxSize = 256 << 30

// Volume is a file system on a disk, as shown to the person choosing.
type Volume struct {
	Label      string   `json:"label,omitempty"`
	FileSystem string   `json:"fs,omitempty"`
	Paths      []string `json:"paths,omitempty"` // drive letters, mount points
}

// Disk is a disk as the person choosing sees it.
type Disk struct {
	ID     string `json:"id"` // Fingerprint
	Number int    `json:"number"`
	Model  string `json:"model"`
	Serial string `json:"serial,omitempty"`
	Bus    string `json:"bus"`
	Size   int64  `json:"size"`
	Sector int    `json:"sector"`
	// Removable media (a flash drive), not a USB hard disk.
	Removable bool     `json:"removable,omitempty"`
	Volumes   []Volume `json:"volumes,omitempty"`
	// System: Windows, its boot files or its page file are on it.
	System bool `json:"system,omitempty"`
	// Why it cannot be written; empty when it can.
	Refused string `json:"refused,omitempty"`
}

// Check reports why d may not be written for an image of imageSize bytes.
func Check(d Disk, imageSize int64) error {
	switch {
	case d.System:
		return errors.New("Windows runs from this disk")
	case d.Bus != "USB":
		return fmt.Errorf("not a USB disk (%s)", nonEmpty(d.Bus, "unknown connection"))
	case d.Size <= 0:
		return errors.New("no medium in the drive")
	case d.Size > MaxSize:
		return fmt.Errorf("larger than %d GB: probably not a USB stick", MaxSize>>30)
	case imageSize > 0 && d.Size < imageSize:
		return fmt.Errorf("too small: %s is needed", Human(imageSize))
	case d.Sector != 512 && d.Sector != 4096:
		return fmt.Errorf("unusual sector size %d", d.Sector)
	}
	return nil
}

// Fingerprint identifies a disk across renumbering: its model, serial and
// size. The write is refused when the disk at a number no longer has it.
func Fingerprint(d Disk) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", d.Bus, d.Model, d.Serial, d.Size)))
	return hex.EncodeToString(h[:8])
}

// Describe names the disk and what is on it, for the confirmation.
func Describe(d Disk) string {
	s := fmt.Sprintf("%s, %s", nonEmpty(d.Model, "USB disk"), Human(d.Size))
	var on []string
	for _, v := range d.Volumes {
		x := strings.Join(v.Paths, " ")
		if v.Label != "" {
			x = strings.TrimSpace(x + " " + v.Label)
		}
		if x == "" {
			x = nonEmpty(v.FileSystem, "a volume")
		}
		on = append(on, x)
	}
	if len(on) > 0 {
		s += " (" + strings.Join(on, ", ") + ")"
	}
	return s
}

// Human is a size in GB or MB.
func Human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20 || n == 0:
		return fmt.Sprintf("%d MB", n>>20)
	default:
		return fmt.Sprintf("%d KB", n>>10)
	}
}

// ChecksumFor finds name's SHA-256 in a SHA256SUMS file.
func ChecksumFor(sums []byte, name string) ([]byte, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			b, err := hex.DecodeString(f[0])
			if err != nil || len(b) != sha256.Size {
				return nil, fmt.Errorf("bad checksum line for %s", name)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("no checksum for %s", name)
}

// Device is the opened disk.
type Device interface {
	io.ReaderAt
	io.WriterAt
}

// Progress is called with the bytes done of the phase: "write", "verify".
type Progress func(phase string, done, total int64)

const chunk = 1 << 20

// ErrVerify: what was read back is not what was written.
var ErrVerify = errors.New("the stick did not read back what was written: it may be faulty")

// Write copies image (size bytes, SHA-256 want) to dev, then reads it back
// and compares. The image is checked against want first. Writes are whole
// sectors; the last one is padded with zeros.
//
// The first chunk, which holds the image's partition table, is written
// last: until then the stick has no partitions (the caller cleared its
// table), so Windows does not mount the new ones and refuse writes into
// them halfway (seen as a write of 0 bytes at 1 MB).
func Write(ctx context.Context, dev Device, sector int, image io.ReaderAt, size int64, want []byte, p Progress) error {
	if sector <= 0 || chunk%sector != 0 {
		return fmt.Errorf("sector size %d", sector)
	}
	if p == nil {
		p = func(string, int64, int64) {}
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(image, 0, size)); err != nil {
		return fmt.Errorf("reading the image: %w", err)
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return errors.New("the restore system download is damaged; try again")
	}
	buf := Aligned(chunk)
	var offs []int64
	for off := int64(chunk); off < size; off += chunk {
		offs = append(offs, off)
	}
	offs = append(offs, 0)
	var done int64
	for _, off := range offs {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(chunk), size-off)
		if _, err := image.ReadAt(buf[:n], off); err != nil && !(errors.Is(err, io.EOF) && n > 0) {
			return fmt.Errorf("reading the image: %w", err)
		}
		w := roundUp(n, int64(sector))
		clear(buf[n:w])
		if _, err := dev.WriteAt(buf[:w], off); err != nil {
			return fmt.Errorf("writing at %s: %w", Human(off), err)
		}
		done += n
		p("write", done, size)
	}
	if s, ok := dev.(interface{ Sync() error }); ok {
		if err := s.Sync(); err != nil {
			return fmt.Errorf("flushing the stick: %w", err)
		}
	}
	got := Aligned(chunk)
	for off := int64(0); off < size; off += chunk {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(chunk), size-off)
		r := roundUp(n, int64(sector))
		if _, err := dev.ReadAt(got[:r], off); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("reading back at %s: %w", Human(off), err)
		}
		if _, err := image.ReadAt(buf[:n], off); err != nil && !(errors.Is(err, io.EOF) && n > 0) {
			return fmt.Errorf("reading the image: %w", err)
		}
		if !bytes.Equal(got[:n], buf[:n]) {
			return ErrVerify
		}
		p("verify", off+n, size)
	}
	return nil
}

// Align is the memory alignment of Aligned buffers: direct (unbuffered)
// disk I/O needs buffers aligned to the sector size, 4 KB at most.
const Align = 4096

// Aligned returns a zeroed buffer of n bytes starting at an Align boundary.
func Aligned(n int) []byte {
	b := make([]byte, n+Align)
	off := 0
	if r := int(uintptr(unsafe.Pointer(&b[0])) % Align); r != 0 {
		off = Align - r
	}
	return b[off : off+n : off+n]
}

func roundUp(n, m int64) int64 { return (n + m - 1) / m * m }

func nonEmpty(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
