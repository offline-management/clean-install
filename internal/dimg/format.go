// Package dimg implements the .dimg disk image container: a header with
// JSON metadata, a stream of records addressed by absolute disk byte offset,
// and a trailer protected by a SHA-256 of the whole file.
//
// See FORMAT.md at the repository root for the byte-level layout.
package dimg

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"time"
)

const (
	// Magic identifies a .dimg file. The CR LF / ^Z / LF bytes detect
	// accidental text-mode transfers, as in PNG.
	Magic = "DIMG\r\n\x1a\n"
	// FormatVersion is the container version written by this package.
	// Version 2 adds manifest records; readers accept 1 and 2.
	FormatVersion = 2
	// MaxChunk is the largest number of disk bytes a single record covers.
	MaxChunk = 4 << 20
	// MaxRatio is the most an image's compressed records may shrink, over
	// the whole file (all-zero pieces are stored as zero records, not
	// compressed). Real disks average a few to one.
	MaxRatio = 256
	// ratioSlack is decoded without counting toward MaxRatio: a disk's
	// first pieces (partition tables, boot areas) are mostly zeros.
	ratioSlack = 1 << 30

	preambleLen     = 16
	recordHeaderLen = 32
	maxMetadataLen  = 16 << 20
	maxTrailerLen   = 1 << 20
)

// Record types.
const (
	RecZstd byte = 1 // payload is a zstd frame of Length bytes of disk data
	RecRaw  byte = 2 // payload is Length bytes of disk data, uncompressed
	RecZero byte = 3 // Length bytes of zeros, no payload
	// RecManifest payload is Length bytes of 32-byte manifest entries
	// (version 2). Disk offset is 0. All of them precede the end record.
	RecManifest byte = 4
	RecEnd      byte = 0xFF // payload is the JSON Trailer; a SHA-256 follows
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Trailer summarizes a completed image. It is stored in the END record.
type Trailer struct {
	Records       int64     `json:"records"`
	CapturedBytes int64     `json:"capturedBytes"` // disk bytes covered by all records
	ZeroBytes     int64     `json:"zeroBytes"`     // of which stored as zero records
	StoredBytes   int64     `json:"storedBytes"`   // payload bytes in the file
	FinishedUTC   time.Time `json:"finishedUtc"`
}

// Sink is where a Writer sends the image bytes.
type Sink interface {
	io.Writer
	// Commit is called once after the last byte; the image is complete
	// only if it returns nil.
	Commit() error
	// Abort discards everything written. It may be called after a failed Commit.
	Abort()
}

// fileSink writes to path+".partial" and renames it to path on Commit.
type fileSink struct {
	path, partial string
	f             *os.File
}

func (s *fileSink) Write(p []byte) (int, error) { return s.f.Write(p) }

func (s *fileSink) Commit() error {
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("flushing image to disk: %w", err)
	}
	if err := s.f.Close(); err != nil {
		return err
	}
	s.f = nil
	os.Remove(s.path)
	return os.Rename(s.partial, s.path)
}

func (s *fileSink) Abort() {
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
	os.Remove(s.partial)
}

// NewFileSink returns a Sink that writes path atomically: the data goes to
// path+".partial", which is renamed to path only after a successful Commit.
func NewFileSink(path string) (Sink, error) {
	partial := path + ".partial"
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &fileSink{path: path, partial: partial, f: f}, nil
}

// Writer produces a .dimg stream. It is not safe for concurrent use.
type Writer struct {
	sink Sink
	bw   *bufio.Writer
	h    hash.Hash
	w    io.Writer
	n    int64
	t    Trailer
	hdr  [recordHeaderLen]byte
	done bool
	man  Manifest
	sum  []byte
}

// Manifest returns the pieces captured so far, sorted (after Finish: the
// complete manifest).
func (w *Writer) Manifest() Manifest {
	sort.Slice(w.man, func(i, j int) bool { return w.man[i].Off < w.man[j].Off })
	return w.man
}

// SHA256 is the image file's checksum, available after Finish.
func (w *Writer) SHA256() []byte { return w.sum }

type countWriter struct {
	w io.Writer
	n *int64
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	*c.n += int64(n)
	return n, err
}

// Create writes an image to a local file (see NewFileSink).
func Create(path string, metadata []byte) (*Writer, error) {
	s, err := NewFileSink(path)
	if err != nil {
		return nil, err
	}
	return NewWriter(s, metadata)
}

// NewWriter starts an image on sink and writes the header with metadata.
func NewWriter(sink Sink, metadata []byte) (*Writer, error) {
	if len(metadata) > maxMetadataLen {
		sink.Abort()
		return nil, errors.New("dimg: metadata too large")
	}
	w := &Writer{sink: sink, h: sha256.New()}
	w.bw = bufio.NewWriterSize(countWriter{sink, &w.n}, 8<<20)
	w.w = io.MultiWriter(w.bw, w.h)

	var pre [preambleLen]byte
	copy(pre[:8], Magic)
	binary.LittleEndian.PutUint32(pre[8:], FormatVersion)
	binary.LittleEndian.PutUint32(pre[12:], uint32(len(metadata)))
	if _, err := w.w.Write(pre[:]); err != nil {
		w.Abort()
		return nil, err
	}
	if _, err := w.w.Write(metadata); err != nil {
		w.Abort()
		return nil, err
	}
	return w, nil
}

func (w *Writer) writeRecord(typ byte, diskOff int64, length uint32, crc uint32, payload []byte) error {
	h := w.hdr[:]
	clear(h)
	h[0] = typ
	binary.LittleEndian.PutUint32(h[4:], length)
	binary.LittleEndian.PutUint64(h[8:], uint64(diskOff))
	binary.LittleEndian.PutUint32(h[16:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(h[20:], crc)
	if _, err := w.w.Write(h); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.w.Write(payload); err != nil {
			return err
		}
	}
	if typ != RecEnd && typ != RecManifest {
		w.t.Records++
		w.t.CapturedBytes += int64(length)
		w.t.StoredBytes += int64(len(payload))
		if typ == RecZero {
			w.t.ZeroBytes += int64(length)
		}
	}
	return nil
}

// Finish writes the END record and the stream checksum, flushes and commits
// the sink. It returns the trailer and the total image size in bytes.
func (w *Writer) Finish() (Trailer, int64, error) {
	if w.done {
		return Trailer{}, 0, errors.New("dimg: writer closed")
	}
	fail := func(err error) (Trailer, int64, error) {
		w.Abort()
		return Trailer{}, 0, err
	}
	man := w.Manifest()
	for len(man) > 0 {
		n := min(len(man), MaxChunk/pieceLen)
		b := encodePieces(man[:n])
		if err := w.writeRecord(RecManifest, 0, uint32(len(b)), crc32.Checksum(b, castagnoli), b); err != nil {
			return fail(err)
		}
		man = man[n:]
	}
	w.t.FinishedUTC = time.Now().UTC().Truncate(time.Second)
	tj, err := json.Marshal(w.t)
	if err != nil {
		return fail(err)
	}
	if err := w.writeRecord(RecEnd, 0, 0, crc32.Checksum(tj, castagnoli), tj); err != nil {
		return fail(err)
	}
	w.sum = w.h.Sum(nil)
	if _, err := w.bw.Write(w.sum); err != nil {
		return fail(err)
	}
	if err := w.bw.Flush(); err != nil {
		return fail(err)
	}
	if err := w.sink.Commit(); err != nil {
		return fail(err)
	}
	w.done = true
	return w.t, w.n, nil
}

// Abort discards the image.
func (w *Writer) Abort() {
	if w.done {
		return
	}
	w.done = true
	w.sink.Abort()
}
