package dimg

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"unsafe"

	"github.com/klauspost/compress/zstd"
)

func addrOf(b []byte) uintptr { return uintptr(unsafe.Pointer(unsafe.SliceData(b))) }

// VerifyResult describes a successfully verified image.
type VerifyResult struct {
	FormatVersion uint32
	Metadata      []byte // raw JSON metadata from the header
	Trailer       Trailer
	FileSize      int64
	SHA256        []byte
	Manifest      Manifest // version 2 images; nil for version 1
}

// ReadMetadata returns the raw JSON metadata of an image without verifying
// the rest of the file.
func ReadMetadata(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, meta, err := readHeader(f)
	return meta, err
}

// ReadMetadataFrom reads the metadata at the start of an image stream.
func ReadMetadataFrom(r io.Reader) ([]byte, error) {
	_, meta, err := readHeader(r)
	return meta, err
}

func readHeader(r io.Reader) (uint32, []byte, error) {
	var pre [preambleLen]byte
	if _, err := io.ReadFull(r, pre[:]); err != nil {
		return 0, nil, fmt.Errorf("%w: reading header: %v", ErrCorrupt, err)
	}
	if string(pre[:8]) != Magic {
		return 0, nil, fmt.Errorf("not a .dimg image (bad magic)")
	}
	ver := binary.LittleEndian.Uint32(pre[8:])
	if ver != 1 && ver != FormatVersion {
		return 0, nil, fmt.Errorf("unsupported .dimg format version %d", ver)
	}
	n := binary.LittleEndian.Uint32(pre[12:])
	if n > maxMetadataLen {
		return 0, nil, fmt.Errorf("%w: metadata length %d", ErrCorrupt, n)
	}
	meta := make([]byte, n)
	if _, err := io.ReadFull(r, meta); err != nil {
		return 0, nil, fmt.Errorf("%w: reading metadata: %v", ErrCorrupt, err)
	}
	return ver, meta, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Verify reads the whole image file, checking the file checksum, every
// record's CRC and that every compressed record decodes to the declared
// length. If out is non-nil the decoded disk data is written to it at each
// record's disk offset (zero records write zeros). progress, if non-nil,
// receives the number of file bytes consumed so far and the file size.
func Verify(path string, out io.WriterAt, progress func(done, total int64)) (*VerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return VerifyStream(f, st.Size(), out, progress)
}

// VerifyStream is Verify for a stream. size is the expected stream length,
// or -1 if unknown; either way the stream must end right after the
// checksum.
func VerifyStream(src io.Reader, size int64, out io.WriterAt, progress func(done, total int64)) (*VerifyResult, error) {
	var open func([]byte) (io.WriterAt, error)
	if out != nil {
		open = func([]byte) (io.WriterAt, error) { return out, nil }
	}
	return VerifyStreamTo(src, size, open, progress)
}

// VerifyStreamTo is VerifyStream where the output is chosen once the
// metadata has been read (open may be nil for no output).
func VerifyStreamTo(src io.Reader, size int64, open func(meta []byte) (io.WriterAt, error), progress func(done, total int64)) (*VerifyResult, error) {
	var (
		err error
		out io.WriterAt
	)
	if size >= 0 && size < preambleLen+recordHeaderLen+sha256.Size {
		return nil, fmt.Errorf("%w: file too small", ErrCorrupt)
	}
	f := src
	h := sha256.New()
	cr := &countingReader{r: bufio.NewReaderSize(f, 8<<20)}
	r := io.TeeReader(cr, h)

	ver, meta, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	if open != nil {
		if out, err = open(meta); err != nil {
			return nil, err
		}
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxChunk*2))
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	var (
		hdr     [recordHeaderLen]byte
		payload = make([]byte, 0, MaxChunk+MaxChunk/8)
		plain   = make([]byte, 0, MaxChunk)
		zeros   []byte
		t       Trailer
		lastRep int64
		man     Manifest
		manEnd  int64 // end of the last manifest entry
		decoded int64 // bytes decompressed so far
	)
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, fmt.Errorf("%w: truncated at byte %d (no end record): %v", ErrCorrupt, cr.n, err)
		}
		typ := hdr[0]
		length := binary.LittleEndian.Uint32(hdr[4:])
		diskOff := int64(binary.LittleEndian.Uint64(hdr[8:]))
		stored := binary.LittleEndian.Uint32(hdr[16:])
		crc := binary.LittleEndian.Uint32(hdr[20:])
		recAt := cr.n - recordHeaderLen

		limit := uint32(MaxChunk)
		if typ == RecEnd {
			limit = maxTrailerLen
		}
		if length > MaxChunk || stored > limit+limit/8 || diskOff < 0 {
			return nil, fmt.Errorf("%w: bad record header at byte %d", ErrCorrupt, recAt)
		}
		payload = payload[:stored]
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("%w: truncated record at byte %d: %v", ErrCorrupt, recAt, err)
		}

		var data []byte
		switch typ {
		case RecEnd:
			if crc32.Checksum(payload, castagnoli) != crc {
				return nil, fmt.Errorf("%w: end record checksum mismatch", ErrCorrupt)
			}
			if err := json.Unmarshal(payload, &t); err != nil {
				return nil, fmt.Errorf("%w: bad trailer: %v", ErrCorrupt, err)
			}
			want := h.Sum(nil)
			var got [sha256.Size]byte
			if _, err := io.ReadFull(cr, got[:]); err != nil {
				return nil, fmt.Errorf("%w: missing file checksum", ErrCorrupt)
			}
			if !bytes.Equal(want, got[:]) {
				return nil, fmt.Errorf("%w: file SHA-256 mismatch", ErrCorrupt)
			}
			var extra [1]byte
			if n, _ := io.ReadFull(cr, extra[:]); n != 0 || (size >= 0 && cr.n != size) {
				return nil, fmt.Errorf("%w: unexpected bytes after end of image", ErrCorrupt)
			}
			if progress != nil {
				progress(cr.n, cr.n)
			}
			if ver >= 2 && !man.sorted() {
				return nil, fmt.Errorf("%w: manifest entries out of order", ErrCorrupt)
			}
			return &VerifyResult{FormatVersion: ver, Metadata: meta, Trailer: t, FileSize: cr.n, SHA256: want, Manifest: man}, nil
		case RecManifest:
			if ver < 2 || stored != length || diskOff != 0 || crc32.Checksum(payload, castagnoli) != crc {
				return nil, fmt.Errorf("%w: bad manifest record at byte %d", ErrCorrupt, recAt)
			}
			m, err := decodePieces(payload)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
			}
			for _, p := range m { // checked as they arrive, so a bad list fails early
				if p.Off < manEnd || p.Len == 0 || p.Len > Grid || p.Off/Grid != (p.Off+int64(p.Len)-1)/Grid {
					return nil, fmt.Errorf("%w: bad manifest entry at disk offset %d", ErrCorrupt, p.Off)
				}
				manEnd = p.Off + int64(p.Len)
			}
			if open != nil { // only a restore needs the list; a check alone keeps no per-piece memory
				man = append(man, m...)
			}
			continue
		case RecZero:
			if stored != 0 {
				return nil, fmt.Errorf("%w: zero record with payload at byte %d", ErrCorrupt, recAt)
			}
			if out != nil {
				if len(zeros) < int(length) {
					zeros = make([]byte, MaxChunk)
				}
				data = zeros[:length]
			}
		case RecRaw:
			if stored != length {
				return nil, fmt.Errorf("%w: raw record length mismatch at byte %d", ErrCorrupt, recAt)
			}
			data = payload
		case RecZstd:
			data, err = dec.DecodeAll(payload, plain[:0])
			if err != nil {
				return nil, fmt.Errorf("%w: record at byte %d does not decompress: %v", ErrCorrupt, recAt, err)
			}
			if len(data) != int(length) {
				return nil, fmt.Errorf("%w: record at byte %d decompressed to %d bytes, want %d", ErrCorrupt, recAt, len(data), length)
			}
			// Zeros have their own record; data that shrinks more than this
			// over a whole image is made to cost the checker time.
			if decoded += int64(len(data)); decoded > MaxRatio*cr.n+ratioSlack {
				return nil, fmt.Errorf("%w: compressed more than %d:1 (record at byte %d)", ErrCorrupt, MaxRatio, recAt)
			}
		default:
			return nil, fmt.Errorf("%w: unknown record type %d at byte %d", ErrCorrupt, typ, recAt)
		}
		if typ != RecZero && crc32.Checksum(data, castagnoli) != crc {
			return nil, fmt.Errorf("%w: CRC mismatch for disk offset %d (record at byte %d)", ErrCorrupt, diskOff, recAt)
		}
		if out != nil {
			if _, err := out.WriteAt(data, diskOff); err != nil {
				return nil, fmt.Errorf("writing disk offset %d: %w", diskOff, err)
			}
		}
		if progress != nil && cr.n-lastRep >= 64<<20 {
			lastRep = cr.n
			progress(cr.n, size)
		}
	}
}
