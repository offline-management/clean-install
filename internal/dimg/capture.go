package dimg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Extent is a contiguous range of disk bytes to capture.
type Extent struct {
	Src     io.ReaderAt // where to read the data from
	SrcOff  int64       // offset of the range within Src
	DiskOff int64       // absolute byte offset of the range on the disk
	Length  int64
	// Alt, if set, is read (at AltOff + position) when reading Src fails.
	Alt    io.ReaderAt
	AltOff int64
	Label  string // used in error messages
}

// CaptureOptions tunes Capture. The zero value is usable.
type CaptureOptions struct {
	Workers int // compression goroutines; default NumCPU (2..16)
	// Progress is called from a single goroutine after each record is
	// written, with the number of disk bytes it covered.
	Progress func(n int64)
	Logf     func(format string, args ...any)
	// AllocBuffer allocates a read buffer of the given size. Defaults to a
	// 4096-byte aligned allocation, which raw device reads need.
	AllocBuffer func(size int) []byte
	// Prev is the manifest of the backup this one builds on. Pieces that
	// match it are left out of the image (an incremental).
	Prev Manifest
}

type chunk struct {
	diskOff int64
	data    []byte
	buf     []byte // pool buffer backing data
}

type record struct {
	piece   Piece
	skip    bool // unchanged since Prev: manifest only
	typ     byte
	diskOff int64
	length  uint32
	crc     uint32
	payload []byte
	srcBuf  []byte // read buffer to return to the pool after writing
	dstBuf  []byte // compression buffer to recycle after writing
}

var zeroBlock = make([]byte, 64<<10)

func isZero(b []byte) bool {
	for len(b) > 0 {
		n := min(len(b), len(zeroBlock))
		if !bytes.Equal(b[:n], zeroBlock[:n]) {
			return false
		}
		b = b[n:]
	}
	return true
}

// AlignedBuffer returns a size-byte slice whose first element is 4096-byte
// aligned.
func AlignedBuffer(size int) []byte {
	const align = 4096
	b := make([]byte, size+align)
	off := 0
	if r := int(addrOf(b) % align); r != 0 {
		off = align - r
	}
	return b[off : off+size : off+size]
}

// Capture reads every extent, compresses it and appends records to w. It
// does not call w.Finish. On error or cancellation it returns the first
// error; the caller should then Abort the writer.
func Capture(ctx context.Context, w *Writer, exts []Extent, opt CaptureOptions) error {
	for _, e := range exts {
		if e.Length <= 0 || e.DiskOff < 0 || e.SrcOff < 0 || e.Src == nil {
			return fmt.Errorf("dimg: invalid extent %q (disk offset %d, length %d)", e.Label, e.DiskOff, e.Length)
		}
	}
	workers := opt.Workers
	if workers <= 0 {
		workers = min(max(runtime.NumCPU(), 2), 16)
	}
	alloc := opt.AllocBuffer
	if alloc == nil {
		alloc = AlignedBuffer
	}
	logf := opt.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	enc, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(workers),
		zstd.WithZeroFrames(true))
	if err != nil {
		return err
	}
	defer enc.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		firstErr error
		errOnce  sync.Once
	)
	fail := func(err error) {
		errOnce.Do(func() { firstErr = err; cancel() })
	}

	nbuf := workers*2 + 2
	pool := make(chan []byte, nbuf)
	for range nbuf {
		pool <- alloc(MaxChunk)
	}
	var dstPool sync.Pool

	chunks := make(chan chunk, workers)
	recs := make(chan record, workers*2)

	// Reader: sequential reads, in extent order.
	go func() {
		defer close(chunks)
		for _, e := range exts {
			for off := int64(0); off < e.Length; {
				pos := e.DiskOff + off
				n := int(min(Grid-pos%Grid, e.Length-off))
				var buf []byte
				select {
				case buf = <-pool:
				case <-ctx.Done():
					return
				}
				data := buf[:n]
				if _, err := e.Src.ReadAt(data, e.SrcOff+off); err != nil {
					if e.Alt == nil {
						fail(fmt.Errorf("reading %s at disk offset %d: %w", e.Label, e.DiskOff+off, err))
						return
					}
					logf("read of %s at disk offset %d failed (%v); reading from fallback source", e.Label, e.DiskOff+off, err)
					if _, err2 := e.Alt.ReadAt(data, e.AltOff+off); err2 != nil {
						fail(fmt.Errorf("reading %s at disk offset %d: %w (fallback: %v)", e.Label, e.DiskOff+off, err, err2))
						return
					}
				}
				select {
				case chunks <- chunk{diskOff: e.DiskOff + off, data: data, buf: buf}:
				case <-ctx.Done():
					return
				}
				off += int64(n)
			}
		}
	}()

	// Compressors.
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range chunks {
				r := record{diskOff: c.diskOff, length: uint32(len(c.data))}
				r.piece = Piece{Off: c.diskOff, Len: r.length}
				zero := isZero(c.data)
				if zero {
					r.piece.Zero = true
				} else {
					r.piece.Hash = fingerprint(c.data)
				}
				switch {
				case opt.Prev != nil && opt.Prev.Unchanged(r.piece):
					r.skip = true
					pool <- c.buf
				case zero:
					r.typ = RecZero
					pool <- c.buf
				default:
					r.crc = crc32.Checksum(c.data, castagnoli)
					var dst []byte
					if d, ok := dstPool.Get().([]byte); ok {
						dst = d[:0]
					}
					dst = enc.EncodeAll(c.data, dst)
					if len(dst) >= len(c.data) {
						dstPool.Put(dst)
						r.typ, r.payload, r.srcBuf = RecRaw, c.data, c.buf
					} else {
						pool <- c.buf
						r.typ, r.payload, r.dstBuf = RecZstd, dst, dst
					}
				}
				select {
				case recs <- r:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() { wg.Wait(); close(recs) }()

	// Writer (this goroutine).
	for r := range recs {
		if ctx.Err() == nil {
			var err error
			if !r.skip {
				err = w.writeRecord(r.typ, r.diskOff, r.length, r.crc, r.payload)
			}
			if err != nil {
				fail(fmt.Errorf("writing image: %w", err))
			} else {
				w.man = append(w.man, r.piece)
				if opt.Progress != nil {
					opt.Progress(int64(r.length))
				}
			}
		}
		if r.srcBuf != nil {
			pool <- r.srcBuf
		}
		if r.dstBuf != nil {
			dstPool.Put(r.dstBuf)
		}
	}

	if firstErr != nil {
		return firstErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// ErrCorrupt is wrapped by every integrity failure Verify reports.
var ErrCorrupt = errors.New("image is corrupt")
