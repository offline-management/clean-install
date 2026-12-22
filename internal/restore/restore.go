// Package restore writes a backup (a full image and its incrementals) to a
// disk and fits it to that disk.
package restore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"offline.management/diskimager/internal/dimg"
	"offline.management/diskimager/internal/gpt"
)

// Target is the disk being restored to (a block device or an image file).
type Target interface {
	io.ReaderAt
	io.WriterAt
	Sync() error
}

// Options tune a restore.
type Options struct {
	Size       int64 // of the target, in bytes
	SectorSize int64 // the target's logical sector size; 0 = take the image's
	// KeepRecoveryInPlace leaves a recovery partition where it was instead
	// of moving it to the end of a larger disk (which leaves the new space
	// next to the Windows partition, so Windows can extend into it).
	KeepRecoveryInPlace bool
}

// Layout is the source disk as the image records it.
type Layout struct {
	Disk struct {
		Size              int64  `json:"size"`
		LogicalSectorSize int64  `json:"logicalSectorSize"`
		PartitionStyle    string `json:"partitionStyle"`
		Model             string `json:"model"`
	} `json:"disk"`
	Partitions []struct {
		Number     uint32   `json:"number"`
		Offset     int64    `json:"offset"`
		Length     int64    `json:"length"`
		Name       string   `json:"name"`
		FileSystem string   `json:"fileSystem"`
		Label      string   `json:"label"`
		MountPaths []string `json:"mountPaths"`
	} `json:"partitions"`
	Computer string `json:"computer"`
}

// ParseLayout reads the disk layout from image metadata.
func ParseLayout(meta []byte) (*Layout, error) {
	var l Layout
	if err := json.Unmarshal(meta, &l); err != nil {
		return nil, fmt.Errorf("image metadata: %w", err)
	}
	if l.Disk.Size <= 0 {
		return nil, errors.New("the image does not record its disk size")
	}
	if l.Disk.LogicalSectorSize == 0 {
		l.Disk.LogicalSectorSize = 512
	}
	return &l, nil
}

// MinSize is the smallest disk the image can be restored to: its
// partitions, plus room for a backup GPT.
func (l *Layout) MinSize() int64 {
	var end int64
	for _, p := range l.Partitions {
		end = max(end, p.Offset+p.Length)
	}
	if l.Disk.PartitionStyle == "GPT" {
		end += 1 << 20
	}
	return min(end, l.Disk.Size)
}

// Result describes a finished restore.
type Result struct {
	Images        []*dimg.VerifyResult
	Layout        *Layout
	MovedRecovery bool
	FreeAfter     int64 // unallocated bytes after the partition before the recovery partition (or the last one)
}

// clipWriter writes to the target, dropping writes past its end that
// only carry the source disk's trailing backup partition table.
type clipWriter struct {
	t       Target
	size    int64
	dataEnd int64 // end of the last partition
}

func (c clipWriter) WriteAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) <= c.size {
		return c.t.WriteAt(p, off)
	}
	if off >= c.dataEnd {
		if off < c.size {
			return c.t.WriteAt(p[:c.size-off], off)
		}
		return len(p), nil
	}
	return 0, fmt.Errorf("write at %d past the end of the %d-byte target disk", off, c.size)
}

type ctxReader struct {
	ctx context.Context
	r   io.ReadCloser
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (c ctxReader) Close() error { return c.r.Close() }

// Restore writes chain (full image first) to t and fits the result to it.
func Restore(ctx context.Context, chain []dimg.ChainSource, t Target, opt Options, progress func(done, total int64)) (*Result, error) {
	res := &Result{}
	src := make([]dimg.ChainSource, len(chain))
	for i, c := range chain {
		open := c.Open
		src[i] = dimg.ChainSource{Size: c.Size, Open: func() (io.ReadCloser, error) {
			rc, err := open()
			if err != nil {
				return nil, err
			}
			return ctxReader{ctx, rc}, nil
		}}
	}
	images, err := dimg.ApplyChain(src, func(meta []byte) (io.WriterAt, error) {
		l, err := ParseLayout(meta)
		if err != nil {
			return nil, err
		}
		res.Layout = l
		if opt.SectorSize != 0 && opt.SectorSize != l.Disk.LogicalSectorSize {
			return nil, fmt.Errorf("the image is of a disk with %d-byte sectors; this disk has %d-byte sectors", l.Disk.LogicalSectorSize, opt.SectorSize)
		}
		if opt.Size < l.MinSize() {
			return nil, fmt.Errorf("this disk (%d GB) is too small: the image needs %d GB", opt.Size/1e9, (l.MinSize()+1e9-1)/1e9)
		}
		if l.Disk.PartitionStyle == "GPT" {
			// Clear a stale backup partition table at the end of the
			// target, from whatever was on it before.
			z := make([]byte, min(1<<20, opt.Size))
			if _, err := t.WriteAt(z, opt.Size-int64(len(z))); err != nil {
				return nil, err
			}
		}
		return clipWriter{t: t, size: opt.Size, dataEnd: l.MinSize() - (1 << 20)}, nil
	}, progress)
	res.Images = images
	if err != nil {
		return res, err
	}
	if err := t.Sync(); err != nil {
		return res, err
	}
	if res.Layout.Disk.PartitionStyle != "GPT" {
		return res, nil // MBR: partitions are where they were; nothing to fit
	}
	tb, err := gpt.Read(t, res.Layout.Disk.LogicalSectorSize, opt.Size)
	if err != nil {
		return res, err
	}
	if err := tb.Fit(opt.Size); err != nil {
		return res, err
	}
	last := tb.Last()
	if last != nil && last.Type == gpt.RecoveryType && !opt.KeepRecoveryInPlace {
		align := uint64((1 << 20) / tb.SectorSize)
		n := last.Last - last.First + 1
		if to := (tb.LastUsable + 1 - n) / align * align; to > last.First {
			if err := tb.Move(t, last, to); err != nil {
				return res, fmt.Errorf("moving the recovery partition: %w", err)
			}
			res.MovedRecovery = true
		}
	}
	// Free space after the partition the new space should go to.
	var prevEnd uint64
	for _, e := range tb.Entries {
		if e.Used() && e.Last < last.First {
			prevEnd = max(prevEnd, e.Last)
		}
	}
	if last.Type == gpt.RecoveryType {
		res.FreeAfter = int64(last.First-prevEnd-1) * tb.SectorSize
	} else {
		res.FreeAfter = int64(tb.LastUsable-last.Last) * tb.SectorSize
	}
	if err := tb.Write(t); err != nil {
		return res, err
	}
	return res, t.Sync()
}
