package vhdx

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"offline.management/diskimager/internal/dimg"
	"offline.management/diskimager/internal/gpt"
)

// FromDimg converts one full .dimg stream into a VHDX at path.
func FromDimg(src io.Reader, size int64, path string, progress func(done, total int64)) (*dimg.VerifyResult, error) {
	res, err := FromChain([]dimg.ChainSource{{Open: func() (io.ReadCloser, error) { return io.NopCloser(src), nil }, Size: size}}, path, progress)
	if err != nil {
		return nil, err
	}
	return res[0], nil
}

// FromChain converts a full image and the incrementals built on it (oldest
// first) into a VHDX of the disk as of the last one, verifying every image
// and the links between them. On any error the output is removed.
func FromChain(chain []dimg.ChainSource, path string, progress func(done, total int64)) ([]*dimg.VerifyResult, error) {
	return fromChain(chain, path, progress, false)
}

// FromDimgNewIDs is FromDimg for a copy to attach on a PC that may have
// the original disk online: the copy's disk and partitions get new IDs.
func FromDimgNewIDs(src io.Reader, size int64, path string, progress func(done, total int64)) (*dimg.VerifyResult, error) {
	res, err := fromChain([]dimg.ChainSource{{Open: func() (io.ReadCloser, error) { return io.NopCloser(src), nil }, Size: size}}, path, progress, true)
	if err != nil {
		return nil, err
	}
	return res[0], nil
}

func fromChain(chain []dimg.ChainSource, path string, progress func(done, total int64), newIDs bool) ([]*dimg.VerifyResult, error) {
	tmp := path + ".part"
	var w *Writer
	var sector, diskSize int64
	res, err := dimg.ApplyChain(chain, func(meta []byte) (io.WriterAt, error) {
		var m struct {
			Disk struct {
				Size               int64  `json:"size"`
				LogicalSectorSize  uint32 `json:"logicalSectorSize"`
				PhysicalSectorSize uint32 `json:"physicalSectorSize"`
			} `json:"disk"`
		}
		if err := json.Unmarshal(meta, &m); err != nil {
			return nil, fmt.Errorf("image metadata: %w", err)
		}
		if m.Disk.Size <= 0 {
			return nil, errors.New("the image does not record the disk size")
		}
		if m.Disk.LogicalSectorSize == 0 {
			m.Disk.LogicalSectorSize = 512
		}
		var err error
		sector, diskSize = int64(m.Disk.LogicalSectorSize), m.Disk.Size
		w, err = Create(tmp, m.Disk.Size, m.Disk.LogicalSectorSize, m.Disk.PhysicalSectorSize)
		return w, err
	}, progress)
	if err == nil && w == nil {
		err = errors.New("empty image")
	}
	if err != nil {
		if w != nil {
			w.Abort()
		}
		return nil, err
	}
	if newIDs {
		if err := freshIDs(w, sector, diskSize); err != nil {
			w.Abort()
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	return res, os.Rename(tmp, path)
}

// freshIDs gives a GPT disk and its partitions new GUIDs, or an MBR disk a
// new signature.
func freshIDs(w *Writer, sector, size int64) error {
	if t, err := gpt.Read(w, sector, size); err == nil {
		t.NewIDs()
		return t.Write(w)
	}
	mbr := make([]byte, 512)
	if _, err := w.ReadAt(mbr, 0); err != nil {
		return err
	}
	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		return nil // neither: nothing to collide
	}
	rand.Read(mbr[440:444])
	_, err := w.WriteAt(mbr, 0)
	return err
}
