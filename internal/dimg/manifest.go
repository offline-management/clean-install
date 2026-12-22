package dimg

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
)

// Grid is the disk-offset grid records are cut on (format version 2), so
// that the same disk area maps to the same pieces from one backup to the
// next and unchanged pieces can be recognized by their fingerprint.
const Grid = 1 << 20

// Piece is one manifest entry: a captured disk range and its fingerprint.
type Piece struct {
	Off  int64
	Len  uint32
	Zero bool
	Hash [16]byte // first 16 bytes of SHA-256 of the data (zero if Zero)
}

const pieceLen = 32

// Manifest lists every piece a backup covers, sorted by offset. An
// incremental image stores only the pieces that changed, but its manifest
// describes the whole backup.
type Manifest []Piece

func fingerprint(data []byte) [16]byte {
	s := sha256.Sum256(data)
	return [16]byte(s[:16])
}

// Find returns the piece starting at off, if any.
func (m Manifest) Find(off int64) (Piece, bool) {
	i := sort.Search(len(m), func(i int) bool { return m[i].Off >= off })
	if i < len(m) && m[i].Off == off {
		return m[i], true
	}
	return Piece{}, false
}

// Unchanged reports whether p matches the piece at the same place in m.
func (m Manifest) Unchanged(p Piece) bool {
	q, ok := m.Find(p.Off)
	return ok && q.Len == p.Len && q.Zero == p.Zero && q.Hash == p.Hash
}

// Bytes covered by the manifest.
func (m Manifest) Bytes() int64 {
	var n int64
	for _, p := range m {
		n += int64(p.Len)
	}
	return n
}

func (m Manifest) sorted() bool {
	for i := 1; i < len(m); i++ {
		if m[i].Off < m[i-1].Off+int64(m[i-1].Len) {
			return false
		}
	}
	return true
}

func encodePieces(m []Piece) []byte {
	b := make([]byte, len(m)*pieceLen)
	for i, p := range m {
		e := b[i*pieceLen:]
		binary.LittleEndian.PutUint64(e, uint64(p.Off))
		binary.LittleEndian.PutUint32(e[8:], p.Len)
		if p.Zero {
			e[12] = 1
		}
		copy(e[16:], p.Hash[:])
	}
	return b
}

func decodePieces(b []byte) (Manifest, error) {
	if len(b)%pieceLen != 0 {
		return nil, errors.New("manifest length is not a whole number of entries")
	}
	m := make(Manifest, len(b)/pieceLen)
	for i := range m {
		e := b[i*pieceLen:]
		m[i] = Piece{Off: int64(binary.LittleEndian.Uint64(e)), Len: binary.LittleEndian.Uint32(e[8:]), Zero: e[12] == 1}
		copy(m[i].Hash[:], e[16:32])
	}
	return m, nil
}

const manifestFileMagic = "DIMGMAN1"

// WriteManifestFile saves a manifest locally (for the next incremental).
func WriteManifestFile(path string, m Manifest) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(manifestFileMagic), encodePieces(m)...), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadManifestFile loads a manifest saved by WriteManifestFile.
func ReadManifestFile(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(b, []byte(manifestFileMagic)) {
		return nil, errors.New("not a manifest file")
	}
	m, err := decodePieces(b[len(manifestFileMagic):])
	if err == nil && !m.sorted() {
		err = errors.New("manifest is not sorted")
	}
	return m, err
}

// Lineage is the part of an image's metadata that links incrementals.
type Lineage struct {
	Kind   string  `json:"kind,omitempty"` // "full" (default) or "incremental"
	Parent *Parent `json:"parent,omitempty"`
}

// Parent identifies the image an incremental builds on.
type Parent struct {
	ID     string `json:"id"`     // portal upload ID
	SHA256 string `json:"sha256"` // hex SHA-256 of the parent .dimg file
}

const (
	KindFull        = "full"
	KindIncremental = "incremental"
)

// ParseLineage reads the lineage fields of image metadata.
func ParseLineage(meta []byte) (Lineage, error) {
	var l Lineage
	if err := json.Unmarshal(meta, &l); err != nil {
		return l, err
	}
	if l.Kind == "" {
		l.Kind = KindFull
	}
	switch {
	case l.Kind == KindFull && l.Parent != nil:
		return l, errors.New("a full image cannot have a parent")
	case l.Kind == KindIncremental && (l.Parent == nil || l.Parent.ID == "" || len(l.Parent.SHA256) != 64):
		return l, errors.New("an incremental image must name its parent")
	case l.Kind != KindFull && l.Kind != KindIncremental:
		return l, fmt.Errorf("unknown image kind %q", l.Kind)
	}
	return l, nil
}

// ChainSource is one image of a chain, oldest (the full image) first.
type ChainSource struct {
	Open func() (io.ReadCloser, error)
	Size int64 // -1 if unknown
}

// ApplyChain verifies each image of a chain and writes the disk it
// describes to out: the full image, then each incremental over it. It
// checks that each image names the previous one as its parent. open is
// called with the first image's metadata to create the output. Of the
// results, only the last keeps its Manifest.
func ApplyChain(chain []ChainSource, open func(meta []byte) (io.WriterAt, error), progress func(done, total int64)) ([]*VerifyResult, error) {
	if len(chain) == 0 {
		return nil, errors.New("empty chain")
	}
	var total, base int64
	for _, c := range chain {
		total += max(c.Size, 0)
	}
	var (
		out  io.WriterAt
		res  []*VerifyResult
		size int64
	)
	for i, c := range chain {
		rc, err := c.Open()
		if err != nil {
			return nil, err
		}
		r, err := VerifyStreamTo(rc, c.Size, func(meta []byte) (io.WriterAt, error) {
			l, err := ParseLineage(meta)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
			}
			var d struct {
				Disk struct {
					Size int64 `json:"size"`
				} `json:"disk"`
			}
			json.Unmarshal(meta, &d)
			if i == 0 {
				if l.Kind != KindFull {
					return nil, errors.New("the chain does not start with a full image")
				}
				size = d.Disk.Size
				out, err = open(meta)
				return out, err
			}
			prev := res[i-1]
			if l.Kind != KindIncremental || l.Parent.SHA256 != fmt.Sprintf("%x", prev.SHA256) {
				return nil, fmt.Errorf("image %d of the chain does not build on the image before it", i+1)
			}
			if d.Disk.Size != size {
				return nil, fmt.Errorf("image %d of the chain is of a different disk size", i+1)
			}
			return out, nil
		}, func(done, _ int64) {
			if progress != nil {
				progress(base+done, total)
			}
		})
		rc.Close()
		if err != nil {
			return nil, err
		}
		base += r.FileSize
		if i > 0 {
			res[i-1].Manifest = nil // only the last image's is kept: a long chain's would add up
		}
		res = append(res, r)
	}
	return res, nil
}
