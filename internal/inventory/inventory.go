// Package inventory describes the drivers-and-printers collection a PC
// uploads, and splits it into separately deployable driver packages.
//
// The upload is a zip: inventory.json (a Manifest) at the root, each driver
// package's files under its own folder, and each printer's saved settings
// as a file.
package inventory

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ManifestName is the manifest's name inside the upload.
const ManifestName = "inventory.json"

// Manifest lists what was collected.
type Manifest struct {
	Computer      string    `json:"computer"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"` // amd64 | arm64
	ClientVersion string    `json:"clientVersion"`
	CollectedAt   time.Time `json:"collectedAt"`
	Drivers       []Driver  `json:"drivers"`
	Printers      []Printer `json:"printers"`
	Warnings      []string  `json:"warnings,omitempty"`
}

// Driver is one third-party driver package from the driver store.
type Driver struct {
	PublishedName string        `json:"publishedName"` // oem12.inf
	Dir           string        `json:"dir"`           // folder in the zip, e.g. drivers/oem12
	Inf           string        `json:"inf"`           // the INF's file name within Dir
	Devices       []BoundDevice `json:"devices,omitempty"`
}

// BoundDevice is a device on the PC that uses a driver.
type BoundDevice struct {
	Name       string `json:"name"`
	HardwareID string `json:"hardwareId,omitempty"`
	Class      string `json:"class,omitempty"`
}

// Printer is a printer on a Standard TCP/IP port.
type Printer struct {
	Name       string `json:"name"`
	DriverName string `json:"driverName"`
	// DriverPackage is the PublishedName of the driver package the printer
	// driver comes from, or "" if the driver is built into Windows.
	DriverPackage string `json:"driverPackage,omitempty"`
	Port          Port   `json:"port"`
	Location      string `json:"location,omitempty"`
	Comment       string `json:"comment,omitempty"`
	Settings      string `json:"settings,omitempty"` // PrintTicket XML file in the zip, optional
}

// Port is a Standard TCP/IP printer port.
type Port struct {
	Name            string `json:"name"`
	Host            string `json:"host"`
	PortNumber      int    `json:"portNumber,omitempty"`
	Protocol        string `json:"protocol"` // "raw" or "lpr"
	Queue           string `json:"queue,omitempty"`
	LprByteCounting bool   `json:"lprByteCounting,omitempty"`
	SNMPEnabled     bool   `json:"snmpEnabled,omitempty"`
	SNMPCommunity   string `json:"snmpCommunity,omitempty"`
	SNMPIndex       int    `json:"snmpIndex,omitempty"`
}

// Address is how the port is shown: host:port, or host (LPR queue).
func (p Port) Address() string {
	if p.Protocol == "lpr" {
		return fmt.Sprintf("%s (LPR queue %s)", p.Host, p.Queue)
	}
	return fmt.Sprintf("%s:%d", p.Host, p.PortNumber)
}

// Fingerprint identifies the same printer set up on different PCs.
func (p *Printer) Fingerprint() string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.Join([]string{
		p.Name, p.DriverName, p.Port.Host, fmt.Sprint(p.Port.PortNumber), p.Port.Protocol, p.Port.Queue}, "\x00"))))
	return hex.EncodeToString(h[:16])
}

// Validate checks the fields the portal relies on.
func (p *Printer) Validate() error {
	switch {
	case p.Name == "" || p.DriverName == "" || p.Port.Host == "":
		return errors.New("printer without a name, driver or address")
	case p.Port.Protocol != "raw" && p.Port.Protocol != "lpr":
		return fmt.Errorf("printer %q: unknown port protocol %q", p.Name, p.Port.Protocol)
	case p.Port.Protocol == "raw" && (p.Port.PortNumber <= 0 || p.Port.PortNumber > 65535):
		return fmt.Errorf("printer %q: bad port number", p.Name)
	}
	return nil
}

// Reader reads an uploaded inventory.
type Reader struct {
	Manifest Manifest
	z        *zip.ReadCloser
	files    map[string]*zip.File // by cleaned name
	under    map[string][]string  // folder -> files anywhere below it, sorted
	ids      map[string]string    // folder -> content ID, once hashed
	inflated int64                // bytes decompressed so far
}

// Limits on what one inventory may make the portal decompress. The
// biggest real driver packages (display drivers) are under 2 GiB.
const MaxDrivers = 5000

var (
	maxPackageInflated int64 = 4 << 30
	maxTotalInflated   int64 = 64 << 30
)

// limitedReader fails once more than n bytes were read.
type limitedReader struct {
	r   io.Reader
	n   int64
	err error
}

func (l *limitedReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.n -= int64(n); l.n < 0 {
		return n, l.err
	}
	return n, err
}

// Open opens an inventory zip and reads its manifest.
func Open(p string) (*Reader, error) {
	z, err := zip.OpenReader(p)
	if err != nil {
		return nil, fmt.Errorf("not a valid inventory upload: %w", err)
	}
	r := &Reader{z: z, files: map[string]*zip.File{}, under: map[string][]string{}}
	for _, f := range z.File {
		name, ok := cleanName(f.Name)
		if !ok {
			z.Close()
			return nil, fmt.Errorf("unsafe file name %q in the upload", f.Name)
		}
		r.files[name] = f
		if f.FileInfo().IsDir() || Regenerated(name) {
			continue
		}
		for d := path.Dir(name); d != "."; d = path.Dir(d) {
			r.under[d] = append(r.under[d], name)
		}
	}
	for _, names := range r.under {
		sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	}
	mf := r.files[ManifestName]
	if mf == nil {
		z.Close()
		return nil, errors.New("the upload has no " + ManifestName)
	}
	rc, err := mf.Open()
	if err == nil {
		err = json.NewDecoder(io.LimitReader(rc, 16<<20)).Decode(&r.Manifest)
		rc.Close()
	}
	if err != nil {
		z.Close()
		return nil, fmt.Errorf("reading %s: %w", ManifestName, err)
	}
	return r, nil
}

func (r *Reader) Close() error { return r.z.Close() }

// cleanName rejects absolute paths and "..", and normalizes separators.
func cleanName(n string) (string, bool) {
	n = strings.ReplaceAll(n, `\`, "/")
	c := path.Clean(n)
	if c == "." || strings.HasPrefix(c, "/") || c == ".." || strings.HasPrefix(c, "../") || strings.Contains(c, ":") {
		return "", false
	}
	return c, true
}

// OpenFile opens a file of the upload by name.
func (r *Reader) OpenFile(name string) (io.ReadCloser, int64, error) {
	c, ok := cleanName(name)
	f := r.files[c]
	if !ok || f == nil {
		return nil, 0, fmt.Errorf("%s is not in the upload", name)
	}
	rc, err := f.Open()
	return rc, int64(f.UncompressedSize64), err
}

// Package is a driver package split out of an upload.
type Package struct {
	SHA256     string // content identity: same files, same ID, wherever collected
	FileSHA256 string // of the package zip
	Size       int64  // of the package zip
	Files      int
	INF        INFInfo
}

// driverFiles returns driver d's files, in package order.
func (r *Reader) driverFiles(d Driver) (dir string, names []string, err error) {
	dir, ok := cleanName(d.Dir)
	if !ok {
		return "", nil, fmt.Errorf("bad folder %q", d.Dir)
	}
	names = r.under[dir]
	if len(names) == 0 {
		return "", nil, fmt.Errorf("driver %s: no files", d.PublishedName)
	}
	return dir, names, nil
}

// contentID hashes the package's files: the same files give the same ID,
// wherever and whenever they were collected. Each file's data passes
// through w as well, if given.
func (r *Reader) contentID(d Driver, write func(rel string, f *zip.File, data io.Reader) error) (string, error) {
	dir, names, err := r.driverFiles(d)
	if err != nil {
		return "", err
	}
	if cid, ok := r.ids[dir]; ok && write == nil {
		return cid, nil
	}
	id := sha256.New()
	pkg := int64(0)
	for _, n := range names {
		rel := n[len(dir)+1:]
		src, err := r.files[n].Open()
		if err != nil {
			return "", err
		}
		fh := sha256.New()
		budget := min(maxPackageInflated-pkg, maxTotalInflated-r.inflated)
		lim := &limitedReader{r: src, n: budget, err: fmt.Errorf("driver %s: more data than a driver package has", d.PublishedName)}
		var data io.Reader = io.TeeReader(lim, fh)
		if write != nil {
			err = write(rel, r.files[n], data)
		} else {
			_, err = io.Copy(io.Discard, data)
		}
		src.Close()
		used := budget - max(lim.n, -1)
		pkg += used
		r.inflated += used
		if err != nil {
			return "", err
		}
		fmt.Fprintf(id, "%s\x00%x\n", strings.ToLower(rel), fh.Sum(nil))
	}
	cid := hex.EncodeToString(id.Sum(nil))
	if r.ids == nil {
		r.ids = map[string]string{}
	}
	r.ids[dir] = cid
	return cid, nil
}

// Regenerated reports whether Windows rebuilds a driver-store file on each
// install (the precompiled INF, .PNF): such files are left out of
// packages, or a reinstalled driver would look like a new one.
func Regenerated(name string) bool { return strings.EqualFold(path.Ext(name), ".pnf") }

// PackageContentID identifies a package zip written by BuildPackage (or an
// older one that still contains regenerated files).
func PackageContentID(zipPath string) (string, error) {
	z, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer z.Close()
	r := &Reader{z: z, files: map[string]*zip.File{}, under: map[string][]string{}}
	for _, f := range z.File {
		name, ok := cleanName(f.Name)
		if !ok {
			return "", fmt.Errorf("unsafe file name %q", f.Name)
		}
		if !f.FileInfo().IsDir() && !Regenerated(name) {
			r.files["p/"+name] = f
			r.under["p"] = append(r.under["p"], "p/"+name)
		}
	}
	sort.Slice(r.under["p"], func(i, j int) bool { return strings.ToLower(r.under["p"][i]) < strings.ToLower(r.under["p"][j]) })
	return r.ContentID(Driver{Dir: "p"})
}

// ContentID identifies driver d's package without building it.
func (r *Reader) ContentID(d Driver) (string, error) { return r.contentID(d, nil) }

// countWriter counts and hashes what is written to it.
type countWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.h.Write(p[:n])
	c.n += int64(n)
	return n, err
}

// maxINF is the largest driver INF read.
const maxINF = 32 << 20

// BuildPackage writes driver d's files as their own zip at out (paths
// relative to the package folder) and identifies the package by content.
func (r *Reader) BuildPackage(d Driver, out string) (*Package, error) {
	f, err := os.OpenFile(out, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cw := &countWriter{w: f, h: sha256.New()}
	zw := zip.NewWriter(cw)
	var infData []byte
	files := 0
	id, err := r.contentID(d, func(rel string, zf *zip.File, data io.Reader) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: rel, Method: zip.Deflate, Modified: zf.Modified})
		if err != nil {
			return err
		}
		files++
		if strings.EqualFold(rel, d.Inf) {
			// The INF is parsed in memory: real ones are at most a few MB.
			infData, err = io.ReadAll(io.LimitReader(data, maxINF+1))
			if err == nil && len(infData) > maxINF {
				err = fmt.Errorf("driver %s: %s is larger than %d MB", d.PublishedName, d.Inf, maxINF>>20)
			}
			if err == nil {
				_, err = w.Write(infData)
			}
			return err
		}
		_, err = io.Copy(w, data)
		return err
	})
	if err == nil {
		err = zw.Close()
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		return nil, err
	}
	if infData == nil {
		return nil, fmt.Errorf("driver %s: %s missing from its folder", d.PublishedName, d.Inf)
	}
	return &Package{SHA256: id, FileSHA256: hex.EncodeToString(cw.h.Sum(nil)), Size: cw.n, Files: files, INF: ParseINF(infData)}, nil
}

// Extract unpacks a driver package zip into dir, refusing unsafe names,
// and returns the number of files written.
func Extract(zipPath, dir string, maxBytes int64) (int, error) {
	z, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, err
	}
	defer z.Close()
	var total int64
	n := 0
	for _, f := range z.File {
		name, ok := cleanName(f.Name)
		if !ok {
			return n, fmt.Errorf("unsafe file name %q in the package", f.Name)
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return n, err
			}
			continue
		}
		if total += int64(f.UncompressedSize64); total > maxBytes {
			return n, fmt.Errorf("the package unpacks to more than %d bytes", maxBytes)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return n, err
		}
		rc, err := f.Open()
		if err != nil {
			return n, err
		}
		out, err := os.Create(dst)
		if err == nil {
			_, err = io.Copy(out, io.LimitReader(rc, int64(f.UncompressedSize64)+1))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
		}
		rc.Close()
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// PackageHardwareIDs reads the hardware IDs of a package zip's INF infName.
func PackageHardwareIDs(zipPath, infName, arch string) ([]string, error) {
	ids, _, _, err := PackageFacts(zipPath, infName, arch)
	return ids, err
}

// PackageFacts reads the hardware IDs, software components (Components)
// and applications (Apps) of a package zip's INF infName.
func PackageFacts(zipPath, infName, arch string) (hwids, components, apps []string, err error) {
	z, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, nil, nil, err
	}
	defer z.Close()
	for _, f := range z.File {
		if !strings.EqualFold(path.Base(f.Name), infName) || f.UncompressedSize64 > 64<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, nil, err
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, nil, nil, err
		}
		return HardwareIDs(b, arch), Components(b), Apps(b), nil
	}
	return nil, nil, nil, fmt.Errorf("%s is not in the package", infName)
}
