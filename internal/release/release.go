// Package release describes signed DiskImager releases. A release is an exe
// plus a manifest signed with an Ed25519 key that never lives on the portal;
// PCs verify the signature with the public key built into them, so a
// compromised portal cannot push its own code.
package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Manifest describes one release for one architecture.
type Manifest struct {
	Version   string    `json:"version"` // "0.5.0"
	Arch      string    `json:"arch"`    // "amd64" | "arm64"
	SHA256    string    `json:"sha256"`  // hex of the exe
	Size      int64     `json:"size"`
	Published time.Time `json:"published"`
	Signature string    `json:"signature"` // base64 Ed25519 over Message()
}

// Message is the signed text. It is domain separated so the key cannot be
// tricked into signing anything else that verifies as a release.
func (m *Manifest) Message() []byte {
	return []byte(fmt.Sprintf("offline.management DiskImager release v1\nversion=%s\narch=%s\nsha256=%s\nsize=%d\n",
		m.Version, m.Arch, strings.ToLower(m.SHA256), m.Size))
}

// Sign signs the manifest.
func (m *Manifest) Sign(priv ed25519.PrivateKey) {
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.Message()))
}

// Verify checks the signature and that the fields are well formed.
func (m *Manifest) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no release key built in")
	}
	if _, ok := parse(m.Version); !ok {
		return fmt.Errorf("invalid version %q", m.Version)
	}
	if !hexSHA.MatchString(m.SHA256) || m.Size <= 0 {
		return errors.New("invalid release hash or size")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ed25519.Verify(pub, m.Message(), sig) {
		return errors.New("the release signature is not valid")
	}
	return nil
}

var hexSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParsePublicKey decodes a base64 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid release public key")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey decodes a base64 private key seed.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("invalid release signing key")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

var versionRE = regexp.MustCompile(`^(\d{1,5})\.(\d{1,5})\.(\d{1,5})$`)

// ValidVersion reports whether v is MAJOR.MINOR.PATCH.
func ValidVersion(v string) bool { _, ok := parse(v); return ok }

func parse(v string) ([3]int, bool) {
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, false
	}
	var r [3]int
	for i := range 3 {
		r[i], _ = strconv.Atoi(m[i+1])
	}
	return r, true
}

// Newer reports whether candidate is a valid version greater than current.
// An unparsable current version is never upgraded (development builds).
func Newer(candidate, current string) bool {
	c, ok1 := parse(candidate)
	o, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := range 3 {
		if c[i] != o[i] {
			return c[i] > o[i]
		}
	}
	return false
}
