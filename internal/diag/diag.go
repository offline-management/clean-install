// Package diag holds the rules for diagnostics an administrator can ask a
// PC for: which files, folders and registry keys may be read, and how an
// answer is decoded, filtered and capped. DiskImager (cmd/diskimager)
// does the reading; the rules are here so the portal can refuse a request
// the PC would refuse anyway, and so they can be tested anywhere.
//
// Diagnostics only read. They cannot run programs other than pnputil's
// listing commands, write anything, or read outside the allowed places:
// setup and driver logs, DiskImager's own logs and the first-start
// script's folder. User profiles, documents and credentials are never in
// reach.
package diag

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Roots are the folders whose files and subfolders may be read, relative
// to the system drive (C:). Folder names are matched without regard to
// case, as Windows does.
var Roots = []string{
	`Windows\Panther`,
	`Windows\INF`, // setupapi.*.log; .inf files are public anyway
	`Windows\Logs`,
	`Windows\Setup`,
	`Windows\System32\Sysprep\Panther`,
	`Windows\System32\LogFiles\Setupcln`,
	`Windows\debug`,
	`ProgramData\offline.management\logs`,
	`Drivers`, // drivers staged by a restore
}

// RegistryRoots are the keys (under HKEY_LOCAL_MACHINE) whose values, and
// subkeys' values, may be read.
var RegistryRoots = []string{
	`SYSTEM\Setup`,
	`SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Setup`,
	`SYSTEM\CurrentControlSet\Control\Class`,
	`SYSTEM\CurrentControlSet\Services`,
	`SYSTEM\DriverDatabase\DriverPackages`,
	`SOFTWARE\Policies\Microsoft\Windows\DeviceInstall`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching`,
}

// DefaultTail is how much of a file's end a "file" diagnostic sends when
// it asks for no particular amount.
const DefaultTail = 256 << 10

// CleanPath normalizes a Windows path on the system drive (sysDrive, e.g.
// "C:") and checks that it is inside one of the Roots. It returns the
// clean path, or an error saying why it may not be read. Wildcards (* ?)
// are allowed in the last element only.
func CleanPath(p, sysDrive string) (string, error) {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	if p == "" {
		return "", errors.New("no path")
	}
	if strings.HasPrefix(p, `\\`) {
		return "", errors.New("network and device paths are not allowed")
	}
	for _, v := range []string{`%SystemRoot%`, `%windir%`} {
		if len(p) >= len(v) && strings.EqualFold(p[:len(v)], v) {
			p = `\Windows` + p[len(v):]
		}
	}
	if len(p) >= 2 && p[1] == ':' {
		if !strings.EqualFold(p[:2], sysDrive) {
			return "", fmt.Errorf("only the system drive (%s) can be read", sysDrive)
		}
		p = p[2:]
	}
	if strings.Contains(p, "%") {
		return "", errors.New("environment variables other than %SystemRoot% are not allowed")
	}
	var parts []string
	for i, e := range strings.Split(strings.Trim(p, `\`), `\`) {
		switch {
		case e == "" || e == ".":
			continue
		case e == "..":
			return "", errors.New(`".." is not allowed`)
		case strings.ContainsAny(e, `:<>"|`):
			return "", fmt.Errorf("%q is not a valid name", e)
		case strings.ContainsAny(e, "*?") && i != strings.Count(strings.Trim(p, `\`), `\`):
			return "", errors.New("wildcards are only allowed in the last part of a path")
		case strings.HasSuffix(e, " ") || strings.HasSuffix(e, "."):
			return "", fmt.Errorf("%q is not a valid name", e) // Windows drops these, which could change the meaning
		}
		parts = append(parts, e)
	}
	rel := strings.Join(parts, `\`)
	if !InRoots(rel) {
		return "", fmt.Errorf("%s is not in a folder diagnostics may read (%s)", sysDrive+`\`+rel, strings.Join(Roots, ", "))
	}
	return sysDrive + `\` + rel, nil
}

// InRoots reports whether rel (relative to the system drive, without a
// leading backslash) is one of the Roots or inside one.
func InRoots(rel string) bool {
	l := strings.ToLower(rel)
	for _, r := range Roots {
		r = strings.ToLower(r)
		if l == r || strings.HasPrefix(l, r+`\`) {
			return true
		}
	}
	return false
}

// CleanKey normalizes a registry key path under HKEY_LOCAL_MACHINE and
// checks it is inside one of the RegistryRoots.
func CleanKey(k string) (string, error) {
	k = strings.Trim(strings.ReplaceAll(strings.TrimSpace(k), "/", `\`), `\`)
	for _, p := range []string{`HKEY_LOCAL_MACHINE\`, `HKLM\`, `HKLM:\`} {
		if len(k) >= len(p) && strings.EqualFold(k[:len(p)], p) {
			k = k[len(p):]
		}
	}
	var parts []string
	for _, e := range strings.Split(k, `\`) {
		if e != "" {
			parts = append(parts, e)
		}
	}
	k = strings.Join(parts, `\`)
	l := strings.ToLower(k)
	for _, r := range RegistryRoots {
		r = strings.ToLower(r)
		if l == r || strings.HasPrefix(l, r+`\`) {
			return k, nil
		}
	}
	return "", fmt.Errorf(`HKLM\%s is not a key diagnostics may read (%s)`, k, strings.Join(RegistryRoots, ", "))
}

// Decode turns a log's bytes into text: UTF-16 (with a byte order mark,
// as setupapi and DISM write it) or UTF-8/ANSI.
func Decode(b []byte) string {
	switch {
	case len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe:
		return utf16le(b[2:])
	case len(b) >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf:
		return string(b[3:])
	case len(b) >= 4 && b[1] == 0 && b[3] == 0 && b[0] != 0: // UTF-16 without a mark
		return utf16le(b)
	}
	return string(bytes.ToValidUTF8(b, []byte("?")))
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// Filter keeps the lines that match pattern (a case-insensitive regular
// expression); an empty pattern keeps everything. Progress bars (DISM's
// "[=== 50.0% ]") are dropped either way.
func Filter(text, pattern string) (string, error) {
	var re *regexp.Regexp
	if pattern != "" {
		var err error
		if re, err = regexp.Compile("(?i)" + pattern); err != nil {
			return "", fmt.Errorf("pattern: %w", err)
		}
	}
	var out strings.Builder
	for _, l := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), "\n") {
		t := strings.TrimSpace(strings.ReplaceAll(l, "\r", ""))
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && strings.Contains(t, "%") {
			continue
		}
		if re != nil && !re.MatchString(l) {
			continue
		}
		out.WriteString(strings.TrimRight(l, "\r"))
		out.WriteByte('\n')
	}
	return out.String(), nil
}

// Cap shortens s to at most n bytes, keeping its end (the newest lines of
// a log), and reports whether it did.
func Cap(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 && i < 4096 {
		s = s[i+1:]
	}
	return s, true
}
