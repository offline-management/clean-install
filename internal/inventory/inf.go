package inventory

import (
	"bufio"
	"strings"
	"unicode/utf16"
)

// INFInfo is what the portal shows about a driver package.
type INFInfo struct {
	Class       string
	Provider    string
	Date        string // as written, usually MM/DD/YYYY
	Version     string
	Description string // the first device the INF supports
}

type infFile struct {
	kv    map[string]map[string]string // section -> lower key -> value
	lines map[string][]string          // section -> lines in order
}

// ParseINF reads the [Version] section and the first model description of
// an INF file (UTF-16 with or without BOM, UTF-8 or ANSI).
func ParseINF(b []byte) INFInfo {
	f := parseINF(decodeText(b))
	ver := f.kv["version"]
	info := INFInfo{
		Class:    f.expand(ver["class"]),
		Provider: f.expand(ver["provider"]),
	}
	if dv := f.expand(ver["driverver"]); dv != "" {
		d, v, _ := strings.Cut(dv, ",")
		info.Date, info.Version = strings.TrimSpace(d), strings.TrimSpace(v)
	}
	// [Manufacturer]  %Mfg% = Models, NTamd64, NTarm64
	for _, line := range f.lines["manufacturer"] {
		_, rhs, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		parts := splitList(rhs)
		if len(parts) == 0 {
			continue
		}
		models := strings.ToLower(parts[0])
		var cands []string
		for _, deco := range parts[1:] {
			cands = append(cands, models+"."+strings.ToLower(deco))
		}
		cands = append(cands, models)
		for _, c := range cands {
			for _, ml := range f.lines[c] {
				if lhs, _, ok := strings.Cut(ml, "="); ok {
					info.Description = f.expand(lhs)
					return info
				}
			}
		}
	}
	return info
}

func decodeText(b []byte) string {
	le16 := func(b []byte) string {
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		return string(utf16.Decode(u))
	}
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return le16(b[2:])
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return string(b[3:])
	case len(b) >= 2 && b[1] == 0 && b[0] != 0: // UTF-16 without a BOM
		return le16(b)
	}
	// ANSI: map bytes as Latin-1 so text stays valid.
	if !isUTF8(b) {
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return string(r)
	}
	return string(b)
}

func isUTF8(b []byte) bool { return strings.ToValidUTF8(string(b), "\uFFFD") == string(b) }

func parseINF(text string) *infFile {
	f := &infFile{kv: map[string]map[string]string{}, lines: map[string][]string{}}
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var cont string
	for sc.Scan() {
		l := strings.TrimSpace(stripComment(sc.Text()))
		if strings.HasSuffix(l, `\`) { // line continuation
			cont += strings.TrimSuffix(l, `\`)
			continue
		}
		l, cont = strings.TrimSpace(cont+l), ""
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			cur = strings.ToLower(strings.TrimSpace(l[1 : len(l)-1]))
			if f.kv[cur] == nil {
				f.kv[cur] = map[string]string{}
			}
			continue
		}
		if cur == "" {
			continue
		}
		f.lines[cur] = append(f.lines[cur], l)
		if k, v, ok := strings.Cut(l, "="); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			if _, dup := f.kv[cur][k]; !dup {
				f.kv[cur][k] = strings.TrimSpace(v)
			}
		}
	}
	return f
}

func stripComment(l string) string {
	inq := false
	for i, c := range l {
		switch {
		case c == '"':
			inq = !inq
		case c == ';' && !inq:
			return l[:i]
		}
	}
	return l
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// lookup finds a [Strings] value, preferring the neutral section, then
// US English, then any language.
func (f *infFile) lookup(key string) string {
	for _, sec := range []string{"strings", "strings.0409"} {
		if v, ok := f.kv[sec][key]; ok {
			return v
		}
	}
	for name, s := range f.kv {
		if strings.HasPrefix(name, "strings.") {
			if v, ok := s[key]; ok {
				return v
			}
		}
	}
	return ""
}

// expand substitutes %tokens% and removes quotes.
func (f *infFile) expand(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	for {
		i := strings.Index(v, "%")
		if i < 0 {
			b.WriteString(v)
			break
		}
		j := strings.Index(v[i+1:], "%")
		if j < 0 {
			b.WriteString(v)
			break
		}
		b.WriteString(v[:i])
		key := v[i+1 : i+1+j]
		if key == "" {
			b.WriteString("%") // %% is a literal percent
		} else {
			b.WriteString(strings.Trim(f.lookup(strings.ToLower(key)), `"`))
		}
		v = v[i+2+j:]
	}
	return strings.TrimSpace(strings.Trim(b.String(), `"`))
}

// HardwareIDs lists, in lower case, the device IDs an INF installs on for
// arch ("amd64" or "arm64"): the IDs on its model lines, in the
// undecorated models sections and those decorated for arch.
func HardwareIDs(b []byte, arch string) []string {
	f := parseINF(decodeText(b))
	seen := map[string]bool{}
	var out []string
	for _, line := range f.lines["manufacturer"] {
		_, rhs, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		parts := splitList(rhs)
		if len(parts) == 0 {
			continue
		}
		models := strings.ToLower(parts[0])
		secs := []string{models}
		for _, deco := range parts[1:] {
			if decorationMatches(strings.ToLower(deco), arch) {
				secs = append(secs, models+"."+strings.ToLower(deco))
			}
		}
		for _, sec := range secs {
			for _, ml := range f.lines[sec] {
				_, r, ok := strings.Cut(ml, "=")
				if !ok {
					continue
				}
				ids := splitList(r)
				for _, id := range ids[min(1, len(ids)):] { // after the install section
					id = strings.ToLower(f.expand(id))
					if id != "" && len(id) < 400 && !seen[id] {
						seen[id] = true
						out = append(out, id)
					}
				}
			}
		}
	}
	return out
}

// decorationMatches reports whether a models-section decoration such as
// "ntamd64.10.0...19041" applies to arch.
func decorationMatches(deco, arch string) bool {
	rest, ok := strings.CutPrefix(deco, "nt")
	if !ok {
		return false
	}
	if rest == "" || strings.HasPrefix(rest, ".") {
		return true // any architecture
	}
	return (arch == "amd64" || arch == "arm64") && (rest == arch || strings.HasPrefix(rest, arch+"."))
}

// Components lists the software components an INF adds (AddComponent
// directives): how drivers and extension INFs bring OEM components along.
func Components(b []byte) []string { return directiveNames(b, "AddComponent") }

// Apps describes what a software-component INF's AddSoftware directives
// install: "<name> (Microsoft Store app <id>)" for SoftwareType=2, or
// "<name> (runs <binary>)" for SoftwareType=1.
func Apps(b []byte) []string {
	f := parseINF(decodeText(b))
	seen := map[string]bool{}
	var res []string
	for _, lines := range f.lines {
		for _, l := range lines {
			k, v, ok := strings.Cut(l, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "AddSoftware") {
				continue
			}
			// AddSoftware = name, [flags], install-section (flags often empty)
			parts := strings.Split(v, ",")
			name := f.expand(strings.TrimSpace(parts[0]))
			desc := name
			if len(parts) >= 3 {
				sec := f.kv[strings.ToLower(strings.TrimSpace(parts[2]))]
				switch strings.TrimSpace(sec["softwaretype"]) {
				case "2":
					desc += " (" + StoreApp + " " + f.expand(sec["softwareid"]) + ")"
				case "1":
					desc += " (runs " + f.expand(sec["softwarebinary"]) + ")"
				}
			}
			if name != "" && !seen[strings.ToLower(desc)] {
				seen[strings.ToLower(desc)] = true
				res = append(res, desc)
			}
		}
	}
	return res
}

// StoreApp marks an Apps entry that installs a Microsoft Store app.
const StoreApp = "Microsoft Store app"

// directiveNames returns the first argument of every key = ... line, in any
// section, without duplicates.
func directiveNames(b []byte, key string) []string {
	f := parseINF(decodeText(b))
	seen := map[string]bool{}
	var res []string
	for _, lines := range f.lines {
		for _, l := range lines {
			k, v, ok := strings.Cut(l, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), key) {
				continue
			}
			parts := splitList(v)
			if len(parts) == 0 {
				continue
			}
			name := f.expand(parts[0])
			if name != "" && !seen[strings.ToLower(name)] {
				seen[strings.ToLower(name)] = true
				res = append(res, name)
			}
		}
	}
	return res
}
