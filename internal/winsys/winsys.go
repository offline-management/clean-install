//go:build windows

// Package winsys holds the Windows plumbing DiskImager and DriverCheck
// share: running hidden commands and PowerShell, the firmware's system
// information, the Windows version, the driver store, and files.
package winsys

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"offline.management/diskimager/internal/oneline"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"offline.management/diskimager/internal/goldsrc"
)

// HiddenCmd is a command that opens no console window.
func HiddenCmd(ctx context.Context, exe string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

// System32 returns the path of a program in System32.
func System32(name string) string {
	winDir, _ := windows.GetSystemWindowsDirectory()
	return filepath.Join(winDir, "System32", name)
}

// PowerShell runs a script with extra environment variables, which is how
// untrusted values reach scripts: never spliced into the script text.
func PowerShell(ctx context.Context, script string, env []string) (string, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := HiddenCmd(ctx, System32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	// Only stdout carries the reply. PowerShell writes progress records
	// ("Preparing modules for first use") to stderr as CLIXML.
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("powershell: %v: %s %s", err, strings.TrimSpace(string(out)), strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// PowerShellLines runs a script like PowerShell, giving each line of its
// output to line as it is printed (a long script's progress).
func PowerShellLines(ctx context.Context, script string, env []string, line func(string)) (string, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := HiddenCmd(ctx, System32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var out strings.Builder
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		out.WriteString(sc.Text() + "\n")
		line(sc.Text())
	}
	if err := cmd.Wait(); err != nil {
		return out.String(), fmt.Errorf("powershell: %v", err)
	}
	return out.String(), nil
}

// ReplyLine returns the first output line starting with one of the prefixes.
func ReplyLine(s string, prefixes ...string) string {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		for _, p := range prefixes {
			if strings.HasPrefix(l, p) {
				return l
			}
		}
	}
	return ""
}

var (
	procGetSystemFirmwareTable          = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")
	procSetupGetInfDriverStoreLocationW = windows.NewLazySystemDLL("setupapi.dll").NewProc("SetupGetInfDriverStoreLocationW")
)

// SysInfo is the firmware's system information (SMBIOS type 1).
type SysInfo struct {
	UUID   string // "" if none
	Serial string
	Maker  string
	Model  string
}

// Hardware is the maker and model, e.g. "Dell Inc. OptiPlex 7090".
func (s SysInfo) Hardware() string { return goldsrc.Hardware(s.Maker, s.Model) }

// SMBIOSSystem returns the SMBIOS system UUID ("" if none), serial, maker
// and model (as the firmware has them; may be placeholders).
func SMBIOSSystem() (si SysInfo) {
	const rsmb = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
	n, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, 0, 0)
	if n == 0 || n > 1<<20 {
		return si
	}
	buf := make([]byte, n)
	if r, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n); r == 0 {
		return si
	}
	data := buf[8:min(len(buf), 8+int(binary.LittleEndian.Uint32(buf[4:])))]
	for i := 0; i+4 <= len(data); {
		typ, l := data[i], int(data[i+1])
		if l < 4 || i+l > len(data) {
			return si
		}
		// The string set follows the formatted area and ends with two NULs.
		j := i + l
		for j+1 < len(data) && (data[j] != 0 || data[j+1] != 0) {
			j++
		}
		if typ == 1 && l >= 0x19 {
			set := data[i+l : min(j+1, len(data))]
			si.Maker, si.Model, si.Serial = smbiosString(set, data[i+4]), smbiosString(set, data[i+5]), smbiosString(set, data[i+7])
			u := data[i+8 : i+24]
			zero, ones := true, true
			for _, b := range u {
				zero, ones = zero && b == 0, ones && b == 0xFF
			}
			if !zero && !ones {
				// The first three fields are little-endian, as Windows shows them.
				si.UUID = fmt.Sprintf("%08X-%04X-%04X-%X-%X", binary.LittleEndian.Uint32(u[0:]), binary.LittleEndian.Uint16(u[4:]),
					binary.LittleEndian.Uint16(u[6:]), u[8:10], u[10:16])
			}
			return si
		}
		i = j + 2
	}
	return si
}

// smbiosString returns string number idx (1-based) of an SMBIOS string set.
func smbiosString(set []byte, idx byte) string {
	if idx == 0 {
		return ""
	}
	for k, s := range strings.Split(string(set), "\x00") {
		if k+1 == int(idx) {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// OSVersion is the running Windows version.
type OSVersion struct {
	ProductName    string `json:"productName"`
	EditionID      string `json:"editionId"`
	DisplayVersion string `json:"displayVersion"`
	Major          uint32 `json:"major"`
	Minor          uint32 `json:"minor"`
	Build          uint32 `json:"build"`
	UBR            uint64 `json:"ubr"`
}

// String is e.g. "Windows 11 Pro 24H2 (build 26100.2894)".
func (v OSVersion) String() string {
	return strings.TrimSpace(fmt.Sprintf("%s %s (build %d.%d)", Win11Name(v.ProductName, v.Build), v.DisplayVersion, v.Build, v.UBR))
}

// Win11Name corrects the product name Windows 11 keeps in the registry:
// it still says "Windows 10" there; build 22000 and later is Windows 11.
func Win11Name(name string, build uint32) string {
	if build >= 22000 && strings.HasPrefix(name, "Windows 10") {
		return "Windows 11" + strings.TrimPrefix(name, "Windows 10")
	}
	return name
}

// ReadOSVersion reads the running Windows version.
func ReadOSVersion() OSVersion {
	v := windows.RtlGetVersion()
	m := OSVersion{Major: v.MajorVersion, Minor: v.MinorVersion, Build: v.BuildNumber}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		m.ProductName, _, _ = k.GetStringValue("ProductName")
		m.EditionID, _, _ = k.GetStringValue("EditionID")
		m.DisplayVersion, _, _ = k.GetStringValue("DisplayVersion")
		m.UBR, _, _ = k.GetIntegerValue("UBR")
		k.Close()
	}
	return m
}

// DriverStoreINF returns the driver-store copy of an installed oemN.inf.
func DriverStoreINF(published string) (string, error) {
	if err := procSetupGetInfDriverStoreLocationW.Find(); err != nil {
		return "", err
	}
	name, _ := windows.UTF16PtrFromString(published)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	var need uint32
	r, _, err := procSetupGetInfDriverStoreLocationW.Call(uintptr(unsafe.Pointer(name)), 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&need)))
	if r == 0 {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// ZipDir adds the files under dir to the zip below prefix.
func ZipDir(zw *zip.Writer, dir, prefix string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		w, err := zw.CreateHeader(&zip.FileHeader{Name: prefix + "/" + filepath.ToSlash(rel), Method: zip.Deflate})
		if err != nil {
			return err
		}
		_, err = io.Copy(w, in)
		return err
	})
}

// SecureDir creates dir and dir\logs, readable only by SYSTEM and
// administrators, so the PC's users cannot read the device credential.
//
// A standard user can create this folder (or files in it) first, in
// ProgramData, before DiskImager does. So whatever is already there is
// taken over: the folder and everything in it get the Administrators group
// as owner and only the inherited permissions, and links or junctions in
// it are deleted (never followed). A folder that is itself a link is moved
// aside.
func SecureDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil && isLink(fi) {
		if err := os.Rename(dir, fmt.Sprintf("%s.link-%d", dir, time.Now().Unix())); err != nil {
			return fmt.Errorf("%s is a link and cannot be moved aside: %w", dir, err)
		}
	}
	for _, d := range []string{dir, filepath.Join(dir, "logs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	enablePrivilege("SeRestorePrivilege") // to set an owner other than ourselves
	enablePrivilege("SeTakeOwnershipPrivilege")
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
		return err
	}
	// An empty ACL (no entries of its own). Not ACLFromEntries(nil, nil):
	// on some Windows builds (24H2 26100.1742) SetEntriesInAcl returns no
	// ACL at all for no entries, and x/sys then dereferences nil.
	esd, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		return err
	}
	empty, _, err := esd.DACL()
	if err != nil {
		return err
	}
	err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if isLink(fi) {
			return os.Remove(p) // removes the link itself
		}
		// No entries of its own: only what it inherits from dir.
		return windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, owner, nil, empty, nil)
	})
	if err != nil {
		return err
	}
	return os.MkdirAll(filepath.Join(dir, "logs"), 0o700) // in case logs was a link
}

// isLink reports a symbolic link, junction or other reparse point.
func isLink(fi fs.FileInfo) bool {
	if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return true
	}
	a, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// enablePrivilege turns on a privilege the process token has (SYSTEM and
// elevated administrators have these); a missing one is ignored.
func enablePrivilege(name string) {
	var tok windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok) != nil {
		return
	}
	defer tok.Close()
	var luid windows.LUID
	if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid) != nil {
		return
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
	windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

// CopyFile copies src to dst. A running dst is renamed out of the way (it
// can be renamed but not overwritten).
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		old := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	return os.Rename(tmp, dst)
}

// Log is a log file kept under 5 MB.
type Log struct {
	mu   sync.Mutex
	Path string
}

func (l *Log) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, err := os.Stat(l.Path); err == nil && st.Size() > 5<<20 {
		os.Rename(l.Path, l.Path+".1")
	}
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	// Names and messages from the portal and other PCs: no line breaks.
	fmt.Fprintf(f, "%s %s\r\n", time.Now().Format("2006-01-02 15:04:05.000"), oneline.Of(fmt.Sprintf(format, args...)))
	f.Close()
}

// EnablePrivilege switches on a privilege the process holds but has off,
// such as SeBackupPrivilege or SeSystemEnvironmentPrivilege.
func EnablePrivilege(name string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
		return err
	}
	// GetLastError below must run on the same thread as the call.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	// AdjustTokenPrivileges succeeds even when the privilege is not held.
	if e := windows.GetLastError(); e == windows.ERROR_NOT_ALL_ASSIGNED {
		return errors.New("this account does not hold " + name)
	}
	return nil
}
