//go:build windows

package main

import (
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// peDisk runs in Windows PE: on the PC the stick was made for, it finds
// the disk described in the stick's target file (ci\target.json) and
// writes a batch file for the install script to call: "set DISK=<n>", or
// "set DISKERR=<why>" (with "set DISKSWAP=1" when it is this PC but not
// its disk: the stop screen then accepts the hidden replacement-disk word).
func peDisk(targetPath, outPath string) int {
	res := ""
	want, err := readTarget(targetPath)
	if err == nil {
		err = samePC(want.Machine)
	}
	if err == nil {
		var n int
		if n, err = chooseDisk(want.CIDisk, probeDisks()); err == nil {
			res = fmt.Sprintf("set DISK=%d\r\n", n)
		} else {
			res = "set DISKSWAP=1\r\n"
		}
	}
	if err != nil {
		res += "set DISKERR=" + batchSafe(err.Error()) + "\r\n"
	}
	if err := os.WriteFile(outPath, []byte(res), 0o644); err != nil {
		return 1
	}
	return 0
}

//go:embed letsencrypt-roots.pem
var leRoots []byte

// peReport runs in Windows PE: it tells the website how far the install
// has got (for the phone page) or a fact for its statistics (disk: a
// replacement disk's serial number), trying for up to wait. Best effort: a PC
// without wired internet can't report until Windows has its Wi-Fi.
func peReport(urlFile, stage string, wait time.Duration, disk string) int {
	b, err := os.ReadFile(urlFile)
	if err != nil {
		return 1
	}
	u := strings.TrimSpace(string(b))
	exec.Command("wpeutil", "InitializeNetwork").Run()
	// Windows PE has no certificate store: trust the site's CA (Let's
	// Encrypt) explicitly when the system can't.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(leRoots)
	clients := []*http.Client{
		{Timeout: 15 * time.Second},
		{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(5 * time.Second) {
		for _, c := range clients {
			v := url.Values{"stage": {stage}}
			if disk != "" {
				v.Set("disk", disk)
			}
			resp, err := c.PostForm(u, v)
			if err != nil {
				continue
			}
			resp.Body.Close()
			if resp.StatusCode/100 == 2 {
				return 0
			}
			return 1 // the site answered no: trying again won't help
		}
	}
	return 1
}
