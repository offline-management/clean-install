// Package cloud is DiskImager's client for the offline.management portal:
// it obtains a claim code, then uploads the image straight to S3-compatible
// storage through URLs the portal signs part by part.
package cloud

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	portal "offline.management/diskimager/internal/uploadapi"
)

// Client talks to one portal.
type Client struct {
	Base string // https://host:port
	// DeviceToken, when set, identifies the PC (the DiskImager service) on
	// requests that create uploads and on device calls.
	DeviceToken string
	// MaxOffline is how long an upload keeps retrying without any
	// successful request before it gives up (default DefaultMaxOffline).
	MaxOffline time.Duration
	http       *http.Client
}

// DefaultMaxOffline is how long uploads wait for the network to return, e.g.
// while a laptop is asleep. The portal only treats an idle upload as
// abandoned after a longer time.
const DefaultMaxOffline = 24 * time.Hour

// maxBackoff caps the wait between retries, so an upload resumes soon after
// the network returns.
const maxBackoff = 30 * time.Second

// WrapTransport replaces the client's HTTP transport with wrap(current);
// for tests that simulate network loss.
func (c *Client) WrapTransport(wrap func(http.RoundTripper) http.RoundTripper) {
	c.http = &http.Client{Transport: wrap(c.http.Transport)}
}

func (c *Client) maxOffline() time.Duration {
	if c.MaxOffline > 0 {
		return c.MaxOffline
	}
	return DefaultMaxOffline
}

var dialer = &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}

// dialIPv4First connects over IPv4 where the network has it, else as
// usual. The portal tells that a PC started from its restore stick is the
// PC a backup came from partly by the address both reached it from: a
// network with IPv4 and IPv6 gave Windows one kind and the restore
// system the other, and the PC's own backup looked like another PC's.
func dialIPv4First(ctx context.Context, network, addr string) (net.Conn, error) {
	if network == "tcp" {
		if c, err := dialer.DialContext(ctx, "tcp4", addr); err == nil {
			return c, nil
		}
	}
	return dialer.DialContext(ctx, network, addr)
}

// New creates a client. pins are base64url SHA-256 fingerprints of
// certificates to accept when a server's certificate is not trusted by the
// system (self-signed portal and built-in storage).
func New(base string, pins ...string) (*Client, error) {
	var ps [][]byte
	for _, p := range pins {
		if p == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("invalid certificate pin %q", p)
		}
		ps = append(ps, b)
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialIPv4First,
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		MaxIdleConnsPerHost:   16,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Verified below: system roots first, then the pins.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("server sent no certificate")
				}
				leaf := cs.PeerCertificates[0]
				inter := x509.NewCertPool()
				for _, c := range cs.PeerCertificates[1:] {
					inter.AddCert(c)
				}
				// No ServerName means the address is an IP: a publicly trusted
				// certificate can't be checked against it, so only a pin counts.
				verr := errors.New("the server is reached by IP address and its certificate is not pinned")
				if cs.ServerName != "" {
					if _, verr = leaf.Verify(x509.VerifyOptions{DNSName: cs.ServerName, Intermediates: inter}); verr == nil {
						return nil
					}
				}
				sum := sha256.Sum256(leaf.Raw)
				for _, p := range ps {
					if hmac.Equal(sum[:], p) {
						return nil
					}
				}
				return fmt.Errorf("untrusted server certificate: %v", verr)
			},
		},
	}
	return &Client{Base: strings.TrimSuffix(base, "/"), http: &http.Client{Transport: tr}}, nil
}

// APIError is an error reply from the portal.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Message }

// IsCode reports whether err is an APIError with the given code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

func (c *Client) call(ctx context.Context, method, path, token string, in, out any) error {
	authz := ""
	if token != "" {
		authz = "Upload " + token
	}
	return c.callAuth(ctx, method, path, authz, in, out)
}

func (c *Client) callAuth(ctx context.Context, method, path, authz string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("cannot reach %s: %w", c.Base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return apiError(resp)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// Upload is a slot on the portal: its code and the token to act on it.
type Upload = portal.CreateResponse

// Status is an upload's state.
type Status = portal.StatusResponse

// Create obtains a claim code for a new upload.
func (c *Client) Create(ctx context.Context, req portal.CreateRequest) (*Upload, error) {
	var u Upload
	if err := c.callAuth(ctx, http.MethodPost, "/api/v1/uploads", c.deviceAuth(), req, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// Status returns the upload's state, including who claimed it.
func (c *Client) Status(ctx context.Context, u *Upload) (*Status, error) {
	var s Status
	if err := c.call(ctx, http.MethodGet, "/api/v1/uploads/"+u.ID, u.Token, nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Abort tells the portal the upload will not complete.
func (c *Client) Abort(ctx context.Context, u *Upload) error {
	return c.call(ctx, http.MethodPost, "/api/v1/uploads/"+u.ID+"/abort", u.Token, struct{}{}, nil)
}

// UploadLog stores the run's log with the upload.
func (c *Client) UploadLog(ctx context.Context, u *Upload, text []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.Base+"/api/v1/uploads/"+u.ID+"/log", bytes.NewReader(text))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Upload "+u.Token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("server replied %s", resp.Status)
	}
	return nil
}

// Events lets the caller show what the uploader is doing.
type Events struct {
	// WaitingForClaim is called with true while the upload is paused
	// because the image is over the anonymous limit, and false when it
	// resumes.
	WaitingForClaim func(waiting bool)
	// Retry is called when a part is retried after an error.
	Retry func(part int, err error)
	// Offline is called with true when uploading stalls on network or
	// server errors (the upload waits and retries), and with false when it
	// is moving again.
	Offline func(offline bool, err error)
}

// Sink uploads the image as it is produced. It implements dimg.Sink.
type Sink struct {
	c        *Client
	u        *Upload
	ev       Events
	partSize int
	ctx      context.Context
	cancel   context.CancelFunc

	buf   []byte
	part  int
	total int64

	pool    chan []byte
	wg      sync.WaitGroup
	errOnce sync.Once
	err     error

	waitMu  sync.Mutex
	waiting int
	done    bool

	okMu    sync.Mutex
	lastOK  time.Time // last successful request (wall clock)
	stalled int       // requests currently retrying transient errors
}

// markOK records a successful request.
func (s *Sink) markOK() {
	s.okMu.Lock()
	s.lastOK = time.Now().Round(0)
	s.okMu.Unlock()
}

// sinceOK is the time since the last successful request. Wall-clock time
// is used, so time asleep counts.
func (s *Sink) sinceOK() time.Duration {
	s.okMu.Lock()
	defer s.okMu.Unlock()
	return time.Now().Round(0).Sub(s.lastOK)
}

func (s *Sink) setStalled(on bool, err error) {
	s.okMu.Lock()
	before := s.stalled > 0
	if on {
		s.stalled++
	} else {
		s.stalled--
	}
	now := s.stalled > 0
	s.okMu.Unlock()
	if now != before && s.ev.Offline != nil {
		s.ev.Offline(now, err)
	}
}

// transient reports whether a failed request is worth retrying later.
func transient(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status >= 500 || ae.Status == http.StatusTooManyRequests || ae.Status == http.StatusRequestTimeout
	}
	return true // no response at all: network down, DNS, TLS, reset
}

// retrier runs one logical request until it succeeds, fails permanently,
// or nothing has succeeded for MaxOffline.
type retrier struct {
	s       *Sink
	backoff time.Duration
	stalled bool
}

// wait is called after a transient failure; it returns an error when the
// caller should give up.
func (r *retrier) wait(err error) error {
	if !r.stalled {
		r.stalled = true
		r.s.setStalled(true, err)
	}
	if d := r.s.sinceOK(); d > r.s.c.maxOffline() {
		return fmt.Errorf("no connection to offline.management for %s; giving up: %w", d.Round(time.Minute), err)
	}
	if r.backoff == 0 {
		r.backoff = time.Second
	}
	if e := sleepCtx(r.s.ctx, r.backoff); e != nil {
		return e
	}
	r.backoff = min(r.backoff*2, maxBackoff)
	return nil
}

// done ends the retrier after success or a permanent error.
func (r *retrier) done() {
	if r.stalled {
		r.stalled = false
		r.s.setStalled(false, nil)
	}
}

const workers = 4

// Begin starts the transfer and returns a sink for the image bytes.
func (c *Client) Begin(ctx context.Context, u *Upload, plannedBytes int64, ev Events) (*Sink, string, error) {
	var br portal.BeginResponse
	if err := c.call(ctx, http.MethodPost, "/api/v1/uploads/"+u.ID+"/begin", u.Token, portal.BeginRequest{PlannedBytes: plannedBytes}, &br); err != nil {
		return nil, "", err
	}
	if br.PartSize < 5<<20 || br.PartSize > 1<<30 {
		return nil, "", fmt.Errorf("server chose an invalid part size %d", br.PartSize)
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Sink{c: c, u: u, ev: ev, partSize: int(br.PartSize), ctx: ctx, cancel: cancel, pool: make(chan []byte, workers+1),
		lastOK: time.Now().Round(0)}
	for range workers + 1 {
		s.pool <- make([]byte, 0, s.partSize)
	}
	s.buf = <-s.pool
	return s, br.Storage, nil
}

func (s *Sink) fail(err error) {
	s.errOnce.Do(func() { s.err = err; s.cancel() })
}

func (s *Sink) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		if s.ctx.Err() != nil {
			if s.err != nil {
				return n, s.err
			}
			return n, s.ctx.Err()
		}
		k := min(len(p), s.partSize-len(s.buf))
		s.buf = append(s.buf, p[:k]...)
		p, n = p[k:], n+k
		if len(s.buf) == s.partSize {
			if err := s.flush(); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// flush hands the current buffer to an upload goroutine.
func (s *Sink) flush() error {
	if len(s.buf) == 0 {
		return nil
	}
	s.part++
	part, data := s.part, s.buf
	s.total += int64(len(data))
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.uploadPart(part, data); err != nil {
			s.fail(err)
		}
		s.pool <- data[:0]
	}()
	select {
	case s.buf = <-s.pool:
		return nil
	case <-s.ctx.Done():
		if s.err != nil {
			return s.err
		}
		return s.ctx.Err()
	}
}

func (s *Sink) setWaiting(on bool) {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	before := s.waiting > 0
	if on {
		s.waiting++
	} else {
		s.waiting--
	}
	if now := s.waiting > 0; now != before && s.ev.WaitingForClaim != nil {
		s.ev.WaitingForClaim(now)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *Sink) uploadPart(part int, data []byte) error {
	sum := md5.Sum(data)
	m := base64.StdEncoding.EncodeToString(sum[:])
	r := &retrier{s: s}
	defer r.done()
	var lastErr error
	for {
		if lastErr != nil {
			if s.ev.Retry != nil {
				s.ev.Retry(part, lastErr)
			}
			if err := r.wait(lastErr); err != nil {
				return err
			}
		}
		var pp struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		}
		err := s.c.call(s.ctx, http.MethodPost, "/api/v1/uploads/"+s.u.ID+"/parts", s.u.Token,
			portal.PartRequest{Part: part, Size: int64(len(data)), MD5: m}, &pp)
		if IsCode(err, portal.CodeClaimRequired) {
			// Over the anonymous limit: wait until someone claims the code.
			s.markOK()
			s.setWaiting(true)
			for IsCode(err, portal.CodeClaimRequired) {
				if e := sleepCtx(s.ctx, 10*time.Second); e != nil {
					s.setWaiting(false)
					return e
				}
				err = s.c.call(s.ctx, http.MethodPost, "/api/v1/uploads/"+s.u.ID+"/parts", s.u.Token,
					portal.PartRequest{Part: part, Size: int64(len(data)), MD5: m}, &pp)
				if IsCode(err, portal.CodeClaimRequired) {
					s.markOK()
				}
			}
			s.setWaiting(false)
		}
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if err != nil {
			if !transient(err) {
				return err
			}
			lastErr = err
			continue
		}
		s.markOK()
		req, err := http.NewRequestWithContext(s.ctx, http.MethodPut, pp.URL, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.ContentLength = int64(len(data))
		for k, v := range pp.Headers {
			req.Header.Set(k, v)
		}
		resp, err := s.c.http.Do(req)
		if err != nil {
			if s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			lastErr = fmt.Errorf("uploading part %d: %w", part, err)
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			s.markOK()
			return nil
		}
		lastErr = fmt.Errorf("uploading part %d: storage replied %s: %s", part, resp.Status, strings.TrimSpace(string(b)))
		// 403 is retried: a signed URL obtained before a sleep has expired.
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusRequestTimeout &&
			resp.StatusCode != http.StatusTooManyRequests {
			return lastErr // e.g. BadDigest: retrying would not help
		}
	}
}

// retryCall runs an API call, waiting out network and server errors.
func (s *Sink) retryCall(f func() error) error {
	r := &retrier{s: s}
	defer r.done()
	for {
		err := f()
		if err == nil || IsCode(err, portal.CodeClaimRequired) {
			s.markOK()
			return err
		}
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if !transient(err) {
			return err
		}
		if werr := r.wait(err); werr != nil {
			return werr
		}
	}
}

// Commit uploads the last part, completes the transfer and waits for the
// portal to verify the image.
func (s *Sink) Commit() error {
	if err := s.flush(); err != nil {
		s.Abort()
		return err
	}
	s.wg.Wait()
	if s.err != nil {
		s.Abort()
		return s.err
	}
	complete := func() error {
		return s.c.call(s.ctx, http.MethodPost, "/api/v1/uploads/"+s.u.ID+"/complete", s.u.Token,
			portal.CompleteRequest{Parts: s.part, Size: s.total}, nil)
	}
	err := s.retryCall(complete)
	if IsCode(err, portal.CodeClaimRequired) {
		s.setWaiting(true)
		for IsCode(err, portal.CodeClaimRequired) {
			if e := sleepCtx(s.ctx, 10*time.Second); e != nil {
				s.setWaiting(false)
				return e
			}
			err = s.retryCall(complete)
		}
		s.setWaiting(false)
	}
	if err != nil {
		s.Abort()
		return fmt.Errorf("completing upload: %w", err)
	}
	for {
		var st *Status
		err := s.retryCall(func() (e error) { st, e = s.c.Status(s.ctx, s.u); return e })
		if err != nil && s.ctx.Err() == nil {
			return fmt.Errorf("waiting for the server to check the image: %w", err)
		}
		if err == nil {
			switch st.Status {
			case portal.StatusReady:
				s.done = true
				s.cancel()
				return nil
			case portal.StatusVerifying:
			default:
				s.done = true
				s.cancel()
				return fmt.Errorf("the server rejected the image: %s", nonEmpty(st.Error, st.Status))
			}
		}
		if err := sleepCtx(s.ctx, 3*time.Second); err != nil {
			return err
		}
	}
}

func nonEmpty(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Abort stops the transfer and tells the portal to discard it.
func (s *Sink) Abort() {
	if s.done {
		return
	}
	s.done = true
	s.cancel()
	s.wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.c.Abort(ctx, s.u)
}

// Size returns the number of image bytes written so far.
func (s *Sink) Size() int64 { return s.total + int64(len(s.buf)) }

func (c *Client) deviceAuth() string {
	if c.DeviceToken == "" {
		return ""
	}
	return "Device " + c.DeviceToken
}

// Register registers this PC with the portal.
func (c *Client) Register(ctx context.Context, req portal.RegisterRequest) (*portal.RegisterResponse, error) {
	var r portal.RegisterResponse
	if err := c.callAuth(ctx, http.MethodPost, "/api/v1/devices", "", req, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Poll reports the PC's status and waits up to req.Wait seconds for a
// command.
func (c *Client) Poll(ctx context.Context, req portal.PollRequest) (*portal.PollResponse, error) {
	var r portal.PollResponse
	if err := c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/poll", c.deviceAuth(), req, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Enroll links this PC to the account of an enrollment token.
func (c *Client) Enroll(ctx context.Context, token string) (*portal.PollResponse, error) {
	var r portal.PollResponse
	if err := c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/enroll", c.deviceAuth(), portal.EnrollRequest{Token: token}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// WithDevice returns a copy of the client that acts as the given device.
func (c *Client) WithDevice(token string) *Client {
	cc := *c
	cc.DeviceToken = token
	return &cc
}

// Download fetches a file from the portal into w, returning its size and
// SHA-256.
func (c *Client) Download(ctx context.Context, path string, w io.Writer) (int64, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	if a := c.deviceAuth(); a != "" {
		req.Header.Set("Authorization", a)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, nil, apiError(resp)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), resp.Body)
	return n, h.Sum(nil), err
}

// ErrDamaged: a downloaded file's size or checksum is not the expected one.
var ErrDamaged = errors.New("the downloaded file is damaged (size or checksum mismatch)")

// DownloadFile downloads to dst (via dst.part). If sha256 is not empty,
// the file must have that size and hash, or it is discarded.
func (c *Client) DownloadFile(ctx context.Context, path, dst string, size int64, sha256Hex string) error {
	f, err := os.Create(dst + ".part")
	if err != nil {
		return err
	}
	n, sum, err := c.Download(ctx, path, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && sha256Hex != "" && (n != size || !strings.EqualFold(hex.EncodeToString(sum), sha256Hex)) {
		err = ErrDamaged
	}
	if err != nil {
		os.Remove(dst + ".part")
		return err
	}
	os.Remove(dst)
	return os.Rename(dst+".part", dst)
}

// UploadInventory sends a drivers-and-printers collection (a zip file).
func (c *Client) UploadInventory(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.Base+"/api/v1/devices/self/inventory", f)
	if err != nil {
		return err
	}
	req.ContentLength = st.Size()
	req.Header.Set("Content-Type", "application/zip")
	req.Header.Set("Authorization", c.deviceAuth())
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return apiError(resp)
	}
	return nil
}

// ReportAssignment tells the portal how a deployment went.
func (c *Client) ReportAssignment(ctx context.Context, id string, res portal.AssignmentResult) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/assignments/"+id, c.deviceAuth(), res, nil)
}

// ReportDiagnostic sends the answer to a diagnostic.
func (c *Client) ReportDiagnostic(ctx context.Context, id string, res portal.DiagnosticResult) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/diagnostics/"+id, c.deviceAuth(), res, nil)
}

// ReportMissing sends the devices that have no driver and returns the
// approved drivers that match them.
func (c *Client) ReportMissing(ctx context.Context, devs []portal.MissingDevice) ([]portal.DriverSuggestion, error) {
	if devs == nil {
		devs = []portal.MissingDevice{}
	}
	var resp portal.MissingResponse
	err := c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/missing", c.deviceAuth(), portal.MissingReport{Devices: devs}, &resp)
	return resp.Suggestions, err
}

// ReportScan sends DriverCheck's list of devices and their drivers.
func (c *Client) ReportScan(ctx context.Context, devs []portal.ScanDevice) (*portal.ScanResponse, error) {
	if devs == nil {
		devs = []portal.ScanDevice{}
	}
	var resp portal.ScanResponse
	err := c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/scan", c.deviceAuth(), portal.ScanReport{Devices: devs}, &resp)
	return &resp, err
}

// RequestInstall asks to install a suggested driver (chosen at the PC).
func (c *Client) RequestInstall(ctx context.Context, req portal.InstallRequest) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/missing/install", c.deviceAuth(), req, nil)
}

func apiError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e struct{ Error, Code string }
	json.Unmarshal(b, &e)
	if e.Error == "" {
		e.Error = fmt.Sprintf("server replied %s", resp.Status)
	}
	return &APIError{Status: resp.StatusCode, Code: e.Code, Message: e.Error}
}

// ---- restore ----

// RestoreStart opens a restore session for this PC.
func (c *Client) RestoreStart(ctx context.Context, m portal.RestoreMachine) (*portal.RestoreStartResponse, error) {
	var r portal.RestoreStartResponse
	if err := c.callAuth(ctx, http.MethodPost, "/api/v1/restore/sessions", "", m, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// RestoreState asks whether the session was approved, waiting up to wait
// for a change.
func (c *Client) RestoreState(ctx context.Context, token string, wait time.Duration) (*portal.RestoreState, error) {
	var r portal.RestoreState
	path := fmt.Sprintf("/api/v1/restore/self?wait=%d", int(wait.Seconds()))
	if err := c.callAuth(ctx, http.MethodGet, path, "Restore "+token, nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// RestoreLog sends the restore system's debug lines and returns the
// probes to run.
func (c *Client) RestoreLog(ctx context.Context, token string, l portal.RestoreLog) (*portal.RestoreLogResponse, error) {
	var r portal.RestoreLogResponse
	if err := c.callAuth(ctx, http.MethodPost, "/api/v1/restore/self/log", "Restore "+token, l, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// RestoreProbeResult answers a probe.
func (c *Client) RestoreProbeResult(ctx context.Context, token, id string, res portal.RestoreProbeResult) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/restore/self/probes/"+id, "Restore "+token, res, nil)
}

// RestoreProgress reports how the restore is going.
func (c *Client) RestoreProgress(ctx context.Context, token string, p portal.RestoreProgress) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/restore/self/progress", "Restore "+token, p, nil)
}

// Open fetches an absolute URL (such as a presigned storage link) over
// the pinned connection, from byte offset off.
func (c *Client) Open(ctx context.Context, url string, off int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	want := http.StatusOK
	if off > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", off))
		want = http.StatusPartialContent
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != want {
		resp.Body.Close()
		return nil, fmt.Errorf("download: server replied %s", resp.Status)
	}
	return resp.Body, nil
}

// Resuming reads a URL from the start, reconnecting where it left off
// when the connection drops, for up to patience without progress.
func (c *Client) Resuming(ctx context.Context, url string, patience time.Duration, onRetry func(error)) io.ReadCloser {
	return &resuming{c: c, ctx: ctx, url: url, patience: patience, onRetry: onRetry}
}

// ResumingFresh is Resuming for a link that expires: fresh is asked for
// the current link before every connection, and "" keeps the last one.
func (c *Client) ResumingFresh(ctx context.Context, url string, fresh func() string, patience time.Duration, onRetry func(error)) io.ReadCloser {
	return &resuming{c: c, ctx: ctx, url: url, fresh: fresh, patience: patience, onRetry: onRetry}
}

type resuming struct {
	c        *Client
	ctx      context.Context
	url      string
	fresh    func() string
	patience time.Duration
	onRetry  func(error)
	rc       io.ReadCloser
	off      int64
	lastOK   time.Time
}

func (r *resuming) Read(p []byte) (int, error) {
	if r.lastOK.IsZero() {
		r.lastOK = time.Now()
	}
	for {
		if r.rc == nil {
			if r.fresh != nil {
				if u := r.fresh(); u != "" {
					r.url = u
				}
			}
			rc, err := r.c.Open(r.ctx, r.url, r.off)
			if err != nil {
				if r.ctx.Err() != nil || time.Since(r.lastOK) > r.patience {
					return 0, err
				}
				if r.onRetry != nil {
					r.onRetry(err)
				}
				sleepCtx(r.ctx, 5*time.Second)
				continue
			}
			r.rc = rc
		}
		n, err := r.rc.Read(p)
		r.off += int64(n)
		if n > 0 {
			r.lastOK = time.Now()
		}
		if err == nil || err == io.EOF {
			return n, err
		}
		// Connection lost: reconnect on the next call.
		r.rc.Close()
		r.rc = nil
		if r.ctx.Err() != nil {
			return n, r.ctx.Err()
		}
		if n > 0 {
			return n, nil
		}
	}
}

func (r *resuming) Close() error {
	if r.rc != nil {
		return r.rc.Close()
	}
	return nil
}

// CIFacts sends what Clean Install read off the PC.
func (c *Client) CIFacts(ctx context.Context, f portal.CIFacts) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/ci/facts", c.deviceAuth(), f, nil)
}

// CIStick fetches what goes on this PC's Clean Install stick.
func (c *Client) CIStick(ctx context.Context) (*portal.CIStickPlan, error) {
	var r portal.CIStickPlan
	if err := c.callAuth(ctx, http.MethodGet, "/api/v1/devices/self/ci/stick", c.deviceAuth(), nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// CIWritten reports the stick written, or why not.
func (c *Client) CIWritten(ctx context.Context, w portal.CIWritten) error {
	return c.callAuth(ctx, http.MethodPost, "/api/v1/devices/self/ci/written", c.deviceAuth(), w, nil)
}
