// Package agent is the core of the DiskImager service: it registers the PC
// with the portal, reports its status, runs backups on command from the
// website or the local tray, and keeps its identity on disk. It is
// platform independent; the Windows service supplies the backup itself.
package agent

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"offline.management/diskimager/internal/cloud"
	"offline.management/diskimager/internal/diag"
	"offline.management/diskimager/internal/release"
	api "offline.management/diskimager/internal/uploadapi"
)

// State is what the service keeps on disk.
type State struct {
	DeviceID    string `json:"deviceId,omitempty"`
	Token       string `json:"token,omitempty"`
	Code        string `json:"code,omitempty"`
	CodeDisplay string `json:"codeDisplay,omitempty"`
	StatusURL   string `json:"statusUrl,omitempty"`
	Owner       string `json:"owner,omitempty"`
	EnrollToken string `json:"enrollToken,omitempty"` // from the installer, not yet used
	InitialDone bool   `json:"initialDone,omitempty"`
	// Collected: the drivers and printers were collected once, right after
	// the install (before any backup), so the organization's driver
	// library knows this PC's hardware from the start.
	Collected bool            `json:"collected,omitempty"`
	Last      *api.LastBackup `json:"last,omitempty"`
	// Running is set while a backup runs, so one cut off by a restart or
	// crash is reported as such.
	Running *RunningBackup `json:"running,omitempty"`
	// HealthyVersion is the version that last talked to the portal
	// successfully; the upgrade helper waits for it to change.
	HealthyVersion string    `json:"healthyVersion,omitempty"`
	HealthyAt      time.Time `json:"healthyAt,omitzero"`
	FailedUpgrade  *Failed   `json:"failedUpgrade,omitempty"`

	// The hardware this state belongs to. A restored system that starts
	// on other hardware sees different values.
	MachineID string `json:"machineId,omitempty"`
	DiskID    string `json:"diskId,omitempty"`
	// RestoredFrom is the credential of the PC this system was restored
	// from, until it has registered as a PC of its own.
	RestoredFrom string `json:"restoredFrom,omitempty"`
}

// Failed records an upgrade that did not work.
type Failed struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Reason  string    `json:"reason"`
}

// RunningBackup records a backup in progress.
type RunningBackup struct {
	Origin  string    `json:"origin"`
	Started time.Time `json:"started"`
}

// LoadState reads the state file; a missing file is an empty state.
func LoadState(path string) (*State, error) {
	var st State
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &st, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, json.Unmarshal(b, &st)
}

// SaveState writes the state file atomically.
func SaveState(path string, st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Progress is a backup's progress as the backup reports it.
type Progress struct {
	Phase        string
	Busy         bool
	Done, Total  int64
	WaitingClaim bool
}

// Job is one running backup.
type Job struct {
	Origin  string
	Full    bool          // a new full image was asked for (else incremental if possible)
	Gold    bool          // a gold-source capture (always full)
	Client  *cloud.Client // acts as this device
	Started time.Time

	mu       sync.Mutex
	source   func() Progress
	uploadID string
}

// SetSource tells the agent how to read the backup's progress.
func (j *Job) SetSource(f func() Progress) { j.mu.Lock(); j.source = f; j.mu.Unlock() }

// SetUpload records the portal upload the backup goes to.
func (j *Job) SetUpload(id string) { j.mu.Lock(); j.uploadID = id; j.mu.Unlock() }

func (j *Job) progress() (Progress, string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.source == nil {
		return Progress{Phase: "Starting", Busy: true}, j.uploadID
	}
	return j.source(), j.uploadID
}

// BackupFunc performs one backup and returns the image size.
type BackupFunc func(ctx context.Context, j *Job) (int64, error)

// Config configures the agent.
type Config struct {
	Client    *cloud.Client
	StatePath string
	Info      func() api.DeviceInfo
	Backup    BackupFunc
	Logf      func(format string, args ...any)
	// PollWait is how long an idle poll waits for a command (default 25 s).
	PollWait time.Duration
	// Busy reports how often status is sent during a backup (default 3 s).
	BusyInterval time.Duration

	// Upgrades: this build's version and architecture, the release key
	// built into it, where downloads go, and how to install one. Without
	// ApplyUpgrade and ReleaseKey the agent never upgrades.
	Version      string
	Arch         string
	ReleaseKey   ed25519.PublicKey
	UpdateDir    string
	ApplyUpgrade func(exe, version string) error

	// Drivers and printers. Collect gathers and uploads them; Deploy
	// installs one assignment and returns a short report. Either may be nil.
	// Hardware identifies the machine and its system disk. When either
	// differs from what the state recorded, the system was restored onto
	// other hardware (or its disk replaced): Moved is called, and on
	// another machine the PC registers as a new PC of the same account.
	Hardware func() (machine, disk string)
	Moved    func(newMachine bool)

	Collect func(ctx context.Context, c *cloud.Client, setTask func(string)) (string, error)
	Deploy  func(ctx context.Context, c *cloud.Client, a api.Assignment, setTask func(string)) (string, error)
	// Diagnose answers a read-only diagnostic (see internal/diag).
	Diagnose func(ctx context.Context, d api.Diagnostic) (output string, err error)
	// Restart restarts the computer (CommandRestart, its Arg passed on);
	// nil: not supported.
	Restart func(arg string) error
	// USB lists the USB sticks plugged in and the restore stick being
	// written; WriteUSB starts writing the restore system to one
	// (CommandWriteUSB). Nil: not supported.
	USB      func() ([]api.USBStick, *api.USBWrite)
	WriteUSB func(id string) error
	// CancelUSB stops writing the stick (CommandCancel). Nil: it can't be
	// stopped.
	CancelUSB func()
	// Uninstall removes DiskImager from the PC (the PC was removed on the
	// website). On success the program is to stop.
	Uninstall func() error

	// FindMissing lists devices that have no driver. They are reported
	// every MissingEvery (default 30 minutes) and after each install; the
	// portal answers with the approved drivers that match, which the tray
	// offers to the person at the PC. Nil disables this.
	FindMissing  func(ctx context.Context) ([]api.MissingDevice, error)
	MissingEvery time.Duration

	// DriverCheck. App is sent at registration (api.AppDriverCheck). Scan
	// lists every device and its driver; it is reported like FindMissing
	// (every MissingEvery, after each install, and after a collection).
	App  string
	Scan func(ctx context.Context) ([]api.ScanDevice, error)
}

const taskWakeEvery = 5 * time.Second

// infoRefresh is how often the PC's details are sent again: its setup and
// join state can change without a restart.
const infoRefresh = 30 * time.Minute

// task is a collection or a deployment, run one at a time.
type task struct {
	collect    bool
	thenBackup bool // the initial backup, once the first collection is done
	assignment api.Assignment
	diagnostic *api.Diagnostic
}

// failedRetry is how long a version that failed to install is skipped
// (unless the account asks for it explicitly).
const failedRetry = 24 * time.Hour

// Agent is the running service core.
type Agent struct {
	cfg Config

	mu         sync.Mutex
	st         *State
	job        *Job
	cancelJob  context.CancelFunc
	connected  bool
	lastErr    string
	pollCancel context.CancelFunc
	jobsDone   chan struct{}
	baseCtx    context.Context
	upgrading  string // version being installed

	tasks       chan task
	missingKick chan struct{}
	suggestions []api.DriverSuggestion
	scan        *api.ScanResponse
	scannedAt   time.Time
	gathered    string
	gatherErr   string
	taskText    string
	taskWoke    time.Time
	seen        map[string]bool // assignment IDs already queued this run
}

// New loads the agent's state.
func New(cfg Config) (*Agent, error) {
	if cfg.PollWait == 0 {
		cfg.PollWait = 25 * time.Second
	}
	if cfg.BusyInterval == 0 {
		cfg.BusyInterval = 3 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		return nil, err
	}
	st, err := LoadState(cfg.StatePath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", cfg.StatePath, err)
	}
	if cfg.MissingEvery == 0 {
		cfg.MissingEvery = 30 * time.Minute
	}
	a := &Agent{cfg: cfg, st: st, jobsDone: make(chan struct{}, 1), tasks: make(chan task, 64), seen: map[string]bool{},
		missingKick: make(chan struct{}, 1)}
	a.checkHardware()
	if r := st.Running; r != nil {
		cfg.Logf("the backup started %s was interrupted (service restart, shutdown or crash)", r.Started.Format(time.DateTime))
		st.Last = &api.LastBackup{Finished: time.Now(), OK: false, Origin: r.Origin,
			Message: "interrupted: the service stopped during the backup (restart, shutdown or crash)"}
		st.Running = nil
		a.save()
	}
	return a, nil
}

func (a *Agent) save() {
	if err := SaveState(a.cfg.StatePath, a.st); err != nil {
		a.cfg.Logf("saving state: %v", err)
	}
}

// LocalStatus is what the tray icon sees.
type LocalStatus struct {
	Registered  bool             `json:"registered"`
	Connected   bool             `json:"connected"`
	Error       string           `json:"error,omitempty"`
	Code        string           `json:"code,omitempty"`
	CodeDisplay string           `json:"codeDisplay,omitempty"`
	StatusURL   string           `json:"statusUrl,omitempty"`
	Owner       string           `json:"owner,omitempty"`
	DeviceID    string           `json:"deviceId,omitempty"`
	Status      api.DeviceStatus `json:"status"`
	// Approved drivers for devices on this PC that have none.
	Suggestions []api.DriverSuggestion `json:"suggestions,omitempty"`
	// DriverCheck: the last scan's summary and when it was sent, and the
	// last collection's outcome.
	Scan      *api.ScanResponse `json:"scan,omitempty"`
	ScannedAt time.Time         `json:"scannedAt,omitzero"`
	Gathered  string            `json:"gathered,omitempty"`
	GatherErr string            `json:"gatherErr,omitempty"`
}

func (a *Agent) deviceStatus() api.DeviceStatus {
	ds := api.DeviceStatus{State: api.DeviceIdle, Last: a.st.Last}
	if j := a.job; j != nil {
		p, up := j.progress()
		ds = api.DeviceStatus{State: api.DeviceImaging, Phase: p.Phase, Busy: p.Busy, Done: p.Done, Total: p.Total,
			UploadID: up, Origin: j.Origin, StartedAt: j.Started, WaitingClaim: p.WaitingClaim, Last: a.st.Last}
	}
	ds.Updating = a.upgrading
	ds.Task = a.taskText
	if a.cfg.USB != nil {
		ds.USB, ds.USBWrite = a.cfg.USB()
	}
	if f := a.st.FailedUpgrade; f != nil && time.Since(f.At) < failedRetry {
		ds.UpdateError = fmt.Sprintf("Update to %s failed: %s", f.Version, f.Reason)
	}
	return ds
}

// pageURL is this PC's page on the portal this DiskImager talks to: the
// page the portal named at registration, on today's portal address. The
// address saved then may be an old one (the portal moved).
func (a *Agent) pageURL() string {
	if a.cfg.Client == nil {
		return a.st.StatusURL
	}
	return rebase(a.st.StatusURL, a.cfg.Client.Base)
}

// rebase puts the path and query of link on base.
func rebase(link, base string) string {
	u, err := url.Parse(link)
	if link == "" || base == "" || err != nil || !strings.HasPrefix(u.Path, "/") {
		return link
	}
	u.Scheme, u.Host, u.User = "", "", nil
	return strings.TrimSuffix(base, "/") + u.String()
}

// Status returns the current state for local display.
func (a *Agent) Status() LocalStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return LocalStatus{Registered: a.st.DeviceID != "", Connected: a.connected, Error: a.lastErr,
		Code: a.st.Code, CodeDisplay: a.st.CodeDisplay, StatusURL: a.pageURL(), Owner: a.st.Owner,
		DeviceID: a.st.DeviceID, Status: a.deviceStatus(), Suggestions: append([]api.DriverSuggestion(nil), a.suggestions...),
		Scan: a.scan, ScannedAt: a.scannedAt, Gathered: a.gathered, GatherErr: a.gatherErr}
}

// Client is the portal client acting as this PC (nil before it is
// registered).
func (a *Agent) Client() *cloud.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.Token == "" {
		return nil
	}
	return a.cfg.Client.WithDevice(a.st.Token)
}

// ErrBusy is returned when a backup is already running.
var ErrBusy = errors.New("a backup is already running")

// StartBackup starts a backup now.
func (a *Agent) StartBackup(origin string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.startLocked(origin, false)
}

// StartFullBackup is StartBackup for a new full image.
func (a *Agent) StartFullBackup(origin string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.startLocked(origin, true)
}

func (a *Agent) startLocked(origin string, full bool) error { return a.startJob(origin, full, false) }

// startJob starts a backup (gold: a gold-source capture); a.mu is held.
func (a *Agent) startJob(origin string, full, gold bool) error {
	if a.cfg.Backup == nil {
		return errors.New("this program does not make backups") // Clean Install
	}
	if a.job != nil {
		return ErrBusy
	}
	if a.upgrading != "" {
		return fmt.Errorf("DiskImager is updating to %s; try again in a minute", a.upgrading)
	}
	if a.st.DeviceID == "" || a.baseCtx == nil {
		return errors.New("the PC is not connected to offline.management yet")
	}
	ctx, cancel := context.WithCancel(a.baseCtx)
	j := &Job{Origin: origin, Full: full || gold, Gold: gold, Client: a.cfg.Client.WithDevice(a.st.Token), Started: time.Now()}
	a.job, a.cancelJob = j, cancel
	a.st.Running = &RunningBackup{Origin: origin, Started: j.Started}
	a.save()
	if gold {
		a.cfg.Logf("gold-source capture started (%s)", origin)
	} else {
		a.cfg.Logf("backup started (%s)", origin)
	}
	go func() {
		size, err := a.cfg.Backup(ctx, j)
		cancel()
		last := &api.LastBackup{Finished: time.Now(), OK: err == nil, Size: size, Origin: origin}
		switch {
		case err == nil:
			a.cfg.Logf("backup finished: %d bytes", size)
		case errors.Is(err, context.Canceled) && a.baseCtx.Err() != nil:
			last.Message = "interrupted: the service stopped during the backup"
			a.cfg.Logf("backup stopped with the service")
		case errors.Is(err, context.Canceled):
			last.Message = "cancelled"
			a.cfg.Logf("backup cancelled")
		default:
			last.Message = err.Error()
			a.cfg.Logf("backup failed: %v", err)
		}
		a.mu.Lock()
		a.job, a.cancelJob = nil, nil
		a.st.Last, a.st.Running = last, nil
		a.save()
		a.mu.Unlock()
		select {
		case a.jobsDone <- struct{}{}:
		default:
		}
		a.wake()
	}()
	a.wakeLocked()
	return nil
}

// Cancel stops the running backup, if any.
func (a *Agent) Cancel() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelJob == nil {
		return false
	}
	a.cancelJob()
	return true
}

// wake ends a waiting poll so that a status change is reported at once.
func (a *Agent) wake() { a.mu.Lock(); a.wakeLocked(); a.mu.Unlock() }

func (a *Agent) wakeLocked() {
	if a.pollCancel != nil {
		a.pollCancel()
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run talks to the portal until ctx ends. Backups started by Run end with
// ctx too.
func (a *Agent) Run(ctx context.Context) error {
	a.mu.Lock()
	a.baseCtx = ctx
	a.mu.Unlock()
	go a.taskWorker(ctx)
	if a.cfg.FindMissing != nil || a.cfg.Scan != nil {
		go a.missingWatcher(ctx)
	}
	backoff := time.Second
	sentInfo, infoAt := false, time.Time{}
	fail := func(what string, err error) {
		if ctx.Err() != nil {
			return
		}
		a.mu.Lock()
		a.connected, a.lastErr = false, fmt.Sprintf("%s: %v", what, err)
		a.mu.Unlock()
		a.cfg.Logf("%s: %v (retrying in %s)", what, err, backoff)
		sleep(ctx, backoff)
		backoff = min(backoff*2, time.Minute)
	}
	for ctx.Err() == nil {
		a.mu.Lock()
		registered := a.st.DeviceID != ""
		enroll := a.st.EnrollToken
		a.mu.Unlock()

		if !registered {
			if err := a.register(ctx); err != nil {
				fail("registering", err)
			}
			sentInfo = true
			continue
		}
		if enroll != "" {
			a.enroll(ctx, enroll)
		}
		a.mu.Lock()
		if !a.st.Collected && a.cfg.Collect != nil {
			// Drivers first: a few minutes, and the backup can wait for them.
			initial := !a.st.InitialDone && a.st.Owner == ""
			a.st.Collected, a.st.InitialDone = true, true
			a.save()
			a.queueTask(task{collect: true, thenBackup: initial})
		} else if !a.st.InitialDone && a.st.Owner == "" && a.job == nil {
			a.st.InitialDone = true
			a.save()
			a.startLocked(api.OriginInitial, true)
		}
		req := api.PollRequest{Status: a.deviceStatus()}
		if req.Status.State != api.DeviceImaging {
			req.Wait = int(a.cfg.PollWait / time.Second)
		}
		if (!sentInfo || time.Since(infoAt) >= infoRefresh) && a.cfg.Info != nil {
			in := a.cfg.Info()
			req.Info, infoAt = &in, time.Now()
		}
		pctx, pcancel := context.WithCancel(ctx)
		a.pollCancel = pcancel
		client := a.cfg.Client.WithDevice(a.st.Token)
		a.mu.Unlock()

		resp, err := client.Poll(pctx, req)
		woken := pctx.Err() != nil && ctx.Err() == nil
		pcancel()
		a.mu.Lock()
		a.pollCancel = nil
		a.mu.Unlock()
		if woken {
			continue // status changed during the wait: report it now
		}
		var ae *cloud.APIError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
			a.cfg.Logf("the portal no longer knows this PC; registering again")
			a.mu.Lock()
			init := a.st.InitialDone
			*a.st = State{InitialDone: init, Last: a.st.Last}
			a.save()
			a.mu.Unlock()
			continue
		}
		if err != nil {
			fail("contacting the portal", err)
			continue
		}
		backoff = time.Second
		sentInfo = true
		a.mu.Lock()
		a.connected, a.lastErr = true, ""
		if a.cfg.Version != "" && a.st.HealthyVersion != a.cfg.Version {
			a.st.HealthyVersion, a.st.HealthyAt = a.cfg.Version, time.Now()
			a.save()
		}
		if resp.Owner != a.st.Owner {
			a.cfg.Logf("account: %q", resp.Owner)
			a.st.Owner = resp.Owner
			a.save()
		}
		imaging := a.job != nil
		a.mu.Unlock()
		for _, as := range resp.Assignments {
			if !a.seen[as.ID] { // seen is only used by this goroutine
				a.seen[as.ID] = true
				a.cfg.Logf("assignment from the website: install %s", describeAssignment(as))
				a.queueTask(task{assignment: as})
			}
		}
		for _, d := range resp.Diagnostics {
			if !a.seen[d.ID] {
				a.seen[d.ID] = true
				a.cfg.Logf("diagnostic from the website: %s %s", d.Kind, d.Path)
				a.queueTask(task{diagnostic: &d})
			}
		}
		if resp.Upgrade != nil {
			explicit := resp.Command != nil && resp.Command.Type == api.CommandUpgrade
			a.maybeUpgrade(ctx, resp.Upgrade, explicit)
		}
		if c := resp.Command; c != nil {
			a.cfg.Logf("command from the website: %s", c.Type)
			switch c.Type {
			case api.CommandBackup, api.CommandFull, api.CommandGold:
				a.mu.Lock()
				err := a.startJob(api.OriginWeb, c.Type == api.CommandFull, c.Type == api.CommandGold)
				a.mu.Unlock()
				if err != nil {
					a.cfg.Logf("cannot start backup: %v", err)
				}
			case api.CommandCancel:
				a.Cancel()
				if a.cfg.CancelUSB != nil {
					a.cfg.CancelUSB()
				}
			case api.CommandInventory:
				a.queueTask(task{collect: true})
			case api.CommandRestart:
				a.restart(c.Arg)
			case api.CommandUninstall:
				a.uninstall()
			case api.CommandWriteUSB:
				if a.cfg.WriteUSB == nil {
					a.cfg.Logf("write-usb: not supported here")
				} else if err := a.cfg.WriteUSB(c.Arg); err != nil {
					a.cfg.Logf("write-usb: %v", err)
				}
			}
			continue
		}
		if imaging {
			select {
			case <-ctx.Done():
			case <-a.jobsDone:
			case <-time.After(a.cfg.BusyInterval):
			}
		}
	}
	// Stop a running backup and let it clean up (snapshots, the portal).
	a.mu.Lock()
	running := a.cancelJob != nil
	if running {
		a.cancelJob()
	}
	a.mu.Unlock()
	if running {
		select {
		case <-a.jobsDone:
		case <-time.After(20 * time.Second):
		}
	}
	return ctx.Err()
}

// Gather queues a collection of this PC's drivers (DriverCheck runs one
// at every start).
func (a *Agent) Gather() { a.queueTask(task{collect: true}) }

func (a *Agent) register(ctx context.Context) error {
	a.mu.Lock()
	req := api.RegisterRequest{EnrollToken: a.st.EnrollToken, RestoredFrom: a.st.RestoredFrom, App: a.cfg.App}
	a.mu.Unlock()
	if a.cfg.Info != nil {
		req.DeviceInfo = a.cfg.Info()
	}
	r, err := a.cfg.Client.Register(ctx, req)
	if err != nil {
		return err
	}
	if r.Warning != "" {
		a.cfg.Logf("registration: %s", r.Warning)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.st.DeviceID, a.st.Token, a.st.Code, a.st.CodeDisplay, a.st.StatusURL, a.st.Owner =
		r.ID, r.Token, r.Code, r.CodeDisplay, r.StatusURL, r.Owner
	a.st.EnrollToken, a.st.RestoredFrom = "", ""
	if r.Owner != "" {
		a.st.InitialDone = true // enrolled PCs back up when their account says so
	}
	a.connected, a.lastErr = true, ""
	a.save()
	a.cfg.Logf("registered as %s, machine code %s, account %q", r.ID, r.CodeDisplay, r.Owner)
	return nil
}

func (a *Agent) enroll(ctx context.Context, tok string) {
	a.mu.Lock()
	client := a.cfg.Client.WithDevice(a.st.Token)
	a.mu.Unlock()
	r, err := client.Enroll(ctx, tok)
	var ae *cloud.APIError
	if err != nil && !errors.As(err, &ae) {
		a.cfg.Logf("enrolling: %v (will retry)", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.st.EnrollToken = ""
	if err != nil {
		a.cfg.Logf("enrolling: %v", err)
	} else {
		a.st.Owner = r.Owner
		a.cfg.Logf("enrolled into account %q", r.Owner)
	}
	a.save()
}

// maybeUpgrade installs an offered release if it is genuine, newer, and
// the PC is idle.
func (a *Agent) maybeUpgrade(ctx context.Context, o *api.UpgradeOffer, explicit bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.ApplyUpgrade == nil || a.job != nil || a.upgrading != "" {
		return
	}
	if f := a.st.FailedUpgrade; f != nil && f.Version == o.Version && time.Since(f.At) < failedRetry && !explicit {
		return
	}
	if err := o.Manifest.Verify(a.cfg.ReleaseKey); err != nil {
		a.failUpgradeLocked(o.Version, err)
		return
	}
	if o.Arch != a.cfg.Arch || !release.Newer(o.Version, a.cfg.Version) {
		return // never sideways or backwards, whatever the portal says
	}
	a.upgrading = o.Version
	a.wakeLocked()
	a.cfg.Logf("upgrading to %s", o.Version)
	go func() {
		path, err := a.download(ctx, o)
		if err == nil {
			err = a.cfg.ApplyUpgrade(path, o.Version)
		}
		if err != nil {
			a.mu.Lock()
			a.failUpgradeLocked(o.Version, err)
			a.upgrading = ""
			a.mu.Unlock()
			a.wake()
			return
		}
		// The installer stops this service shortly. If that never happens,
		// allow backups again after a while.
		time.AfterFunc(10*time.Minute, func() {
			a.mu.Lock()
			if a.upgrading == o.Version {
				a.upgrading = ""
				a.failUpgradeLocked(o.Version, errors.New("the installer did not restart the service"))
			}
			a.mu.Unlock()
		})
	}()
}

func (a *Agent) failUpgradeLocked(version string, err error) {
	a.cfg.Logf("upgrade to %s failed: %v", version, err)
	a.st.FailedUpgrade = &Failed{Version: version, At: time.Now(), Reason: err.Error()}
	a.save()
}

// download fetches the release and checks it against the signed manifest.
func (a *Agent) download(ctx context.Context, o *api.UpgradeOffer) (string, error) {
	if err := os.MkdirAll(a.cfg.UpdateDir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(a.cfg.UpdateDir, "DiskImager-"+o.Version+".exe")
	if o.SHA256 == "" {
		return "", errors.New("the release has no checksum")
	}
	if err := a.cfg.Client.DownloadFile(ctx, o.URL, dst, o.Size, o.SHA256); errors.Is(err, cloud.ErrDamaged) {
		return "", errors.New("the downloaded file does not match the signed release")
	} else if err != nil {
		return "", fmt.Errorf("downloading the release: %w", err)
	}
	return dst, nil
}

func describeAssignment(as api.Assignment) string {
	switch {
	case as.Printer != nil:
		return "printer " + as.Printer.Name
	case as.Driver != nil:
		return "driver " + as.Driver.Name
	}
	return as.Kind
}

func (a *Agent) queueTask(t task) {
	select {
	case a.tasks <- t:
	default:
		a.cfg.Logf("too many queued tasks; dropping one")
	}
}

// setTask shows what a task is doing. Each new text is reported with the
// next poll; the poll is cut short for it at most every few seconds, so a
// collection of hundreds of drivers does not turn into hundreds of polls.
func (a *Agent) setTask(s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.taskText == s {
		return
	}
	a.taskText = s
	if s == "" || time.Since(a.taskWoke) >= taskWakeEvery {
		a.taskWoke = time.Now()
		a.wakeLocked()
	}
}

// taskWorker runs collections and deployments one at a time.
func (a *Agent) taskWorker(ctx context.Context) {
	for {
		var t task
		select {
		case <-ctx.Done():
			return
		case t = <-a.tasks:
		}
		// A task asked for at start (a collection) waits for the PC to be
		// registered: without its credential the portal refuses it.
		var client *cloud.Client
		for client == nil {
			if client = a.Client(); client == nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}
		if t.collect {
			if a.cfg.Collect == nil {
				a.cfg.Logf("this build cannot collect drivers and printers")
				continue
			}
			a.setTask("Collecting drivers and printers")
			summary, err := a.cfg.Collect(ctx, client, a.setTask)
			a.mu.Lock()
			if err != nil {
				a.cfg.Logf("collecting drivers and printers failed: %v", err)
				a.gatherErr = err.Error()
			} else {
				a.cfg.Logf("drivers and printers uploaded: %s", summary)
				a.gathered, a.gatherErr = summary, ""
			}
			a.mu.Unlock()
			a.setTask("")
			a.kickMissing() // DriverCheck: scan once the drivers are shared
			if t.thenBackup {
				a.mu.Lock()
				if a.job == nil {
					a.startLocked(api.OriginInitial, true)
				}
				a.mu.Unlock()
			}
			continue
		}
		if t.diagnostic != nil {
			a.runDiagnostic(ctx, client, *t.diagnostic)
			continue
		}
		as := t.assignment
		var msg string
		err := errors.New("this version of DiskImager cannot install drivers or printers")
		if a.cfg.Deploy != nil {
			a.setTask("Installing " + describeAssignment(as))
			msg, err = a.cfg.Deploy(ctx, client, as, a.setTask)
			a.setTask("")
		}
		if ctx.Err() != nil {
			return // the service is stopping; the portal sends it again later
		}
		res := api.AssignmentResult{OK: err == nil, Message: msg}
		if err != nil {
			res.Message = strings.TrimSpace(msg + "\n" + err.Error())
			a.cfg.Logf("installing %s failed: %v", describeAssignment(as), err)
		} else {
			a.cfg.Logf("installed %s: %s", describeAssignment(as), msg)
		}
		for i := 0; i < 5; i++ {
			if err := client.ReportAssignment(ctx, as.ID, res); err == nil || ctx.Err() != nil {
				break
			}
			sleep(ctx, time.Duration(i+1)*5*time.Second)
		}
		a.kickMissing() // the install may have given a device its driver
	}
}

// runDiagnostic answers a diagnostic and sends the answer.
func (a *Agent) runDiagnostic(ctx context.Context, client *cloud.Client, d api.Diagnostic) {
	res := api.DiagnosticResult{OK: true}
	if a.cfg.Diagnose == nil {
		res.OK, res.Output = false, "this version of DiskImager cannot answer diagnostics"
	} else {
		a.setTask("Answering a diagnostic")
		out, err := a.cfg.Diagnose(ctx, d)
		a.setTask("")
		if ctx.Err() != nil {
			return // the service is stopping; the portal sends it again later
		}
		res.Output = out
		if err != nil {
			res.OK = false
			res.Output = strings.TrimSpace(out + "\n" + err.Error())
		}
	}
	res.Output, res.Truncated = diag.Cap(res.Output, api.MaxDiagnosticOutput-1024)
	for i := 0; i < 5; i++ {
		if err := client.ReportDiagnostic(ctx, d.ID, res); err == nil || ctx.Err() != nil {
			return
		}
		sleep(ctx, time.Duration(i+1)*5*time.Second)
	}
}

// restart restarts the computer for the portal, unless a backup or an
// upgrade is running.
func (a *Agent) restart(arg string) {
	a.mu.Lock()
	busy := a.job != nil || a.upgrading != ""
	a.mu.Unlock()
	switch {
	case a.cfg.Restart == nil:
		a.cfg.Logf("restart: not supported here")
	case busy:
		a.cfg.Logf("restart: not now, a backup or an upgrade is running")
	default:
		if err := a.cfg.Restart(arg); err != nil {
			a.cfg.Logf("restart: %v", err)
		} else {
			a.cfg.Logf("restarting the computer, as asked from the website")
		}
	}
}

// uninstall removes DiskImager, as asked from the website (the PC was
// removed there); a running backup is stopped first.
func (a *Agent) uninstall() {
	if a.cfg.Uninstall == nil {
		a.cfg.Logf("uninstall: not supported here")
		return
	}
	if a.Cancel() {
		a.cfg.Logf("uninstall: stopping the running backup first")
		deadline := time.Now().Add(time.Minute)
		for time.Now().Before(deadline) {
			a.mu.Lock()
			running := a.job != nil
			a.mu.Unlock()
			if !running {
				break
			}
			time.Sleep(time.Second)
		}
	}
	if err := a.cfg.Uninstall(); err != nil {
		// The portal has forgotten the PC: it registers again, as a new,
		// unclaimed PC, where an administrator sees it.
		a.cfg.Logf("uninstall: %v", err)
		return
	}
	a.cfg.Logf("uninstalled, as asked from the website")
}

// checkHardware notices a system restored onto other hardware.
func (a *Agent) checkHardware() {
	if a.cfg.Hardware == nil {
		return
	}
	machine, disk := a.cfg.Hardware()
	st := a.st
	newMachine := st.MachineID != "" && machine != "" && machine != st.MachineID
	newDisk := st.DiskID != "" && disk != "" && disk != st.DiskID
	if newMachine {
		a.cfg.Logf("this system was restored onto another machine (was %s, now %s): registering as a new PC", st.MachineID, machine)
		if st.Token != "" {
			st.RestoredFrom = st.Token
		}
		st.DeviceID, st.Token, st.Code, st.CodeDisplay, st.StatusURL = "", "", "", "", ""
		st.InitialDone, st.Last, st.Running = false, nil, nil
	} else if newDisk {
		a.cfg.Logf("the system disk changed (was %s, now %s)", st.DiskID, disk)
	}
	st.MachineID, st.DiskID = cmp.Or(machine, st.MachineID), cmp.Or(disk, st.DiskID)
	a.save()
	if (newMachine || newDisk) && a.cfg.Moved != nil {
		a.cfg.Moved(newMachine)
	}
}
