// Package uploadapi defines the JSON API between DiskImager and the portal.
package uploadapi

import (
	"time"

	"offline.management/diskimager/internal/inventory"
	"offline.management/diskimager/internal/release"
)

// Upload states.
const (
	StatusCreated   = "created"   // code issued, upload not started
	StatusUploading = "uploading" // multipart upload in progress
	StatusVerifying = "verifying" // uploaded; server is checking the image
	StatusReady     = "ready"     // verified and stored
	StatusFailed    = "failed"
	StatusExpired   = "expired" // not claimed in time; data deleted
	StatusDeleted   = "deleted" // deleted by its owner
)

// Error codes clients act on.
const (
	CodeClaimRequired   = "claim_required"   // unclaimed upload reached the anonymous limit
	CodeTooManyPending  = "too_many_pending" // this address has too many unclaimed uploads
	CodeServerFull      = "server_full"
	CodeWrongState      = "wrong_state"
	CodeInvalidRequest  = "invalid_request"
	CodeUnauthenticated = "unauthenticated"
	CodeGoldRefused     = "gold_refused" // the PC or the organization cannot capture a gold source
)

// CreateRequest describes the PC that is about to upload.
type CreateRequest struct {
	Computer      string `json:"computer"`
	OS            string `json:"os"`
	Disk          string `json:"disk"`
	ClientVersion string `json:"clientVersion"`
	// Parent asks for an incremental on top of this earlier upload, whose
	// image file has ParentSHA256. The portal may refuse (full backup).
	Parent       string `json:"parent,omitempty"`
	ParentSHA256 string `json:"parentSha256,omitempty"`
	// Gold asks for a gold-source image (always full). Setup, Joined and
	// Hardware are the PC's state when the capture starts.
	Gold     bool   `json:"gold,omitempty"`
	Setup    string `json:"setup,omitempty"`
	Joined   string `json:"joined,omitempty"`
	Hardware string `json:"hardware,omitempty"`
}

// CreateResponse gives the client its claim code and secret token.
type CreateResponse struct {
	ID                  string    `json:"id"`
	Code                string    `json:"code"`        // "7KQ4M9XT"
	CodeDisplay         string    `json:"codeDisplay"` // "7KQ4-M9XT"
	ClaimURL            string    `json:"claimUrl"`
	Token               string    `json:"token"` // authorizes this client to act on the upload
	ExpiresAt           time.Time `json:"expiresAt"`
	AnonymousLimitBytes int64     `json:"anonymousLimitBytes"`
	// Incremental: the image must build on Parent (as requested).
	Incremental bool   `json:"incremental,omitempty"`
	Parent      string `json:"parent,omitempty"`
	ChainLength int    `json:"chainLength,omitempty"` // incrementals since the full image
	FullReason  string `json:"fullReason,omitempty"`  // why an incremental was refused
}

// StatusResponse reports an upload's state to its client.
type StatusResponse struct {
	Status        string    `json:"status"`
	Claimed       bool      `json:"claimed"`
	ClaimedBy     string    `json:"claimedBy,omitempty"`
	ExpiresAt     time.Time `json:"expiresAt,omitzero"`
	BytesUploaded int64     `json:"bytesUploaded"`
	Size          int64     `json:"size"`
	Records       int64     `json:"records"`
	CapturedBytes int64     `json:"capturedBytes"`
	Error         string    `json:"error,omitempty"`
}

// BeginRequest starts the data transfer.
type BeginRequest struct {
	PlannedBytes int64 `json:"plannedBytes"` // disk bytes to read (upper bound for the image size)
}

// BeginResponse tells the client how to cut the image into parts.
type BeginResponse struct {
	PartSize int64  `json:"partSize"`
	Storage  string `json:"storage"`
}

// PartRequest asks for a signed URL for one part.
type PartRequest struct {
	Part int    `json:"part"`
	Size int64  `json:"size"`
	MD5  string `json:"md5"` // base64 of the part's MD5
}

// CompleteRequest finishes the transfer.
type CompleteRequest struct {
	Parts int   `json:"parts"`
	Size  int64 `json:"size"`
}

// ---- devices (the DiskImager service) ----

// Device states.
const (
	DeviceIdle    = "idle"
	DeviceImaging = "imaging"
)

// Command types sent to devices.
const (
	CommandBackup  = "backup"
	CommandCancel  = "cancel"
	CommandUpgrade = "upgrade" // upgrade now (an offer comes with it)
	CommandFull    = "full"    // back up now, as a new full image
	CommandGold    = "gold"    // capture the PC as a gold source (full image)
	// CommandInventory: collect drivers and TCP/IP printers and upload them.
	CommandInventory = "inventory"
	// CommandRestart: restart Windows (not while a backup runs). For the
	// provider's operators, who drive test machines (omweb device), and
	// Clean Install's "Restart now", which starts the PC from its stick.
	// Arg RestartRestore (a reload's "Restart it now"): DiskImager 0.16.2
	// and later start the PC from the network once, into the restore system.
	CommandRestart = "restart"
	RestartRestore = "restore"
	// CommandWriteUSB writes the restore system to the USB stick Arg.
	CommandWriteUSB = "write-usb"
	// CommandUninstall removes DiskImager from the PC (the PC was removed
	// on the website); the portal forgets the PC once it took the command.
	CommandUninstall = "uninstall"
)

// Origins of a backup.
const (
	OriginInitial = "initial" // first backup after an anonymous install
	OriginLocal   = "local"   // started from the tray on the PC
	OriginWeb     = "web"     // started from the website
)

// DeviceInfo describes the PC.
type DeviceInfo struct {
	Computer      string `json:"computer"`
	OS            string `json:"os"`
	Disk          string `json:"disk"`
	ClientVersion string `json:"clientVersion"`
	Arch          string `json:"arch,omitempty"` // amd64 | arm64
	// PendingName is the computer name Windows takes at its next restart,
	// when it differs from Computer (e.g. after a restore onto another PC).
	PendingName string `json:"pendingName,omitempty"`
	// Hardware is the PC's maker and model, as its firmware reports them.
	Hardware string `json:"hardware,omitempty"`
	// Setup and Joined are the PC's Windows setup and join state
	// (goldsrc.Setup*, goldsrc.Join*): a PC still before OOBE and joined to
	// nothing can be captured as a gold source.
	Setup  string `json:"setup,omitempty"`
	Joined string `json:"joined,omitempty"`
	// MachineUUID and Serial are the machine's SMBIOS system UUID and
	// serial number: a new Windows install on the same machine replaces the
	// earlier device in the portal.
	MachineUUID string `json:"machineUuid,omitempty"`
	Serial      string `json:"serial,omitempty"`
}

// Apps that register with the portal.
const (
	AppDriverCheck  = "drivercheck"  // the public driver app; DiskImager sends ""
	AppCleanInstall = "cleaninstall" // Clean Install: a clean Windows for this PC
)

// RegisterRequest registers a newly installed service.
type RegisterRequest struct {
	DeviceInfo
	// App is AppDriverCheck for DriverCheck: the PC joins no account; its
	// report is at the private link in RegisterResponse.StatusURL.
	App         string `json:"app,omitempty"`
	EnrollToken string `json:"enrollToken,omitempty"` // from a signed-in download
	// RestoredFrom is the device credential of the PC this one was
	// restored from: the new PC joins that PC's account.
	RestoredFrom string `json:"restoredFrom,omitempty"`
}

// RegisterResponse gives the device its identity.
type RegisterResponse struct {
	ID          string `json:"id"`
	Token       string `json:"token"`       // device credential
	Code        string `json:"code"`        // machine code, "7KQ4M9XT"
	CodeDisplay string `json:"codeDisplay"` // "7KQ4-M9XT"
	StatusURL   string `json:"statusUrl"`   // public status page for the code
	Owner       string `json:"owner,omitempty"`
	Warning     string `json:"warning,omitempty"`
}

// LastBackup is the outcome of the device's most recent backup.
type LastBackup struct {
	Finished time.Time `json:"finished"`
	OK       bool      `json:"ok"`
	Message  string    `json:"message,omitempty"`
	Size     int64     `json:"size,omitempty"`
	Origin   string    `json:"origin,omitempty"`
}

// DeviceStatus is what a device reports about itself.
type DeviceStatus struct {
	State        string      `json:"state"`           // idle | imaging
	Phase        string      `json:"phase,omitempty"` // e.g. "Creating snapshot of C:"
	Busy         bool        `json:"busy,omitempty"`  // no byte progress in this phase
	Done         int64       `json:"done,omitempty"`  // disk bytes read
	Total        int64       `json:"total,omitempty"` // disk bytes to read
	UploadID     string      `json:"uploadId,omitempty"`
	Origin       string      `json:"origin,omitempty"`
	StartedAt    time.Time   `json:"startedAt,omitzero"`
	WaitingClaim bool        `json:"waitingClaim,omitempty"` // paused at the anonymous limit
	Last         *LastBackup `json:"last,omitempty"`
	Task         string      `json:"task,omitempty"`        // e.g. "Installing printer Front desk"
	Updating     string      `json:"updating,omitempty"`    // version being installed
	UpdateError  string      `json:"updateError,omitempty"` // last failed upgrade
	// USB sticks plugged in (DiskImager 0.14.0+), and the restore stick
	// being written.
	USB      []USBStick `json:"usb,omitempty"`
	USBWrite *USBWrite  `json:"usbWrite,omitempty"`
}

// UpgradeOffer tells a device about a newer release. The device trusts
// only the signature, not the portal.
type UpgradeOffer struct {
	release.Manifest
	URL string `json:"url"` // path on the portal
}

// PollRequest reports status and asks for a command.
type PollRequest struct {
	Status DeviceStatus `json:"status"`
	Info   *DeviceInfo  `json:"info,omitempty"`
	Wait   int          `json:"wait"` // seconds to wait for a command
}

// Command is an instruction from the website.
type Command struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// Arg: for CommandWriteUSB, the stick's ID (USBStick.ID).
	Arg string `json:"arg,omitempty"`
}

// USBStick is a USB disk plugged into the PC, as the PC reports it.
type USBStick struct {
	ID      string `json:"id"`
	Name    string `json:"name"`              // model, size, volumes
	Refused string `json:"refused,omitempty"` // why it may not be written
	Size    int64  `json:"size,omitempty"`
}

// USBWrite is the restore USB stick being written, or the last one.
type USBWrite struct {
	State string `json:"state"` // downloading | writing | verifying | backup | checking | done | failed | cancelled
	Disk  string `json:"disk,omitempty"`
	// Step is what the copy of the PC's Windows is doing before it can
	// count bytes (DiskImager's phase, such as "Creating snapshot of C:").
	Step string `json:"step,omitempty"`
	// Backup: a backup of the PC follows the Windows copy on this stick.
	Backup bool      `json:"backup,omitempty"`
	Done   int64     `json:"done,omitempty"`
	Total  int64     `json:"total,omitempty"`
	Error  string    `json:"error,omitempty"`
	At     time.Time `json:"at,omitzero"`
	// Rate is how fast the stick is being written lately, in bytes a
	// second (0: not known yet).
	Rate int64 `json:"rate,omitempty"`
}

// USBBusy: a restore USB stick is being written.
func (s DeviceStatus) USBBusy() bool { return s.USBWrite.Running() }

// Percent is how far the write or check is, 0 to 100.
func (u *USBWrite) Percent() int {
	if u == nil || u.Total <= 0 || u.State == "downloading" {
		return 0
	}
	return int(u.Done * 100 / u.Total)
}

// Recent: the write is going, or ended in the last half hour.
func (u *USBWrite) Recent() bool {
	return u.Running() || u != nil && time.Since(u.At) < 30*time.Minute
}

// Running reports whether the write is still going.
func (u *USBWrite) Running() bool {
	switch {
	case u == nil:
		return false
	case u.State == "downloading", u.State == "writing", u.State == "verifying", u.State == "backup", u.State == "checking":
		return true
	}
	return false
}

// PollResponse answers a poll.
type PollResponse struct {
	Owner   string        `json:"owner,omitempty"`
	Command *Command      `json:"command,omitempty"`
	Upgrade *UpgradeOffer `json:"upgrade,omitempty"`
	// Assignments are drivers and printers to install on this PC.
	Assignments []Assignment `json:"assignments,omitempty"`
	// Diagnostics are read-only questions about the PC (logs, drivers,
	// devices), asked by an administrator of its organization.
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

// Diagnostic kinds. All of them only read: files and folders under a
// fixed set of log folders (see internal/diag), the driver store, the
// devices, and registry values under a fixed set of keys.
const (
	DiagFile     = "file"     // a file (or files, by wildcard): its end, or the lines matching Pattern
	DiagList     = "list"     // a folder's entries (wildcards allowed)
	DiagDrivers  = "drivers"  // pnputil /enum-drivers
	DiagDevices  = "devices"  // pnputil /enum-devices (Path "problem": only devices with a problem)
	DiagRegistry = "registry" // a registry key's values
)

// Diagnostic asks the PC to look something up and send the answer.
type Diagnostic struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Path    string `json:"path,omitempty"`    // file, folder or key; wildcards allowed for files and folders
	Pattern string `json:"pattern,omitempty"` // only lines matching this regular expression (case-insensitive)
	Tail    int64  `json:"tail,omitempty"`    // file: at most this many bytes from the end (default 256 KiB)
}

// DiagnosticResult is the answer to a Diagnostic.
type DiagnosticResult struct {
	OK        bool   `json:"ok"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated,omitempty"`
}

// MaxDiagnosticOutput is the most a diagnostic answer may carry.
const MaxDiagnosticOutput = 1 << 20

// Assignment kinds.
const (
	AssignDriver  = "driver"
	AssignPrinter = "printer"
)

// Assignment asks the PC to install a driver package or a printer.
type Assignment struct {
	ID      string             `json:"id"`
	Kind    string             `json:"kind"`
	Driver  *DriverDownload    `json:"driver,omitempty"`  // the package (for a printer: its driver, if not built in)
	Printer *inventory.Printer `json:"printer,omitempty"` // printer settings
	// SettingsURL downloads the printer's saved preferences, if any.
	SettingsURL string `json:"settingsUrl,omitempty"`
}

// DriverDownload is a driver package to fetch from the portal.
type DriverDownload struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Inf    string `json:"inf"`    // the package's INF, at the root of the zip
	URL    string `json:"url"`    // portal path, device-authenticated
	SHA256 string `json:"sha256"` // of the zip file
	Size   int64  `json:"size"`
}

// AssignmentResult reports how an assignment went.
type AssignmentResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// MissingDevice is a device on a PC that has no driver installed
// (Device Manager problem code 28).
type MissingDevice struct {
	InstanceID  string   `json:"instanceId"`
	Name        string   `json:"name"`
	Class       string   `json:"class,omitempty"`
	HardwareIDs []string `json:"hardwareIds"` // hardware IDs, then compatible IDs, most specific first
}

// MissingReport lists all such devices on a PC (replacing the last report).
type MissingReport struct {
	Devices []MissingDevice `json:"devices"`
}

// DriverSuggestion is a driver package, enabled in the PC's organization,
// that installs on a device without a driver.
type DriverSuggestion struct {
	InstanceID  string `json:"instanceId"`
	DeviceName  string `json:"deviceName"`
	PackageID   string `json:"packageId"`
	PackageName string `json:"packageName"`
	Version     string `json:"version,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Pending     bool   `json:"pending,omitempty"` // an install is already queued
}

// MissingResponse answers a MissingReport.
type MissingResponse struct {
	Suggestions []DriverSuggestion `json:"suggestions"`
}

// InstallRequest asks, from the PC, to install a suggested driver.
type InstallRequest struct {
	InstanceID string `json:"instanceId"`
	PackageID  string `json:"packageId"`
	User       string `json:"user,omitempty"` // the Windows user who chose it
}

// EnrollRequest links an existing device to the account of an enrollment
// token (when a signed-in download is run on an unclaimed PC).
type EnrollRequest struct {
	Token string `json:"token"`
}

// PublicDeviceStatus is what anyone holding the machine code may see.
type PublicDeviceStatus struct {
	Computer string       `json:"computer"`
	Claimed  bool         `json:"claimed"`
	Online   bool         `json:"online"`
	LastSeen time.Time    `json:"lastSeen"`
	Status   DeviceStatus `json:"status"`
	Upload   *UploadBrief `json:"upload,omitempty"` // latest image
}

// UploadBrief summarizes an image.
type UploadBrief struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	Size      int64     `json:"size"`
	Uploaded  int64     `json:"uploaded"`
	Created   time.Time `json:"created"`
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
	Claimed   bool      `json:"claimed"`
}

// ---- restore (a PC booted from the restore USB or PXE) ----

// RestoreMachine describes the PC being restored.
type RestoreMachine struct {
	Vendor        string        `json:"vendor,omitempty"`
	Model         string        `json:"model,omitempty"`
	Serial        string        `json:"serial,omitempty"`
	UUID          string        `json:"uuid,omitempty"`
	MACs          []string      `json:"macs,omitempty"`
	IP            string        `json:"ip,omitempty"`
	Firmware      string        `json:"firmware,omitempty"` // "UEFI" or "BIOS"
	Disks         []RestoreDisk `json:"disks"`
	ClientVersion string        `json:"clientVersion"`
	// HardwareIDs: the PC's PCI devices, each as Windows names it
	// (PCI\VEN_..&DEV_..&SUBSYS_..&REV_.., most specific first), for the
	// portal to choose the drivers Windows needs to start on this PC.
	HardwareIDs [][]string `json:"hardwareIds,omitempty"`
}

// RestoreDisk is a disk the PC could be restored to.
type RestoreDisk struct {
	Name       string `json:"name"` // e.g. nvme0n1
	Model      string `json:"model,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Size       int64  `json:"size"`
	SectorSize int64  `json:"sectorSize"`
	Removable  bool   `json:"removable,omitempty"`
	Transport  string `json:"transport,omitempty"` // nvme, sata, usb
}

// RestoreStartResponse identifies a restore session.
type RestoreStartResponse struct {
	ID          string `json:"id"`
	Token       string `json:"token"`       // the session's credential
	Code        string `json:"code"`        // entered on the portal to approve
	CodeDisplay string `json:"codeDisplay"` // "7KQ4-M9XT"
	ApproveURL  string `json:"approveUrl"`  // where to enter it
}

// Restore session states.
const (
	RestoreWaiting   = "waiting"   // for a technician to enter the code
	RestoreApproved  = "approved"  // image chosen; the PC may download it
	RestoreRunning   = "running"   // the PC is restoring
	RestoreDone      = "done"      // restored
	RestoreFailed    = "failed"    // the PC reported a failure
	RestoreCancelled = "cancelled" // by the technician, or expired
)

// RestoreState is what the PC polls for.
type RestoreState struct {
	Status     string        `json:"status"`
	Message    string        `json:"message,omitempty"`
	ApprovedBy string        `json:"approvedBy,omitempty"`
	Image      *RestoreImage `json:"image,omitempty"`
	// PreApproved: the approval on the portal is the confirmation; the PC
	// does not ask for YES (it counts down, and can still be stopped).
	PreApproved bool `json:"preApproved,omitempty"`
	// Reboot: an operator asks the restore system to restart the machine
	// (whatever it is doing, short of writing the disk).
	Reboot bool `json:"reboot,omitempty"`
}

// ScanDevice is one device of a PC and the driver it has, as DriverCheck
// reports them (POST /api/v1/devices/self/scan).
type ScanDevice struct {
	InstanceID    string   `json:"instanceId"`
	Name          string   `json:"name"`
	Class         string   `json:"class,omitempty"`
	HardwareIDs   []string `json:"hardwareIds"`
	CompatibleIDs []string `json:"compatibleIds,omitempty"`
	Inf           string   `json:"inf,omitempty"`      // oemN.inf, or an inbox INF; "" if none
	Provider      string   `json:"provider,omitempty"` // of the installed driver
	Version       string   `json:"version,omitempty"`
	Date          string   `json:"date,omitempty"`    // MM/DD/YYYY, as in an INF's DriverVer
	Problem       int      `json:"problem,omitempty"` // Device Manager's problem code; 28: no driver
}

// ScanReport is a whole PC's devices.
type ScanReport struct {
	Devices []ScanDevice `json:"devices"`
}

// ScanResponse sums up what the PC's report page offers.
type ScanResponse struct {
	Missing int `json:"missing"` // devices without a driver that the catalog has one for
	Updates int `json:"updates"` // newer drivers available
}

// RestoreLog is the restore system's debug channel: its console lines
// (and details not shown on screen), sent every few seconds. The answer
// carries probes an administrator asked for.
type RestoreLog struct {
	Lines []string `json:"lines"`
}

// RestoreLogResponse carries the probes to run.
type RestoreLogResponse struct {
	Probes []RestoreProbe `json:"probes,omitempty"`
}

// Restore probe kinds: read-only looks at the restore system.
const (
	ProbeDmesg  = "dmesg"  // the kernel's messages
	ProbeDisks  = "disks"  // disks and partitions
	ProbeMounts = "mounts" // what is mounted
	ProbeNet    = "net"    // network adapters and addresses
	ProbeLs     = "ls"     // list a folder (Arg)
	ProbeCat    = "cat"    // the end of a file (Arg; Tail bytes)
	ProbeMount  = "mount"  // mount an NTFS partition (Arg, e.g. nvme0n1p3) read-only at /mnt/inspect
	ProbeUmount = "umount" // unmount /mnt/inspect
)

// RestoreProbe is one probe; RestoreProbeResult its answer.
type RestoreProbe struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Arg  string `json:"arg,omitempty"`
	Tail int64  `json:"tail,omitempty"`
}

type RestoreProbeResult struct {
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

// MaxProbeOutput caps a probe's answer.
const MaxProbeOutput = 512 << 10

// RestoreImage is the backup to restore: a full image and its
// incrementals, oldest first, as time-limited download links.
type RestoreImage struct {
	ID        string        `json:"id"`
	Computer  string        `json:"computer"`
	Gold      string        `json:"gold,omitempty"` // a gold image's name: the restore says it, not the PC it was captured on
	CreatedAt time.Time     `json:"createdAt"`
	Chain     []RestoreFile `json:"chain"`
	Disk      string        `json:"disk,omitempty"` // the disk to restore to, if chosen on the portal
	// Base is set for a clean base image: Windows never started, its
	// first start on the PC runs specialize and then OOBE. Drivers are the
	// PC model's driver profile (zips of driver packages), for the restore
	// to stage in Windows\..\Drivers\OM and name in Panther\unattend.xml.
	Base        bool          `json:"base,omitempty"`
	Drivers     []RestoreFile `json:"drivers,omitempty"`
	DriverModel string        `json:"driverModel,omitempty"` // the profile's model; "" if none matched
	// Seal is set when a gold source (a PC captured in Audit Mode) is
	// deployed: the restore gives DiskImager EnrollToken in place of the
	// reference PC's identity, and has Windows generalize itself (Sysprep)
	// at its first start and restart into OOBE.
	Seal        bool   `json:"seal,omitempty"`
	EnrollToken string `json:"enrollToken,omitempty"`
}

// RestoreFile is one image of a chain.
type RestoreFile struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// RestoreProgress is what the PC reports.
type RestoreProgress struct {
	Status  string `json:"status"` // running, done or failed
	Phase   string `json:"phase,omitempty"`
	Done    int64  `json:"done,omitempty"`
	Total   int64  `json:"total,omitempty"`
	Disk    string `json:"disk,omitempty"`
	Message string `json:"message,omitempty"`
}

// ---- Clean Install ----

// CIFacts is what Clean Install reads off the PC to build its stick:
// which Windows it has (the stick installs the same edition, language and
// architecture), its system disk (the only disk the stick will erase), its
// region settings and the Wi-Fi it is on.
type CIFacts struct {
	ProductName    string `json:"productName"`    // e.g. Windows 11 Home
	EditionID      string `json:"editionId"`      // Core, Professional, ...
	DisplayVersion string `json:"displayVersion"` // e.g. 24H2
	Build          int    `json:"build"`
	Language       string `json:"language"` // the installed language, e.g. en-US
	Arch           string `json:"arch"`     // amd64, arm64
	// FirmwareKey: a Windows product key is in the firmware (OA3), so a
	// clean install activates by itself. The key itself is not sent.
	FirmwareKey  bool   `json:"firmwareKey"`
	Maker        string `json:"maker"`
	Model        string `json:"model"`
	ComputerName string `json:"computerName"`
	TimeZone     string `json:"timeZone"`    // Windows time zone ID
	Locale       string `json:"locale"`      // user locale, e.g. en-US
	InputLocale  string `json:"inputLocale"` // e.g. 0409:00000409
	GeoID        int    `json:"geoId,omitempty"`
	Disk         CIDisk `json:"disk"`
	// Machine identifies the PC itself (its firmware's SMBIOS system
	// UUID and serial number): the stick installs only on this PC, even
	// after its disk is replaced.
	Machine CIMachine `json:"machine"`
	// Wifi is the network the PC is on. Its profile (with the password)
	// never leaves the PC: Clean Install writes it to the stick itself.
	Wifi    *CIWifi  `json:"wifi,omitempty"`
	Drivers []string `json:"drivers,omitempty"` // third-party drivers the stick will carry (not printers)
	// ISOs are the Windows ISOs found in the PC's Downloads folders
	// (the person downloads Windows from Microsoft); Checking names one
	// being read now.
	ISOs     []CIISO  `json:"isos,omitempty"`
	Checking string   `json:"checking,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// CIISO is a Windows ISO on the PC: its file name (not its folder), size,
// SHA-256 and the editions in its install image.
type CIISO struct {
	Name     string      `json:"name"`
	Size     int64       `json:"size"`
	SHA256   string      `json:"sha256"`
	Language string      `json:"language,omitempty"` // e.g. en-US
	Arch     string      `json:"arch,omitempty"`     // amd64, arm64
	Build    string      `json:"build,omitempty"`    // e.g. 26100.1742
	Editions []CIEdition `json:"editions,omitempty"`
	Error    string      `json:"error,omitempty"` // why it could not be read
}

// CIEdition is an edition in an ISO's install image.
type CIEdition struct {
	Index     int    `json:"index"`
	EditionID string `json:"editionId"` // Professional, Core, ...
	Name      string `json:"name"`      // Windows 11 Pro
}

// CIDisk identifies the system disk. Used is the space its volumes use:
// what a backup of the PC's Windows takes, at most.
type CIDisk struct {
	Model  string `json:"model"`
	Serial string `json:"serial"`
	Size   int64  `json:"size"`
	Bus    string `json:"bus"`
	Used   int64  `json:"used,omitempty"`
}

// CITarget is the stick's ci\target.json: the disk it erases, on the PC
// it installs on.
type CITarget struct {
	CIDisk
	Machine CIMachine `json:"machine"`
	// Replaced are the serial numbers of disks this one replaced (the
	// stick's hidden replacement-disk option).
	Replaced []string `json:"replaced,omitempty"`
}

// CIBackupNeed is the space a copy of the PC's Windows needs on its
// stick: what its disk uses, and a margin (0: not measured).
func CIBackupNeed(f *CIFacts) int64 {
	if f == nil || f.Disk.Used <= 0 {
		return 0
	}
	return f.Disk.Used + f.Disk.Used/20 + 1<<30
}

// CIStickNeed is the space a Clean Install stick needs: the Windows
// download (isoSize; 0: not downloaded yet, about 8 GB) with room for the
// PC's drivers, and with backup the copy of the PC's Windows.
func CIStickNeed(isoSize int64, f *CIFacts, backup bool) int64 {
	if isoSize <= 0 {
		isoSize = 8e9
	}
	n := isoSize + 1<<30
	if backup {
		n += CIBackupNeed(f)
	}
	return n
}

// CIMachine is the PC's identity from its firmware (SMBIOS type 1).
type CIMachine struct {
	UUID   string `json:"uuid,omitempty"`
	Serial string `json:"serial,omitempty"`
}

// CIWifi is the Wi-Fi network the PC is on. HasProfile: its saved
// profile could be read, so the stick can carry it.
type CIWifi struct {
	SSID       string `json:"ssid"`
	HasProfile bool   `json:"hasProfile,omitempty"`
}

// CIStickPlan is what goes on the stick: the files of the Windows ISO the
// person downloaded from Microsoft (ISO: which one, by its SHA-256), with
// its install image split to fit FAT32, and this PC's files, by path on
// the stick.
type CIStickPlan struct {
	ISO    CIISO             `json:"iso"`
	Files  map[string]string `json:"files"`
	Target CIDisk            `json:"target"`
	// StickID names this stick in CIWritten. Wifi: put the PC's Wi-Fi
	// profile on it (ci/scripts/ci-wifi.xml), which only Clean Install
	// on the PC has.
	StickID string `json:"stickId,omitempty"`
	Wifi    bool   `json:"wifi,omitempty"`
	// SendDrivers: the person left "send a copy of my PC's drivers"
	// ticked. Clean Install then uploads them once the stick is written.
	SendDrivers bool `json:"sendDrivers,omitempty"`
}

// CIWritten reports a stick written (or not).
type CIWritten struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Drivers int    `json:"drivers"`
	StickID string `json:"stickId,omitempty"`
	Size    int64  `json:"size,omitempty"`    // the stick's size
	Seconds int64  `json:"seconds,omitempty"` // how long writing took
	// Backup is the size of the copy of the PC's Windows on the stick
	// (0: none).
	Backup int64 `json:"backup,omitempty"`
}
