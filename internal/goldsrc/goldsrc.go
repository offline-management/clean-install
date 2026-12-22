// Package goldsrc decides whether a PC can be the source of a gold image:
// Windows that has not been through OOBE yet (in practice: Audit Mode) and
// is joined to nothing. A PC that finished setup, or is joined to Entra ID
// or a domain, carries a user's or an organization's identity and is never
// offered as a gold source.
package goldsrc

import "strings"

// Setup states, as the PC reports them.
const (
	SetupAudit    = "audit"    // Windows Audit Mode (before OOBE)
	SetupOOBE     = "oobe"     // the out-of-box experience is still to run or running
	SetupComplete = "complete" // OOBE finished: a PC in use
)

// Join states, as the PC reports them. "" means unknown.
const (
	JoinNone   = "none"
	JoinEntra  = "entra"
	JoinDomain = "domain"
)

// Classify maps Windows' setup registry values to a setup state: ImageState
// from HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State, and the
// AuditInProgress and OOBEInProgress flags from HKLM\SYSTEM\Setup. It returns
// "" when the state cannot be told.
func Classify(imageState string, auditInProgress, oobeInProgress bool) string {
	st := strings.ToUpper(strings.TrimSpace(imageState))
	switch {
	case auditInProgress:
		return SetupAudit
	case st == "IMAGE_STATE_COMPLETE":
		return SetupComplete
	case st == "IMAGE_STATE_UNDEPLOYABLE", strings.HasSuffix(st, "_RESEAL_TO_AUDIT"):
		return SetupAudit
	case oobeInProgress, strings.HasSuffix(st, "_RESEAL_TO_OOBE"):
		return SetupOOBE
	}
	return ""
}

// Candidate reports whether a PC in this state may be captured as a gold
// source. Unknown states are not candidates.
func Candidate(setup, join string) bool {
	return (setup == SetupAudit || setup == SetupOOBE) && join == JoinNone
}

// Why explains, for people, why a PC is not a gold source ("" if it is).
func Why(setup, join string) string {
	switch {
	case join == JoinEntra:
		return "it is joined to Entra ID"
	case join == JoinDomain:
		return "it is joined to a domain"
	case setup == SetupComplete:
		return "Windows setup (OOBE) has been completed on it"
	case setup == "" || join == "":
		return "its setup state is unknown (it needs DiskImager 0.10 or later)"
	}
	return ""
}

// Hardware names a PC model from its firmware's maker and product name,
// e.g. "Dell Inc. OptiPlex 7090"; "" for the placeholders some firmware
// carries ("System Product Name", "To Be Filled By O.E.M.").
func Hardware(maker, model string) string {
	model, maker = clean(model), clean(maker)
	if model == "" {
		return ""
	}
	if maker != "" && !strings.HasPrefix(strings.ToLower(model), strings.ToLower(maker)) {
		model = maker + " " + model
	}
	return model
}

func clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	l := strings.ToLower(s)
	for _, p := range []string{"system product name", "system manufacturer", "to be filled by o.e.m", "default string",
		"not applicable", "not specified", "invalid", "unknown", "none", "n/a", "oem", "o.e.m."} {
		if l == p || strings.HasPrefix(l, p) {
			return ""
		}
	}
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}
