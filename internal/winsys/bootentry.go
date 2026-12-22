package winsys

import "strings"

// NetworkBootEntry picks the firmware's IPv4 network boot entry from
// `bcdedit /enum firmware` output and returns its identifier, or "" if
// there is none. Firmware names them differently ("UEFI: PXE IPv4 Realtek…",
// "IPv4 Network", "Onboard NIC(IPV4)", "UEFI PXEv4 (MAC:…)"); IPv6 and HTTP
// boot entries are left out, as the network boot serves iPXE over PXE on IPv4.
func NetworkBootEntry(out string) string {
	var id, fallback string
	for _, block := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n") {
		var ident, desc string
		for _, l := range strings.Split(block, "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "identifier":
				ident = f[1]
			case "description":
				desc = strings.ToLower(strings.Join(f[1:], " "))
			}
		}
		if !strings.HasPrefix(ident, "{") || ident == "{fwbootmgr}" || ident == "{bootmgr}" {
			continue
		}
		has := func(w ...string) bool {
			for _, x := range w {
				if strings.Contains(desc, x) {
					return true
				}
			}
			return false
		}
		if has("ipv6", "ip6", "pxev6", "http") || !has("pxe", "network", "nic", "lan") {
			continue
		}
		if has("ipv4", "ip4", "pxev4") {
			if id == "" {
				id = ident
			}
		} else if fallback == "" {
			fallback = ident
		}
	}
	if id == "" {
		id = fallback
	}
	return id
}
