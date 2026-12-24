//go:build windows

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"offline.management/diskimager/internal/winsys"
)

// A PC whose Secure Boot list holds Microsoft's 2023 certificate may not
// trust the 2011 one any more (new PCs ship without it), and the start-up
// file at the top of a Windows ISO is still signed with 2011: such a PC
// answers "boot failed". Windows carries the 2023-signed files inside its
// setup image (sources\boot.wim, image 1, Windows\Boot\EFI_EX and
// Fonts_EX), and Microsoft's Make2023BootableMedia.ps1 puts them on media
// the way this does. A PC without the 2023 certificate keeps the ISO's
// own files: it would refuse the 2023 ones. (The stick is for this PC.)
const boot2023Script = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
try { $db = [Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) }
catch { 'KEPT this PC has no Secure Boot list to read'; exit 0 }
if ($db -notmatch 'Windows UEFI CA 2023') { 'KEPT this PC does not hold the 2023 certificate'; exit 0 }
$root = $env:CI_ROOT
$boot = Get-ChildItem (Join-Path $root 'efi\boot') -Filter 'boot*.efi' | Select-Object -First 1
if (-not $boot) { throw 'the stick has no efi\boot start-up file' }
$issuer = [string](Get-AuthenticodeSignature $boot.FullName).SignerCertificate.Issuer
if ($issuer -match 'Windows UEFI CA 2023') { 'KEPT the ISO is signed with the 2023 certificate already'; exit 0 }
$m = $env:CI_MOUNT
New-Item -ItemType Directory -Force $m | Out-Null
Mount-WindowsImage -ImagePath $env:CI_WIM -Index 1 -Path $m -ReadOnly | Out-Null
try {
  $ex = Join-Path $m 'Windows\Boot\EFI_EX'
  if (-not (Test-Path (Join-Path $ex 'bootmgfw_EX.efi'))) { throw 'this Windows download has no 2023-signed start-up file' }
  Copy-Item (Join-Path $ex 'bootmgfw_EX.efi') $boot.FullName -Force
  if (Test-Path (Join-Path $ex 'bootmgr_EX.efi')) { Copy-Item (Join-Path $ex 'bootmgr_EX.efi') (Join-Path $root 'bootmgr.efi') -Force }
  $fonts = Join-Path $root 'efi\microsoft\boot\fonts'
  New-Item -ItemType Directory -Force $fonts | Out-Null
  foreach ($f in @(Get-ChildItem (Join-Path $m 'Windows\Boot\Fonts_EX') -Filter '*.ttf' -ErrorAction SilentlyContinue)) {
    Copy-Item $f.FullName (Join-Path $fonts ($f.Name -replace '_EX', '')) -Force
  }
} finally {
  Dismount-WindowsImage -Path $m -Discard | Out-Null
  Remove-Item $m -Recurse -Force -ErrorAction SilentlyContinue
}
$issuer = [string](Get-AuthenticodeSignature $boot.FullName).SignerCertificate.Issuer
if ($issuer -notmatch 'Windows UEFI CA 2023') { throw "the start-up file is still signed by: $issuer" }
'USED ' + $boot.Name
`

// boot2023 gives the stick at root the 2023-signed start-up files from the
// ISO opened at iso, when this PC holds the 2023 certificate.
func boot2023(ctx context.Context, iso, root string) error {
	out, err := winsys.PowerShell(ctx, boot2023Script, []string{
		"CI_ROOT=" + root,
		"CI_WIM=" + filepath.Join(iso, "sources", "boot.wim"),
		"CI_MOUNT=" + filepath.Join(dataDir(), "bootwim"),
	})
	if err != nil {
		return fmt.Errorf("this PC needs Windows start-up files signed with Microsoft's 2023 certificate, and they could not be put on the stick: %v: %s", err, tail(out))
	}
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "KEPT ") || strings.HasPrefix(l, "USED ") {
			guiLog.Printf("stick: start-up files: %s", l)
		}
	}
	return nil
}
