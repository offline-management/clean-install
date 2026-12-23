# Security policy

Clean Install erases a PC's disk and installs Windows on it, so we want to
hear about anything that could make it do that wrongly, or that exposes a
person's data.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use **Report a vulnerability** on this repository's
[Security tab](https://github.com/offline-management/clean-install/security/advisories/new),
which sends the report to us privately. Or email
**privacy@cleaninstall.com** with "Security" in the subject. Say:

- what you found, and in which file or release (the release's date, or the
  program's SHA-256);
- how to reproduce it, as exactly as you can;
- what someone could do with it.

We will confirm that we received your report, tell you what we find, and
tell you when a fix is released. Please give us the chance to fix it before
you publish it.

## What is in scope

- `clean-install.exe`, as built from this repository, on Windows and from
  the stick in Windows PE: for example erasing the wrong disk, a stick that
  works on a PC it was not made for, a download or update that is not
  checked, or secrets left behind on the PC or the stick.
- The website it talks to, cleaninstall.com: for example reaching another
  person's PC page or data.

Not in scope: Windows itself and Microsoft's installation files (report
those to Microsoft), and reports that need the attacker to already be an
administrator of the PC.

## Supported versions

Only the newest release is supported. Clean Install is in beta; the program
on cleaninstall.com is the one to test.

## Checking a download

The build is reproducible. `./build.sh` prints the SHA-256 of the programs
it builds; compare them with a release's `SHA256SUMS`.
