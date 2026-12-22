# Clean Install

The source code of `clean-install.exe`, the Windows program behind
[cleaninstall.com](https://cleaninstall.com/clean-install).

Clean Install puts a fresh, clean Windows on a PC that came full of
preinstalled extras. The program reads the PC (which Windows it has, its
disk, Wi-Fi and drivers), opens the PC's page on cleaninstall.com, and
writes a USB stick that reinstalls the PC's own edition of Windows from
Microsoft's installation file. The same program runs from the stick, in
Windows PE, to find the PC's disk and install Windows on it.

- What it does, step by step: <https://cleaninstall.com/clean-install>
- Exactly what each privacy level sets: <https://cleaninstall.com/clean-install/faq>
- What it reads from a PC and sends: <https://cleaninstall.com/clean-install/privacy>
- Terms (Clean Install is in beta): <https://cleaninstall.com/clean-install/terms>

## What is here

Only what is compiled into the program:

- `cmd/cleaninstall`: the program itself.
- `internal/`: the packages it uses, shared with offline.management's
  other software (disk images, USB sticks, Windows disks, the website's
  API).
- `build.sh`: how the released program is built.

The website, and the answer files and scripts it makes for a stick, are
not part of the program and are not here.

## Build

```
./build.sh
```

Needs only Go. It builds `dist/clean-install-amd64.exe` and
`dist/clean-install-arm64.exe` and prints their SHA-256. The build is
reproducible: the same source and Go version give the same files, so you
can check a released program against this source.

## Licence

Copyright © 2026 offline.management Inc. (doing business as
Cleaninstall.com).

The source code is under the [PolyForm Strict License 1.0.0](LICENSE.md).
In short: you may read it, build it and run it for noncommercial purposes,
for example to check what the program does or to compare your build with a
release. You may not redistribute it, change it or use it commercially. The
licence text is what counts, not this summary.

- The program you download from cleaninstall.com is offered under that
  site's [terms](https://cleaninstall.com/clean-install/terms), which let
  anyone use it.
- The Go standard library and the two modules built into the program keep
  their own licences: see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
- For any other use, write to privacy@cleaninstall.com.

## Contributions

We don't accept code contributions (pull requests) at the moment. Reports
of problems are welcome as issues; for a security problem, follow
[SECURITY.md](SECURITY.md) instead of opening an issue.

Clean Install is not made by or affiliated with Microsoft.
