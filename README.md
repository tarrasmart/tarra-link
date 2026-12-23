# tarra-link

`tarra-link` is the desktop connector of Tarrasmart AI Code. It pairs your computer with your phone, runs terminal
and agent sessions on the computer that you drive from the phone, and tells the phone when an agent needs you. Everything
between the phone and the computer is end-to-end encrypted (Noise XX inside WebRTC or the relay); Tarrasmart's
servers only pass signed, encrypted signalling and never see your work. Source available under `FSL-1.1-ALv2`
(see "Licence").

One static binary for Linux, macOS and Windows on x86_64 and arm64. It never updates itself: it prints a line when a
newer release exists, and you install it the same way.

## Install

The install page `https://code.tarrasmart.com/link` shows the same commands. Each script downloads the release,
checks the signature of `SHA256SUMS` with the Tarrasmart release key (`ssh-keygen -Y verify`), checks the archive's
SHA-256, and only then installs. On a mismatch it stops with "The download doesn't match its checksum. Don't run it."
and deletes the download.

### Linux

```
curl -fsSLO https://github.com/tarrasmart/tarra-link/releases/download/connector-v1.0.3/install.sh
echo 'd7ae753145a792ae8b4946a26800516518389b0b33e56968a6507f78011f1d58  install.sh' > install.sh.sha256
(sha256sum -c install.sh.sha256 || shasum -a 256 -c install.sh.sha256) && sh install.sh 1.0.3
```

The binary goes to `~/.local/bin`. Sessions run in tmux (3.0 or later); install it for agent sessions:
`sudo apt install tmux`, `sudo dnf install tmux` or your system's package.

### macOS

```
curl -fsSLO https://github.com/tarrasmart/tarra-link/releases/download/connector-v1.0.3/install.sh
echo 'd7ae753145a792ae8b4946a26800516518389b0b33e56968a6507f78011f1d58  install.sh' > install.sh.sha256
(sha256sum -c install.sh.sha256 || shasum -a 256 -c install.sh.sha256) && sh install.sh 1.0.3
```

The binary goes to `/usr/local/bin` when you can write there, else `~/.local/bin`. Install tmux with
`brew install tmux`.

Builds are not notarized yet. The script uses `curl`, which does not mark the file, so macOS runs it
without a warning. If you downloaded the archive with a browser instead and macOS says it "cannot be opened because the
developer cannot be verified": check the checksum (below), then run `xattr -d com.apple.quarantine tarra-link`, or open
System Settings > Privacy & Security and choose "Open Anyway".

### Windows

In PowerShell:

```
Invoke-WebRequest https://github.com/tarrasmart/tarra-link/releases/download/connector-v1.0.3/install.ps1 -OutFile install.ps1
if ((Get-FileHash install.ps1).Hash -eq '4568f78965ee12fbd563074d13583e6abc898899aaab128cb5f64634f8a93137') { powershell -ExecutionPolicy Bypass -File install.ps1 -Version 1.0.3 } else { Write-Error 'install.ps1 does not match its pinned SHA-256; nothing was run.' }
```

The binary goes to `%LOCALAPPDATA%\Programs\tarra-link` and that folder is added to your PATH. The script needs
`ssh-keygen`, which comes with Windows' OpenSSH Client (Settings > System > Optional features).

Builds are not code-signed yet. If Windows SmartScreen says "Windows protected your PC" for a file
downloaded with a browser: check the checksum (below), then choose "More info" > "Run anyway", or run
`Unblock-File .\tarra-link.exe`. Sessions on Windows run in a console (ConPTY) and end when `tarra-link` stops; Windows
has no tmux.

### Check a download by hand

Download the archive, `SHA256SUMS` and `SHA256SUMS.sig` from the release, then:

```
echo "release@tarrasmart.com <the ssh-ed25519 line from code.tarrasmart.com/link>" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I release@tarrasmart.com -n tarra-link-release@tarrasmart.com -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS          # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS      # macOS
Get-FileHash -Algorithm SHA256 tarra-link_<version>_windows_amd64.zip   # Windows: compare with SHA256SUMS
```

## Use

```
tarra-link pair                      # sign in, type the code your phone shows, confirm the safety code with y
tarra-link run                       # hold Link and host sessions (foreground)
tarra-link service install           # start tarra-link with this computer (prints each command first)
tarra-link status                    # paired or not, Link state, path to each connected device, versions
tarra-link devices                   # the verified device list
tarra-link uninstall                 # remove the service, this computer from your Link, and its keys
tarra-link version
```

On the phone: Devices > Link > Add a computer shows the 16-character code. `tarra-link pair` asks you to sign in with
the same Google account (it opens your browser, or prints an address and a short code when the computer has none),
then for the code. Both screens then show a 6-digit safety code; type `y` only if they are equal.

Exit codes: `0` success, `1` other error, `2` usage, `3` not paired, `4` sign-in failed, `5` different account,
`6` code expired, `7` safety codes did not match, `8` version unsupported, `9` network unreachable, `10` tmux missing.

On a computer, Link keys are protected by your user account: they live in the OS keychain (Secret Service, the login
keychain, Credential Manager) when one answers, else in `identity.json` readable by your user only (DPAPI-protected on
Windows).

| System | Settings folder |
|---|---|
| Linux | `$XDG_CONFIG_HOME/tarra-link/` (default `~/.config/tarra-link/`) |
| macOS | `~/.config/tarra-link/` |
| Windows | `%APPDATA%\tarra-link\` |

### Agents and hooks

Agents you start from the phone run on this computer with their own sign-ins. Their hook templates come from the
signed recipe bundle and call `tarra-link hook <agent> <event>`, which talks to `tarra-link run` over
`run/hook.sock` (a named pipe on Windows). An approval an agent asks for appears on your phone as Needs you; a guard
hook that gets no answer within 30 seconds blocks the action. Rendered templates are kept in `run/templates/<agent>/`
for you to read. An agent you start yourself outside AI Code is not affected: the helper exits at once.

### Previews

A dev server running on this computer opens in Preview on your phone (paid plan). The phone asks which servers answer:
`tarra-link` checks the common ports (3000, 3001, 4173, 4200, 5000, 5173, 8000, 8080, 8888) and the `localhost:<port>`
addresses your sessions printed, on `127.0.0.1` and `::1` only, with a 300 ms connection each. Each page request then
travels as one connection inside the encrypted Link channel to `127.0.0.1:<port>` (or `[::1]:<port>`) here.
`tarra-link` opens no listening port for this; servers bound only to your Wi-Fi address are not reached.

## Develop

```
go test ./...          # every test, including the shared Link vectors with the Kotlin side
go vet ./...
```

Go 1.27 (see `go.mod`). The packages: `internal/transport` (signalling room, pion WebRTC peer, relay, Noise session),
`internal/pairing` (typed-code pairing and the safety code), `internal/host` (tmux, PTY, ConPTY sessions and terminal
streams), `internal/linkfwd` (previews and forward streams), `internal/hookbridge`, `internal/recipes`, `internal/app`
(the commands), and the protocol packages `internal/link*` and `internal/devicelist` shared with the Android app.

## Reproducing a release

Every release is built twice from a clean cache by a public workflow configuration (`.goreleaser.yaml`) and both
builds must give the same `SHA256SUMS`. To check a release yourself, build the same tag with GoReleaser v2.20.2:
`TARRA_LINK_VERSION=<version> goreleaser release --snapshot --clean --skip=sign` and compare your `dist/SHA256SUMS`
with the one in the release (the sign-in values differ per build, so compare the files you rebuilt with the same
values, or check the signature as in "Install"). `SHA256SUMS` is signed offline with the Tarrasmart release key; its
public line is in both install scripts and on `https://code.tarrasmart.com/link`.

## Licence

Source available under the Functional Source License 1.1 with the Apache 2.0 future licence (`FSL-1.1-ALv2`), full
text in `LICENSE`. Copyright 2026 PT Tarrasmart Teknologi Indonesia. In plain words:

- You may read, check, change and use `tarra-link` yourself, for your own work, for teaching, for research, and in
  services you provide to someone who uses it under the same terms.
- For two years from each release you may not offer it, or a product built on it, as a competing commercial product
  or service.
- Two years after each release, that release is also available under the Apache License 2.0.
- The names "Tarrasmart" and "Tarrasmart AI Code", the Tarra character and the logos are not licensed by these files.

The `LICENSE` text governs; this summary does not change it. Releases up to `connector-v1.0.3` were published under
the Apache License 2.0 and stay under it; this licence applies from the next release on.
