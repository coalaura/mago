<picture>
	<source media="(prefers-color-scheme: dark)" srcset=".github/banner.svg">
	<source media="(prefers-color-scheme: light)" srcset=".github/banner-light.svg">
	<img alt="mago - a Mac Pro emerging from a magician's hat" src=".github/banner-light.svg">
</picture>

Run macOS Tahoe (26.7.4) in a local virtual machine, either as an interactive desktop or as a disposable headless build runner.

Each release ships as a single standalone executable with [OpenVMM](https://github.com/microsoft/openvmm/tree/ea38b80128a452a59406815d2c9ae8f880e263b8) and all required boot files embedded. Starting an existing VM requires no firmware downloads.

## Requirements

| Host | Requirements |
| --- | --- |
| Windows x64 | Windows Hypervisor Platform enabled, local NTFS storage |
| Linux x64 (experimental) | Read/write access to `/dev/kvm`, glibc, X11 for desktop mode and `--watch` |

- An x86-64 CPU with SSE4.2 and AVX2 support.
- Enough free disk space for Apple's installer, its working copy and the expanding guest disk.

Check your [macOS Tahoe license](https://www.apple.com/legal/sla/docs/macOSTahoe.pdf) before installing. The standard virtualization grant in section 2B(iii) covers up to two additional instances on an Apple-branded computer already running the Apple software, for the uses listed there. The host requirements above describe technical compatibility. `--accept-license` records your acceptance and grants no additional rights.

## Installation

Download the amd64 binary for your platform from [GitHub Releases](https://github.com/coalaura/mago/releases):

- **Windows:** `mago-windows-amd64.exe` -> rename to `mago.exe` and place it on your `PATH`.
- **Linux:** `mago-linux-amd64` -> rename to `mago`, mark it executable and place it on your `PATH`.

Release checksums are published in `SHA256SUMS` alongside `THIRD_PARTY_NOTICES.txt`.

## Quick start

```sh
mago create tahoe --accept-license
mago start tahoe
```

`create` downloads and verifies Apple's installer and Recovery image, installs macOS Tahoe 26.7.4 without a guest window by default, creates a local administrator account, verifies two boots and powers off.

- Add `--xcode-clt` to install and verify Apple's Command Line Tools during setup.
- Add `--watch` to observe installation in a view-only window. You can resize or close the window while setup continues. It ignores guest input and reopens after each reboot.
- **Save the generated password** shown at completion in an interactive terminal. Mago hides it when `CI` is set, stderr is redirected or `--quiet` is enabled. For unattended setup with a known password, use `--password-stdin`. SSH uses its own key.

Progress updates in place on an interactive terminal, while CI and redirected stderr receive periodic status lines. Pass `-q` / `--quiet` to suppress progress output, or `-v` / `--verbose` for diagnostics and raw Software Update output. Mago also saves the installer output to `clt.log` in the boot log directory.

## Commands

Each VM lives in its own directory. Pass a relative or absolute path, or omit the directory argument when running from inside the VM directory.

| Command | Description |
| --- | --- |
| `mago create tahoe --accept-license` | Install macOS in a new or empty directory, or resume a recorded installation. |
| `mago start tahoe` | Boot the VM in the foreground with a desktop window. Changes persist by default. |
| `mago wait tahoe` | Wait for SSH and all requested mounts. |
| `mago ssh tahoe [command]` | Open an interactive shell or execute a quoted command. |
| `mago status tahoe` | Show VM configuration and runtime state. Add `--json` for scripts. |
| `mago stop tahoe` | Request a clean shutdown and wait for the VM to exit. |
| `mago provision tahoe --xcode-clt` | Install tools persistently. Use `--script setup.sh` for custom setup. |
| `mago run tahoe -- program [args...]` | Run a disposable headless job and return its exit code. |

`start` stays in the foreground. Pressing `Ctrl+C` requests a clean shutdown (during installation it waits for a safe reboot or power-off). Sending a second interrupt or running `mago stop --force` can lose data. Closing the desktop window leaves the VM running.

## Desktop, configuration and SSH

### Configuration and boot modes

```sh
mago start tahoe --cpus 6 --memory 12 --resolution 1920x1080
```

| Setting | Default | Allowed values |
| --- | --- | --- |
| `--cpus` | `4` | `1`-`32` |
| `--memory` | `8` GiB | `8`-`128` GiB |
| `--disk` | `128` GiB (sparse) | `80`-`1024` GiB (set at creation) |
| `--resolution` | `1280x800` | `1024x768`, `1280x720`, `1280x800`, `1440x900`, `1600x900`, `1920x1080` |
| `--user` | `mago` | Set at creation |

Flags passed to `start` apply to a single boot. To change defaults permanently, edit `mago.json` while the VM is stopped.

- `--temporary` discards all guest disk writes on shutdown.
- `--headless` boots without a display for SSH-only use.
- `--vnc` listens on loopback without a password for a local VNC viewer.

In the native desktop window:

- `F10` toggles the host cursor.
- `F11` sends Option.
- `F12` sends Command.

### SSH access

From another terminal, connect with OpenSSH directly or with `mago ssh` (which prefers system OpenSSH and includes a built-in fallback):

```sh
mago wait tahoe
ssh -F tahoe/ssh_config mago-tahoe
mago ssh tahoe 'sw_vers && uptime'
mago stop tahoe
```

## Disposable CI jobs

```sh
mago run tahoe --source ./project --artifacts ./results.tar -- /bin/bash ci.sh
```

`run` boots a stopped VM with an in-memory disk overlay, runs the command with `CI=true` and exits with the guest command's exit code. Use `--script build.sh` instead of `-- program [args...]` to run a local Bash script.

With `--source`, the guest can edit its private copy. Write outputs to `../artifacts` to bring them back over SSH. Choose a new archive name for each run.

```sh
mago run tahoe --source ./input --artifacts ./results.tar -- /bin/sh -c 'cat hello.txt && echo Success > ../artifacts/result.txt'
tar -xOf ./results.tar ./result.txt
```

| Guest path | Purpose |
| --- | --- |
| `/Users/Shared/mago/workspace` | Working directory populated as a snapshot from `--source`. |
| `/Users/Shared/mago/artifacts` | Collected into a new host tar file specified by `--artifacts`, even if the command fails. |

- Point `--source` at a clean checkout. Git metadata and recognized VM directories are skipped, symlinks and special files are rejected, and any other files (including untracked secrets) can be copied into the guest.
- Progress is written to stderr. `--timeout` limits job execution and file transfers in seconds (default `3600`).
- The RAM overlay is discarded on exit; host logs, collected artifacts and external side effects remain.

## Live host directories (experimental)

**For unattended jobs on Tahoe, use [workspace snapshots](#disposable-ci-jobs).** macOS can classify VirtioFS shares as network volumes and deny SSH access even after a successful mount. Mago checks directory listings as the SSH user before reporting readiness. If access fails, it shuts down without running the job, changing privacy settings or silently copying the share.

Both `start` and `run` accept repeated VirtioFS shares. Use existing directories and quote the whole `name=path` argument if it contains spaces.

```sh
mago start tahoe --mount src=./project --mount-rw out=./dist
mago run tahoe --mount src=./project --mount-rw out=./dist -- /bin/sh -c 'cat /Volumes/mago-src/README.md > /Volumes/mago-out/copy.md'
```

| Flag | Guest path | Access |
| --- | --- | --- |
| `--mount src=./project` | `/Volumes/mago-src` | Read-only on host and guest |
| `--mount-rw out=./dist` | `/Volumes/mago-out` | Read-write, including deletion |

**Host changes survive `--temporary` and `run`.** Share only trusted, dedicated directories. Live shares expose the whole tree, including hidden files. Keep secrets, nested VMs and other mounts outside it. Use `--source` for an isolated, writable copy.

- Paths resolve from your working directory. Use distinct, non-overlapping local folders without commas. Names start with a lowercase letter and allow lowercase letters, digits, `-` and `_` (24 characters total).
- Shares last one boot. After SSH authentication, mago uses the saved guest password for `sudo` and checks each mount before reporting readiness or starting a job. If the password changed, pass `--password-stdin`. A failed mount stops the boot without running the job.
- VirtioFS needs guest PCIe discovery and Apple's VirtioFS driver. Linux hosts require kernel 5.6 or newer. Host permissions still apply, and Windows files have limited Unix permission support.

## Storage, cache and recovery

- **Privacy and layout:** Keep the entire VM directory private. `disk.img` stores guest data, and `.mago/` holds credentials, checkpoints and boot logs. The guest password is protected with DPAPI on Windows and stored in an owner-only file on Linux.
- **Download cache:** Apple downloads are cached in `.mago/cache/` under the current working directory. Set `MAGO_CACHE` to reuse a shared, verified cache across locations. All Apple media is checked against pinned SHA-256 digests.
- **Resuming installation:** Repeat the original `create` command to resume an interrupted installation. Mago stops if disk identity or installer handoff state is unclear; keep the logs and original disk when diagnosing issues.
- **Recovery watchdog:** If the startup job exits before its first message, mago can stop a fresh Recovery boot after verifying the original disk guard and a blank status record. A timeout alone only logs a warning. Check `.mago/logs/` inside the VM directory for details.
- **Existing 0.2.11 Windows VMs:** Stop the old version and pass its original directory to `mago start --temporary`, keeping the disk in place.

## Building from source

Build on Linux with the toolchain configured in [CI](.github/workflows/ci.yml). The native build verifies, patches and links OpenVMM into the Go executable. Plain `go build` produces a development supervisor without an embedded hypervisor. Both default to version `dev`.

```sh
python3 tools/pack.py --download
go test ./...
python3 native/build.py linux
python3 native/build.py windows
```

### Boot bundle

Every CI run and tagged release downloads the six [pinned firmware archives](assets/pins.json), verifies their SHA-256 digests, compiles the EFI loaders and packages a single `assets/boot.zip` shared by tests and both platform builds. Keep generated files out of Git.

- To pack from local archives instead of downloading, run `python3 tools/pack.py --from /path/to/archives` using the filenames listed in `assets/pins.json`.
- Run `python3 tools/pack.py --check` to verify inputs offline for staleness.

### Testing and releases

Pushes and pull requests test and build both platforms. Each build lists the declared licenses of external Rust dependencies in its job summary.

To exercise a real guest, run **Test** manually on the default branch. Use a trusted self-hosted Windows runner labeled `mago-whp` and set `MAGO_TEST_VM` to the absolute path of a stopped test VM.

| Option | Guest checks |
| --- | --- |
| `guest` | Start, wait, SSH, stop, disposable disk isolation, exit codes, workspace and artifact transfer. No live mounts required. |
| `virtiofs` | Live read-only and writable shares in `start` and `run`. Requires existing Network Volumes access for the guest SSH service. |

For a benchmark with one warmup and three CSV samples, run `mago run tahoe --source tools -- /bin/zsh -f measure.zsh` on a VM with the Command Line Tools installed.

[Release](.github/workflows/release.yml) stamps both executables from the Git tag. For example, `v0.3.3` produces `mago version 0.3.3`. Tags such as `v0.3.3-rc.1` publish a prerelease. CI checks the version on each platform, signs with `COALAURA_PFX` and `COALAURA_PFX_PASSWORD`, verifies the signatures and timestamps, then publishes checksums, notices and build attestations.

## License

Licensed under the [Mozilla Public License 2.0](LICENSE). See [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for bundled third-party components and licenses.
