<picture>
	<source media="(prefers-color-scheme: dark)" srcset=".github/banner.svg">
	<source media="(prefers-color-scheme: light)" srcset=".github/banner-light.svg">
	<img alt="mago - a Mac Pro emerging from a magician's hat" src=".github/banner-light.svg">
</picture>

Run macOS Tahoe (26.x) in a local virtual machine, either as an interactive desktop or as a disposable headless build runner.

![macOS Tahoe running in a mago window on Windows, with About This Mac and System Settings open](.github/screenshot.png)

Each release ships as a single standalone executable with [OpenVMM](https://github.com/microsoft/openvmm/tree/ea38b80128a452a59406815d2c9ae8f880e263b8) and all required boot files embedded. Starting an existing VM requires no firmware downloads.

## Requirements

| Host | Requirements |
| --- | --- |
| Windows x64 | Windows Hypervisor Platform enabled, local NTFS storage |
| Linux x64 (experimental) | Read/write access to `/dev/kvm`, glibc, X11 for desktop mode and `--watch` |

- An x86-64 CPU with SSE4.2 and AVX2 support.
- Free space for the cached Apple installer, a temporary installer volume and the expanding guest disk.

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

`create` selects the newest compatible public Tahoe installer from Apple, verifies the downloads and installs without a guest window. It creates a local administrator account, verifies two cold boots and powers off.

For a reproducible installation, use `mago create tahoe --macos 26.7.5 --accept-license`. Mago saves the chosen version and build in `mago.json`. Resuming uses the same installer. Starting an existing VM never checks the catalog or upgrades macOS.

New accounts start in Dark Mode with Apple’s solid Blue Violet wallpaper on the desktop and lock screen. You can change both in System Settings. Existing VMs keep their appearance.

- Add `--xcode-clt` to install and verify Apple's Command Line Tools during setup.
- Add `--watch` to observe installation in a view-only window. You can resize or close the window while setup continues. It ignores guest input and reopens after each reboot.
- Use `mago password tahoe` to see the saved login password again. On Windows, run it under the account that created the VM. Changing the password inside macOS leaves the saved copy unchanged.
- For unattended setup with a known password, use `--password-stdin`. Creation hides the password in CI, with redirected stderr or with `--quiet`. SSH uses its own key.

Progress updates in place on an interactive terminal, while CI and redirected stderr receive periodic status lines. Pass `-q` / `--quiet` to suppress progress output, or `-v` / `--verbose` for diagnostics and raw Software Update output. Mago also saves the installer output to `clt.log` in the boot log directory.

## Commands

Each VM lives in its own directory. Pass a relative or absolute path, or omit the directory argument when running from inside the VM directory.

| Command | Description |
| --- | --- |
| `mago create tahoe --accept-license` | Install macOS in a new or empty directory, or resume a recorded installation. |
| `mago start tahoe` | Boot the VM in the foreground with a desktop window. Changes persist by default. |
| `mago wait tahoe` | Wait for SSH and all requested mounts. |
| `mago ssh tahoe [command]` | Open an interactive shell or execute a quoted command. |
| `mago password tahoe` | Print only the saved password, even while stopped. Keep its output out of logs. |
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
| `--disk` | `64` GiB (sparse) | `32`-`1024` GiB (set at creation) |
| `--resolution` | `1280x800` | `1024x768`, `1280x720`, `1280x800`, `1440x900`, `1600x900`, `1920x1080` |
| `--user` | `mago` | Set at creation |

Mago accepts disks as small as 32 GiB. Installation and macOS updates may need more space.

Flags passed to `start` apply to a single boot. To change defaults permanently, edit `mago.json` while the VM is stopped.

- `--temporary` discards all guest disk writes on shutdown.
- `--auto-login` uses the saved password once at the native desktop. It also works with `--temporary`.
- `--headless` boots without a display for SSH-only use.
- `--vnc` listens on loopback without a password for a local VNC viewer.

In the native desktop window:

- The native window shows the macOS cursor with both shared graphics and the framebuffer. Press `F10` to switch to the host cursor or back.
- `F11` sends Option.
- `F12` sends Command.

### One-time sign-in

Run `mago start tahoe --auto-login` to sign in once. Mago checks the initial login screen over SSH and enters the saved password through the VM keyboard. Your macOS login settings stay unchanged.

- The title bar shows when the window is view-only. You can move or resize it. Mago discards clicks, scrolling and typing during sign-in.
- Press **Esc** in the window to take control. This cancels a pending login. Once submitted, the password can’t be recalled.
- Input resumes after confirmation or timeout. Release any held keys or mouse buttons before interacting with the desktop.
- To diagnose slow sign-in, run `mago --verbose start tahoe --auto-login`. The `Auto-login` lines time the console checks and password submission without printing the password or session ID.

Use this only with a trusted guest. The check assumes a single mago-created account and a US or ABC keyboard layout. If mago cannot recognize the prompt or confirm the login, the VM stays running for manual sign-in. If the password changed, `--password-stdin` supplies a replacement for this boot.

### Shared graphics (experimental)

The native desktop tries [Reims](https://github.com/steelbrain/reims-vgpu) by default. It presents a virtual PCI display to Tahoe and translates Metal commands to Vulkan. Windows or Linux keeps using the same GPU. No separate renderer, guest download or dedicated card is required.

| Option | Behavior |
| --- | --- |
| `--gpu auto` | Try hardware rendering. Fall back to the framebuffer if the probe fails. |
| `--gpu shared` | Require shared graphics. Fail before starting a job if the guest cannot register the accelerator. |
| `--gpu off` | Use the original display path. Skip Vulkan and the Reims drivers. |

`run` and `start --headless` default to off. Either accepts an explicit GPU request. VNC, installation, and provisioning keep their original display paths.

Try the new path with a disposable disk first. The second command compiles a Metal shader and verifies its results using the guest Command Line Tools.

```sh
mago start tahoe --gpu shared --temporary
mago run tahoe --gpu shared --source tools -- /bin/sh test-gpu.sh
```

- `mago status` shows the host adapter (`active.host_gpu` in JSON). Mago supplies this name to System Information. On x86-64, Metal keeps [Reims’ compatibility name](https://github.com/steelbrain/reims-vgpu/blob/926083754f2818010fbcc32137a28ef0db3d1072/guest/kext/src/RgfxDeviceName.hpp), which can start with `AMD -` even on NVIDIA and Intel hardware.
- The host needs a compatible Vulkan driver. Linux requires kernel 7.2 or newer. The probe creates the device and reads a frame before attaching the VM disk.
- Reims loads guest kernel extensions and installs its Metal bundle, helper and video preferences inside macOS. Those changes persist on a normal boot. `--gpu off` skips injection for that boot and leaves any installed files in place.
- If the driver fails to register after SSH connects, auto mode requests a clean shutdown and retries once without Reims, before mounting shares or running a job. It never retries a panic, a failed shutdown or a started job.
- Check `.mago/logs/<boot>/gpu-probe/openvmm.log` for the host probe and `openvmm.log` in the boot directory for the guest driver and display handoff. Look for `MAGO-GPU` lines.

### Audio

Mago presents a stereo VirtIO Sound device to macOS. It uses the guest's built-in driver and never opens a microphone.

| Option | Behavior |
| --- | --- |
| `--audio auto` | Default. Play on the host for a native desktop. Use silent playback for headless, VNC and `run`. |
| `--audio host` | Play through the default Windows (WASAPI) or Linux (PipeWire) output. |
| `--audio silent` | Keep the guest audio clock running without opening a host device. |
| `--audio off` | Omit the device for this boot. Some media players need an audio device even when muted. |

If host output is unavailable, the guest continues playing silently. Mago retries while audio is playing. Check `MAGO-AUDIO` in `.mago/logs/<boot>/openvmm.log` for the active backend or fallback.

To test a stopped VM, run `mago run tahoe --audio host -- /usr/bin/afplay /System/Library/Sounds/Glass.aiff`.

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

- Each share needs one of 31 PCIe ports. Sound and shared graphics use one each, leaving 29 for shares when both are enabled.
- Paths resolve from your working directory. Use distinct, non-overlapping local folders without commas. Names start with a lowercase letter and allow lowercase letters, digits, `-` and `_` (24 characters total).
- Shares last one boot. After SSH authentication, mago uses the saved guest password for `sudo` and checks each mount before reporting readiness or starting a job. If the password changed, pass `--password-stdin`. A failed mount stops the boot without running the job.
- VirtioFS needs guest PCIe discovery and Apple's VirtioFS driver. Linux hosts require kernel 5.6 or newer. Host permissions still apply, and Windows files have limited Unix permission support.

## Storage, cache and recovery

- **Supported releases** must include the Mac Pro board and use Darwin 25.6.0 (25G builds), the kernel supported by the bundled firmware. Betas and other macOS generations are excluded.
- **Without catalog access**, specify `--macos 26.7.5` or `--macos 26.7.4` to use a built-in installer pin. Missing media still requires a download.
- **Privacy and layout:** Keep the entire VM directory private. `disk.img` stores guest data, and `.mago/` holds credentials, checkpoints and boot logs. The guest password is protected with DPAPI on Windows and stored in an owner-only file on Linux.
- **Download cache:** Apple downloads are cached in `.mago/cache/` under the current working directory. Set `MAGO_CACHE` to reuse a shared, verified cache across locations. Installer files are keyed by build. Mago verifies SHA-256 hashes for the complete package or every chunk and checks Apple's signature on new Recovery chunklists.
- **Installer staging** uses the verified package directly from the cache as a read-only disk. Keep the cache available during creation. Recovery builds the installer app on a separate temporary disk. Mago removes the staging disks after that boot and keeps the cache for reuse.
- **TRIM** is automatic for writable sparse images on NTFS and supported Linux filesystems. When macOS sends SCSI UNMAP, the host can reclaim space without changing the configured disk capacity. Deleting a file may not free host space immediately. Temporary boots keep the base image read-only.
- **Resuming installation:** Repeat the original `create` command to resume an interrupted installation. Mago stops if disk identity or installer handoff state is unclear. Keep the logs and original disk when diagnosing issues.
- **Recovery watchdog:** If the startup job exits before its first message, mago can stop a fresh Recovery boot after verifying the original disk guard and a blank status record. A timeout alone only logs a warning. Check `.mago/logs/` inside the VM directory for details.
- **Existing 0.2.11 Windows VMs:** Stop the old version and pass its original directory to `mago start --temporary`, keeping the disk in place.

## Building from source

Build on Linux with the toolchain configured in [CI](.github/workflows/ci.yml). Linux builds need the PipeWire, X11, Wayland, EGL and libdecor development packages listed in CI. The executable loads PipeWire only for host playback. The native build verifies the pinned OpenVMM, Reims and metal2vulkan source archives, applies the patches under `native/` and links the renderer into the Go executable. It packages the matching x86-64 drivers from the verified Reims archive in `assets/gpu.zip`. Plain `go build` produces a development supervisor without an embedded hypervisor. Both default to version `dev`.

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

A daily job checks Apple's public catalog and installer integrity metadata. It flags a newer compatible build for guest testing without downloading the full package. Run the same check locally with `MAGO_CHECK_CATALOG=1 go test -count=1 -v -run '^TestLiveTahoeCatalog$' .` after preparing the boot bundle.

To exercise a real guest, run **Test** manually on the default branch. Use a trusted self-hosted Windows runner labeled `mago-whp` and set `MAGO_TEST_VM` to the absolute path of a stopped test VM.

| Option | Guest checks |
| --- | --- |
| `guest` | Start, wait, SSH, silent audio playback, stop, disposable disk isolation, exit codes, workspace and artifact transfer. No live mounts required. |
| `gpu` | Shared GPU with Metal shader compilation, dispatch and readback. Requires a Vulkan driver and guest Command Line Tools. |
| `virtiofs` | Live read-only and writable shares in `start` and `run`. Requires existing Network Volumes access for the guest SSH service. |

For a benchmark with one warmup and three CSV samples, run `mago run tahoe --source tools -- /bin/zsh -f measure.zsh` on a VM with the Command Line Tools installed.

[Release](.github/workflows/release.yml) stamps both executables from the Git tag. For example, `v0.5.0` produces `mago version 0.5.0`. Tags such as `v0.5.0-rc.1` publish a prerelease. CI checks the version on each platform, signs with `COALAURA_PFX` and `COALAURA_PFX_PASSWORD`, verifies the signatures and timestamps, then publishes checksums, notices and build attestations.

## License

Licensed under the [Mozilla Public License 2.0](LICENSE). See [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for bundled third-party components and licenses.
