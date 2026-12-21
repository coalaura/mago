# mago

Run macOS Tahoe in a local VM, as a desktop or a disposable build machine.

**v0.3.3** includes [OpenVMM](https://github.com/microsoft/openvmm/tree/ea38b80128a452a59406815d2c9ae8f880e263b8) and the boot files in one executable. Download the amd64 binary for your host, rename it to `mago.exe` or `mago` and put it on your PATH.

| Host | Requirements |
| --- | --- |
| Windows x64 | Windows Hypervisor Platform enabled, local NTFS storage |
| Linux x64 (experimental) | Read/write access to `/dev/kvm`, glibc, X11 for desktop mode and `--watch` |

Use a CPU with SSE4.2 and AVX2. Allow space for the installer, its working copy and the expanding disk. Only install macOS where you have permission to do so.

## First boot

```powershell
mago create tahoe --accept-license
mago start tahoe
```

`create` downloads and verifies Apple's installer and Recovery image. It installs Tahoe 26.7.4 without a guest window by default, creates a local administrator, verifies two boots and powers off. Add `--xcode-clt` for Apple's Command Line Tools.

Use `create --watch` to see the installer. The window ignores keyboard, mouse and scroll input. You can resize or close it while setup continues. A new window opens at each reboot.

**Save the generated password** shown at completion. Mago hides it in quiet mode and redirected logs. For automation, pipe a password to `create --password-stdin`. SSH uses its own key.

Starting an existing VM requires no firmware downloads. Progress updates in place on an interactive terminal. CI and redirected stderr get occasional status lines. Use `--quiet` to hide progress.

## Commands

Each VM is a directory. Use a relative or absolute path, or omit it inside the VM directory.

| Command | What it does |
| --- | --- |
| `mago create tahoe --accept-license` | Install in a new or empty directory, or resume a recorded installation. |
| `mago start tahoe` | Open the desktop. Changes persist by default. |
| `mago wait tahoe` | Wait for authenticated SSH. |
| `mago ssh tahoe` | Open a shell or run a quoted command. |
| `mago status tahoe` | Show configuration and session details. Add `--json` for scripts. |
| `mago stop tahoe` | Request shutdown and wait for exit. |
| `mago provision tahoe --xcode-clt` | Install tools persistently. Use `--script setup.sh` for custom setup. |
| `mago run tahoe -- program` | Run a disposable headless job and return its exit code. |

`start` stays in the foreground. Ctrl+C requests shutdown. During installation it waits for a safe reboot or power-off. A second interrupt or `stop --force` can lose data. Closing the window leaves the VM running.

### Desktop and SSH

```powershell
mago start tahoe --cpus 6 --memory 12 --resolution 1920x1080
```

Defaults are 4 CPUs, 8 GiB RAM, a 128 GiB sparse disk, a 1280x800 desktop and user `mago`. Start flags apply to one boot. Edit `mago.json` while stopped to change defaults. Set `--user` and `--disk` at creation.

Use `--temporary` to discard guest writes, `--headless` for SSH only, or `--vnc` for a local viewer. VNC listens on loopback without a password. In the native window, F10 toggles the host cursor, F11 sends Option and F12 sends Command.

From another terminal, use OpenSSH directly or the convenience command, which prefers system SSH and includes a built-in fallback.

```powershell
mago wait tahoe
ssh -F tahoe/ssh_config mago-tahoe
mago ssh tahoe 'sw_vers && uptime'
mago stop tahoe
```

## CI jobs

```powershell
mago run tahoe --source ./project --artifacts ./results.tar -- /bin/bash ci.sh
exit $LASTEXITCODE
```

`run` takes a stopped VM, boots a RAM overlay and starts the command with `CI=true`. Use `--script build.sh` in place of `-- program ...` for a local Bash script.

| Guest path | Purpose |
| --- | --- |
| `/Users/Shared/mago/workspace` | Working directory populated from `--source`. This is a snapshot. |
| `/Users/Shared/mago/artifacts` | Collected into a new host tar file, even on command failure. |

Use a clean checkout. Git metadata and recognized VM directories are skipped. Symlinks and special files are rejected. Other files, including untracked secrets, can be copied.

Progress goes to stderr. `--timeout` limits job execution and transfers in seconds, default 3600. The overlay is discarded on exit. Host logs, collected artifacts and external side effects remain.

<details>
<summary>Storage, recovery and existing VMs</summary>

- Keep the entire VM directory private. `disk.img` holds guest data. `.mago/` holds credentials, checkpoints and boot logs. Windows uses DPAPI for the password. Linux uses an owner-only file.
- Apple downloads are shared in `.mago/cache/` under the working directory. To reuse a verified cache, set `MAGO_CACHE`. Apple media must match the pinned SHA-256 values.
- If the startup job exits before its first message, mago can stop a fresh Recovery boot after verifying the original disk guard and a blank status record. A timeout alone only triggers a warning. Look in `.mago/logs/` inside the VM for details.
- Repeat the original `create` command to resume. Mago stops if disk identity or installer handoff is unclear. Keep the logs and original disk.
- For a completed Windows 0.2.11 VM, stop the old version and pass its original directory to `start --temporary`. Keep the disk in place.

</details>

<details>
<summary>Building, testing and releasing</summary>

Use Linux with the tools in [CI](.github/workflows/ci.yml). The native build verifies, patches and links OpenVMM. Plain `go build` only builds the development supervisor.

```sh
python3 tools/pack.py --download
go test ./...
python3 native/build.py linux
python3 native/build.py windows
```

Each CI run, including tagged releases, downloads the six [pinned archives](assets/pins.json), checks their SHA-256 hashes, builds the EFI loaders and prepares one `assets/boot.zip`. Tests and both platform builds use that same bundle. Keep generated files out of Git.

To build from local firmware archives, use `python3 tools/pack.py --from /path/to/archives` with the filenames in the pins file. Run `python3 tools/pack.py --check` to check for stale inputs offline.

Pushes and pull requests test both platforms. To test a real guest, manually dispatch **Test** on the default branch with `guest` enabled. Use a trusted self-hosted Windows runner labeled `mago-whp` and set `MAGO_TEST_VM` to the absolute path of a stopped test VM.

For three CSV benchmark samples after a warmup, run `mago run tahoe --source tools -- /bin/zsh -f measure.zsh` on a VM with the Command Line Tools.

[Tagged releases](.github/workflows/release.yml) sign the tested binaries using `COALAURA_PFX` and `COALAURA_PFX_PASSWORD` and publish checksums and attestations. See the [third-party notices](THIRD_PARTY_NOTICES.txt).

</details>
