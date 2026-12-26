package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	alphabet = "abcdefghijkmnpqrstuvwxABCDEFGHJKLMNPQRSTUVWX23456789"

	minDiskGiB     = 32
	defaultDiskGiB = 64
	maxDiskGiB     = 1024
)

type config struct {
	Version    int    `json:"version"`
	OS         string `json:"os"`
	MacOS      string `json:"macos,omitempty"`
	Build      string `json:"build,omitempty"`
	CPUs       int    `json:"cpus"`
	Memory     int    `json:"memory"`
	Disk       int    `json:"disk"`
	Resolution string `json:"resolution"`
	User       string `json:"user"`
	ID         string `json:"id,omitempty"`
	Guard      string `json:"guard,omitempty"`
	FileID     string `json:"file_id,omitempty"`
	Port       int    `json:"ssh_port,omitempty"`
}

type resolution struct {
	width  uint32
	height uint32
}

type checkpoint struct {
	Installer installer `json:"installer,omitzero"`
	Phase     string    `json:"phase"`
	ID        string    `json:"id"`
	Guard     string    `json:"guard"`
	FileID    string    `json:"file_id"`
	Resets    int       `json:"resets"`
	Account   string    `json:"account"`
	Tools     bool      `json:"xcode_clt"`
	Port      int       `json:"ssh_port"`
	User      string    `json:"user"`
	Disk      int       `json:"disk"`
	Volume    string    `json:"volume,omitempty"`
	Handoff   bool      `json:"installer_handoff,omitempty"`
}

type active struct {
	ID         string  `json:"session"`
	Action     string  `json:"action"`
	Phase      string  `json:"phase"`
	Mode       string  `json:"mode"`
	Audio      string  `json:"audio,omitempty"`
	SharedGPU  bool    `json:"shared_gpu,omitempty"`
	HostGPU    string  `json:"host_gpu,omitempty"`
	Port       int     `json:"ssh_port"`
	VNC        int     `json:"vnc_port,omitempty"`
	Temporary  bool    `json:"temporary"`
	Ready      bool    `json:"ready"`
	CPUs       int     `json:"cpus"`
	Memory     int     `json:"memory"`
	Resolution string  `json:"resolution,omitempty"`
	PID        int     `json:"pid"`
	Mounts     []mount `json:"mounts,omitempty"`
}

type machine struct {
	options
	spec                         config
	state                        checkpoint
	live                         active
	private, cache, diskPath     string
	key, trust, secret           string
	configPath, statePath, lease string
	legacy                       bool
	password                     string
	jobScript                    []byte
	packageSHA, recoveryPath     string
	work                         string
}

var (
	username        = regexp.MustCompile("^[a-z][a-z0-9]{0,23}$")
	passwordPattern = regexp.MustCompile(`^[a-zA-Z0-9!@#$%^&*()_+=-]{12,64}$`)

	resolutions = map[string]resolution{
		graphicsDefault: {1024, 768},
		"1280x720":      {1280, 720},
		"1280x800":      {1280, 800},
		"1440x900":      {1440, 900},
		"1600x900":      {1600, 900},
		"1920x1080":     {1920, 1080},
	}
)

func (spec config) validate() error {
	if spec.Version != 1 || spec.OS != "tahoe" {
		return errors.New("unsupported machine format or OS")
	}

	if spec.CPUs < 1 || spec.CPUs > 32 || spec.Memory < 8 || spec.Memory > 128 || spec.Disk < minDiskGiB || spec.Disk > maxDiskGiB {
		return fmt.Errorf("expected 1-32 CPUs, 8-128 GiB RAM and a %d-%d GiB disk", minDiskGiB, maxDiskGiB)
	}

	if _, ok := resolutions[spec.Resolution]; !ok {
		supported := slices.Sorted(maps.Keys(resolutions))
		return fmt.Errorf("supported resolutions: %s", strings.Join(supported, ", "))
	}

	if !username.MatchString(spec.User) || strings.Contains(" root daemon guest nobody admin shared users ", " "+spec.User+" ") {
		return errors.New("use a non-reserved lowercase user name, 1-24 letters or digits")
	}

	return nil
}

func (vm *machine) overrides(spec config) config {
	if vm.cpus != 0 {
		spec.CPUs = vm.cpus
	}

	if vm.memory != 0 {
		spec.Memory = vm.memory
	}

	if vm.disk != 0 {
		spec.Disk = vm.disk
	}

	if vm.user != "" {
		spec.User = vm.user
	}

	if vm.resolution != "" {
		spec.Resolution = vm.resolution
	}

	return spec
}

func (vm *machine) load() error {
	err := readJSON(vm.configPath, &vm.spec)
	if err != nil {
		return fmt.Errorf("open VM %s: %w", vm.dir, err)
	}

	err = readJSON(vm.statePath, &vm.state)
	if err != nil {
		return err
	}

	if vm.legacy {
		vm.spec.Version = 1
		vm.spec.OS = "tahoe"

		vm.state.ID = vm.spec.ID
		vm.state.FileID = vm.spec.FileID
		vm.state.Guard = vm.spec.Guard
		vm.state.User = vm.spec.User
		vm.state.Disk = vm.spec.Disk
		vm.state.Port = vm.spec.Port

		if vm.state.Phase != "ready" {
			return errors.New("finish the 0.2 installation with its original version first")
		}
	}

	// Checkpoints from before release discovery used one fixed installer.
	if (vm.state.Installer == (installer{}) || vm.state.Installer == legacyInstaller) && vm.spec.MacOS == "" && vm.spec.Build == "" {
		vm.state.Installer = legacyInstaller
		vm.spec.MacOS = legacyInstaller.Version
		vm.spec.Build = legacyInstaller.Build
	} else if !vm.state.Installer.valid() || vm.spec.MacOS != vm.state.Installer.Version || vm.spec.Build != vm.state.Installer.Build {
		return errors.New("invalid or changed installer in saved VM configuration")
	}

	if vm.macos != "" && vm.macos != vm.state.Installer.Version {
		return fmt.Errorf("installation already pinned to macOS %s", vm.state.Installer.Version)
	}

	if vm.spec.User != vm.state.User || vm.spec.Disk != vm.state.Disk {
		return errors.New("account and disk capacity cannot be changed after creation")
	}

	if vm.action == "create" && (vm.spec != vm.overrides(vm.spec) || vm.clt && !vm.state.Tools) {
		return errors.New("creation options differ from the saved installation")
	}

	vm.spec = vm.overrides(vm.spec)
	vm.spec.ID = vm.state.ID
	vm.spec.FileID = vm.state.FileID
	vm.spec.Guard = vm.state.Guard

	if !validID(vm.spec.ID) || !validID(vm.spec.Guard) || !vm.legacy && !validID(vm.state.Account) {
		return errors.New("invalid VM identifiers")
	}

	return vm.spec.validate()
}

func (vm *machine) initialConfig() config {
	return vm.overrides(config{
		Version:    1,
		OS:         "tahoe",
		CPUs:       4,
		Memory:     8,
		Disk:       defaultDiskGiB,
		User:       "mago",
		Resolution: "1280x800",
	})
}

func (vm *machine) initialize(selected installer) error {
	if !selected.valid() {
		return errors.New("missing or invalid Tahoe installer")
	}

	spec := vm.initialConfig()
	spec.MacOS = selected.Version
	spec.Build = selected.Build

	err := spec.validate()
	if err != nil {
		return err
	}

	if !vm.license {
		return errors.New("creation requires --accept-license")
	}

	entries, err := os.ReadDir(vm.dir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if entry.Name() != ".mago" {
			return errors.New("create requires a new or empty directory")
		}
	}

	existing, err := os.ReadDir(vm.private)
	if err != nil {
		return err
	}

	for _, entry := range existing {
		if entry.Name() != "lease" && entry.Name() != "cache" {
			return errors.New("unrecognized VM directory, refusing to overwrite files")
		}
	}

	state := checkpoint{Installer: selected, Phase: "prepare", ID: uuid(), Guard: uuid(), Account: uuid(), Tools: vm.clt, User: spec.User, Disk: spec.Disk}

	err = secureDir(filepath.Dir(vm.key))
	if err != nil {
		return err
	}

	err = vm.createCredentials()
	if err != nil {
		return err
	}

	err = writeFile(filepath.Join(vm.dir, ".gitignore"), []byte(".mago/\ndisk.img\nssh_config\n"))
	if err != nil {
		return err
	}

	err = saveJSON(vm.configPath, spec)
	if err != nil {
		return err
	}

	return saveJSON(vm.statePath, state)
}

func (vm *machine) createCredentials() error {
	password := vm.password
	if password == "" {
		for len(password) < 24 {
			var random [1]byte

			rand.Read(random[:])

			if int(random[0]) < 256/len(alphabet)*len(alphabet) {
				password += string(alphabet[int(random[0])%len(alphabet)])
			}
		}
	}

	key, err := newKey()
	if err != nil {
		return err
	}

	err = writeFile(vm.key, pem.EncodeToMemory(key))
	if err != nil {
		return err
	}

	protected, err := protect([]byte(password), true)
	if err != nil {
		return err
	}

	return writeFile(vm.secret, protected)
}

func (vm *machine) adminPassword() (string, error) {
	if vm.password != "" {
		return vm.password, nil
	}

	raw, err := os.ReadFile(vm.secret)
	if err != nil {
		return "", err
	}

	data, err := protect(raw, false)
	if err != nil {
		return "", fmt.Errorf("cannot open saved password with this account: %w", err)
	}

	defer clear(data)

	if !passwordPattern.Match(data) {
		return "", errors.New("invalid stored password")
	}

	return string(data), nil
}

func (vm *machine) own(ctx context.Context) error {
	var selected installer

	if vm.action == "create" {
		if vm.legacy {
			return errors.New("existing legacy machine")
		}

		if !exists(vm.configPath) && exists(vm.dir) {
			entries, err := os.ReadDir(vm.dir)
			if err != nil {
				return err
			}

			if len(entries) != 0 {
				return errors.New("create requires a new or empty directory")
			}
		}

		err := checkHost()
		if err != nil {
			return err
		}

		// Resolve before touching an empty directory so a failed lookup is retryable.
		if !exists(vm.configPath) {
			if !vm.license {
				return errors.New("creation requires --accept-license")
			}

			err = vm.initialConfig().validate()
			if err != nil {
				return err
			}

			selected, err = vm.selectInstaller(ctx)
			if err != nil {
				return err
			}
		}

		err = os.MkdirAll(vm.dir, 0700)
		if err != nil {
			return err
		}
	} else {
		if !exists(vm.configPath) {
			return fmt.Errorf("no VM in %s", vm.dir)
		}

		err := checkHost()
		if err != nil {
			return err
		}
	}

	err := secureDir(vm.private)
	if err != nil {
		return err
	}

	guard, err := lock(vm.lease)
	if err != nil {
		return fmt.Errorf("cannot acquire exclusive VM lease: %w", err)
	}

	defer guard.Close()

	if vm.output != "" && exists(vm.output) {
		return errors.New("artifacts destination already exists")
	}

	if vm.source != "" {
		info, err := os.Stat(vm.source)
		if err != nil || !info.IsDir() {
			return errors.New("--source requires a directory")
		}
	}

	if vm.script != "" {
		vm.jobScript, err = os.ReadFile(vm.script)
		if err != nil {
			return err
		}

		vm.jobScript = []byte(strings.ReplaceAll(string(vm.jobScript), "\r\n", "\n"))
	}

	if vm.stdin {
		raw, err := bufio.NewReader(io.LimitReader(os.Stdin, 128)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}

		vm.password = strings.TrimRight(raw, "\r\n")
		if len(vm.mounts) > 0 && !vm.autoLogin {
			if vm.password == "" || len(raw) >= 128 || strings.ContainsAny(vm.password, "\x00\r") {
				return errors.New("expected a single guest password line on stdin")
			}
		} else if !passwordPattern.MatchString(vm.password) {
			return errors.New("expected one 12-64 character password on stdin")
		}
	}

	if vm.action == "create" && !exists(vm.configPath) {
		err = vm.initialize(selected)
		if err != nil {
			return err
		}
	}

	err = vm.load()
	if err != nil {
		return err
	}

	if vm.action == "create" && vm.state.Phase == "ready" {
		return errors.New("VM already installed, use mago start")
	}

	if vm.action != "create" && vm.state.Phase != "ready" {
		return errors.New("installation incomplete, repeat mago create with --accept-license")
	}

	if len(vm.mounts) > 0 {
		err = vm.prepareMounts()
		if err != nil {
			return err
		}
	}

	if vm.action == "create" && vm.stdin {
		provided := vm.password
		vm.password = ""

		stored, err := vm.adminPassword()
		if err != nil {
			return err
		}

		if provided != stored {
			return errors.New("password does not match the saved installation")
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	session := randomHex(12)

	vm.live = active{
		ID:         session,
		Action:     vm.action,
		Mode:       vm.mode,
		Phase:      vm.state.Phase,
		Temporary:  vm.temporary,
		PID:        os.Getpid(),
		CPUs:       vm.spec.CPUs,
		Memory:     vm.spec.Memory,
		Resolution: vm.spec.Resolution,
	}

	stop := filepath.Join(vm.private, session+".stop")
	force := filepath.Join(vm.private, session+".force")

	defer os.Remove(stop)
	defer os.Remove(force)
	defer os.Remove(vm.activePath())

	err = vm.publish()
	if err != nil {
		return err
	}

	hard := make(chan struct{})
	done := make(chan struct{})

	defer close(done)

	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()

		for {
			select {
			case <-done:
				return
			case <-tick.C:
				if exists(force) {
					cancel()
					close(hard)

					return
				}

				if exists(stop) {
					cancel()
				}
			case <-interrupts:
				if ctx.Err() != nil {
					close(hard)

					return
				}

				cancel()

				log.Warnln("Stopping safely. Press Ctrl+C again to force power off and risk data loss.")
			}
		}
	}()

	log.Stepln(actionLabel(vm.action) + " " + filepath.Base(vm.dir))
	log.Subln(fmt.Sprintf("%d CPUs, %d GiB RAM, %d GiB disk", vm.spec.CPUs, vm.spec.Memory, vm.spec.Disk))

	if vm.temporary {
		log.Subln("Temporary overlay, VM disk changes will be discarded")
	}

	if vm.action == "create" {
		return vm.install(ctx, hard)
	}

	for _, share := range vm.mounts {
		if share.Writable {
			log.Warnln(share.String() + ", changes persist on the host")
		} else {
			log.Subln(share.String())
		}
	}

	proof, err := vm.boot(ctx, hard, "ready")
	if retryFramebuffer(ctx, vm.gpu, proof, err) {
		log.Warnln("Guest GPU unavailable. Restarting once with the framebuffer")

		vm.gpu = "off"
		if vm.autoLogin && manualLogin(vm.work) {
			// Respect Escape across the automatic GPU fallback boot.
			vm.autoLogin = false
		}

		proof, err = vm.boot(ctx, hard, "ready")
	}

	if proof.powerOff && proof.unmounted {
		receiptErr := writeFile(filepath.Join(vm.private, "last-shutdown"), []byte(session))
		if receiptErr != nil {
			return fmt.Errorf("record shutdown: %w", receiptErr)
		}
	}

	return err
}

func (vm *machine) activePath() string {
	return filepath.Join(vm.private, "active.json")
}

func (vm *machine) publish() error {
	return saveJSON(vm.activePath(), vm.live)
}

func cacheDir() string {
	path := os.Getenv("MAGO_CACHE")
	if path != "" {
		return path
	}

	return filepath.Join(".mago", "cache")
}

func newMachine(opts options) *machine {
	base := opts.dir
	dir := filepath.Join(base, ".mago")

	vm := &machine{
		options:    opts,
		private:    dir,
		cache:      cacheDir(),
		key:        filepath.Join(dir, "credentials", "id_ed25519"),
		trust:      filepath.Join(dir, "credentials", "known_hosts"),
		secret:     filepath.Join(dir, "credentials", "password"),
		configPath: filepath.Join(base, "mago.json"),
		statePath:  filepath.Join(dir, "state.json"),
		lease:      filepath.Join(dir, "lease"),
		diskPath:   filepath.Join(base, "disk.img"),
	}

	if !exists(vm.configPath) && exists(filepath.Join(base, "machine.json")) && exists(filepath.Join(base, "tahoe.img")) {
		vm.legacy = true
		vm.configPath = filepath.Join(base, "machine.json")
		vm.statePath = filepath.Join(base, "state.json")
		vm.key = filepath.Join(base, "key")
		vm.trust = filepath.Join(base, "known_hosts")
		vm.secret = filepath.Join(base, "password.dpapi")
		vm.lease = filepath.Join(base, "lease")
		vm.diskPath = filepath.Join(base, "tahoe.img")
	}

	return vm
}

func actionLabel(name string) string {
	return map[string]string{"create": "Creating", "start": "Starting", "run": "Running a disposable job on", "provision": "Provisioning"}[name]
}

func validID(id string) bool {
	data := guid(id)
	return len(data) == 16 && uuidText(swapUUID(data)) == id
}

func exists(name string) bool {
	_, err := os.Lstat(name)
	return !errors.Is(err, os.ErrNotExist)
}

func digest(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func randomHex(count int) string {
	raw := make([]byte, count)

	rand.Read(raw)

	return hex.EncodeToString(raw)
}

func readJSON(name string, dest any) error {
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}

	return json.Unmarshal(data, dest)
}

func saveJSON(name string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}

	return writeFile(name, append(data, '\n'))
}

func writeFile(path string, raw []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".write-*")
	if err != nil {
		return err
	}

	defer os.Remove(file.Name())

	_, writeErr := file.Write(raw)

	err = errors.Join(writeErr, file.Sync(), file.Close())
	if err != nil {
		return err
	}

	return os.Rename(file.Name(), path)
}

func keySigner(path string) (ssh.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return ssh.ParsePrivateKey(raw)
}
