package openvpn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/pkg/logstream"
)

const (
	// managementStartupTimeout bounds the wait for an instance's management
	// interface after its process starts.
	managementStartupTimeout = 15 * time.Second

	// openVPNVersionTimeout bounds `openvpn --version`.
	openVPNVersionTimeout = 10 * time.Second
	// instanceDirMode and secretFileMode hold the management password and
	// the server key: owner only.
	instanceDirMode = 0o700
	secretFileMode  = 0o600
)

// errProcessExited marks a start that ended because the process exited before
// its management interface came up.
var errProcessExited = errors.New("the process exited before its management interface came up")

var (
	errNotStarted     = errors.New("openvpn backend is not started")
	errBackendClosed  = errors.New("openvpn backend is shut down")
	errNoExecutable   = errors.New("openvpn executable path must not be empty")
	errVersionUnknown = errors.New("openvpn version could not be determined")
)

// OpenVPN is the OpenVPN implementation of backend.Backend. It runs one
// openvpn process per configured instance, each with its own management
// interface, and authenticates clients itself through that interface (see
// management.go): user changes need no restart and no script.
//
// Locking: syncMu serialises every operation that changes users, the
// processes or the accounting (syncs, Restart, Shutdown, the supervisor),
// so a stop and the start that follows it are never interleaved with another
// caller. Stats readers never take it. mu guards the snapshot fields other
// goroutines read.
type OpenVPN struct {
	config *Config
	cfg    *config.Config

	instances []*instance
	auth      *authStore
	sampler   *statsSampler
	logs      *logstream.Buffer

	version   string
	startTime time.Time

	syncMu syncLock
	closed bool // guarded by syncMu

	mu      sync.RWMutex
	running bool

	lifetime context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// instance is one configured OpenVPN server: its process, its management
// client, and the files only it uses.
type instance struct {
	cfg        *InstanceConfig
	dev        string
	dir        string
	configPath string
	socketPath string
	password   string

	// mu guards management, which stats readers reach while a sync may be
	// replacing it. The rest is written under OpenVPN.syncMu only.
	mu         sync.Mutex
	management *managementClient
	// retire hands a client about to be closed to the backend, so its last
	// counters are still sampled. Set by the backend; nil closes only.
	retire func(*managementClient)

	hostRouting func() // removes this instance's nft rules; nil when none
	process     *osProcess
}

func (inst *instance) managementClient() *managementClient {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	return inst.management
}

func (inst *instance) setManagement(c *managementClient) {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	inst.management = c
}

// New validates nothing twice: config comes from NewConfig and users from
// the panel. It starts every instance, and on any failure stops what it
// started and returns the error.
func New(ctx context.Context, cfg *config.Config, ovConfig *Config, users []*common.User) (*OpenVPN, error) {
	if cfg == nil {
		return nil, errors.New("config is nil")
	}
	if ovConfig == nil {
		return nil, errors.New("openvpn config is nil")
	}
	executable := strings.TrimSpace(cfg.OpenVPNExecutablePath)
	if executable == "" {
		return nil, errNoExecutable
	}

	baseDir, err := prepareBaseDir(cfg.GeneratedConfigPath)
	if err != nil {
		return nil, err
	}

	version, err := detectVersion(executable)
	if err != nil {
		return nil, err
	}

	lifetime, cancel := context.WithCancel(context.Background())
	b := &OpenVPN{
		config:    ovConfig,
		cfg:       cfg,
		auth:      newAuthStore(),
		sampler:   newStatsSampler(),
		logs:      logstream.NewBuffer(cfg.LogBufferSize),
		version:   version,
		startTime: time.Now(),
		lifetime:  lifetime,
		cancel:    cancel,
	}

	// The credentials go in before any instance starts, so a client that
	// connects the moment the port opens is authenticated.
	credentials, _ := credentialsFromUsers(users, tagsOf(ovConfig))
	b.auth.Replace(credentials)

	// Pick the tun devices once, before any instance starts: the directory
	// and socket names stay stable per tag, and two nodes on one server do
	// not collide on tun0.
	devices := pickTunDevices(sysClassNet, len(ovConfig.Instances), existingTunDevices)
	for idx, inst := range ovConfig.Instances {
		i, err := newInstance(inst, ovConfig.PKI, baseDir)
		if err != nil {
			b.Shutdown()
			return nil, err
		}
		i.dev = devices[idx]
		i.retire = b.sampler.retire
		b.instances = append(b.instances, i)
	}

	b.syncMu.Lock()
	err = b.startLocked(ctx)
	b.syncMu.Unlock()
	if err != nil {
		b.Shutdown()
		return nil, err
	}

	b.wg.Add(1)
	go b.supervise()
	log.Printf("openvpn started, Version: %s, %d instance(s)", b.version, len(b.instances))
	return b, nil
}

// prepareBaseDir creates <generated>/openvpn with owner-only permissions.
func prepareBaseDir(generatedConfigPath string) (string, error) {
	root, err := filepath.Abs(generatedConfigPath)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "openvpn")
	if err := os.MkdirAll(dir, instanceDirMode); err != nil {
		return "", fmt.Errorf("failed to create the openvpn config directory: %w", err)
	}
	if err := os.Chmod(dir, instanceDirMode); err != nil {
		return "", fmt.Errorf("failed to restrict the openvpn config directory: %w", err)
	}
	return dir, nil
}

func newInstance(inst *InstanceConfig, pki PKI, baseDir string) (*instance, error) {
	// The directory is named by device, not by tag: a unix socket path is
	// limited to about 100 bytes and the tag is the admin's to choose.
	dir := filepath.Join(baseDir, inst.Dev)
	if err := os.MkdirAll(dir, instanceDirMode); err != nil {
		return nil, fmt.Errorf("instance %q: failed to create its directory: %w", inst.Tag, err)
	}
	if err := os.Chmod(dir, instanceDirMode); err != nil {
		return nil, fmt.Errorf("instance %q: failed to restrict its directory: %w", inst.Tag, err)
	}
	password, err := newManagementPassword()
	if err != nil {
		return nil, err
	}
	return &instance{
		cfg:        inst,
		dir:        dir,
		configPath: filepath.Join(dir, "server.conf"),
		socketPath: filepath.Join(dir, "management.sock"),
		password:   password,
	}, nil
}

// newManagementPassword is the password of one instance's management
// interface for one start: fresh, random, never reused.
func newManagementPassword() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// detectVersion reads `openvpn --version`. openvpn exits non-zero for
// --version, so only the output matters.
func detectVersion(executable string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), openVPNVersionTimeout)
	defer cancel()
	out, _ := exec.CommandContext(ctx, executable, "--version").Output()
	line, _, _ := strings.Cut(string(out), "\n")
	fields := strings.Fields(line)
	if len(fields) >= 2 && strings.EqualFold(fields[0], "OpenVPN") {
		return fields[1], nil
	}
	return "", fmt.Errorf("%w from %q", errVersionUnknown, strings.TrimSpace(line))
}

// startLocked starts every instance. A failure stops the ones already
// started. Requires syncMu.
func (b *OpenVPN) startLocked(ctx context.Context) error {
	for _, inst := range b.instances {
		if err := b.startInstance(ctx, inst); err != nil {
			for _, started := range b.instances {
				if started == inst {
					break
				}
				started.stop()
			}
			return err
		}
	}
	b.mu.Lock()
	b.running = true
	b.mu.Unlock()
	return nil
}

// startInstance writes the config and the password file, starts the
// process, and attaches to its management interface.
func (b *OpenVPN) startInstance(ctx context.Context, inst *instance) error {
	if err := writeInstanceFiles(inst, b.config.PKI); err != nil {
		return fmt.Errorf("instance %q: %w", inst.cfg.Tag, err)
	}

	proc, err := startProcess(b.cfg.OpenVPNExecutablePath, inst.configPath, inst.dir, inst.dev, b.logs)
	if err != nil {
		return fmt.Errorf("instance %q: %w", inst.cfg.Tag, err)
	}
	inst.process = proc

	management := newManagementClient(inst.cfg.Tag, inst.socketPath, inst.password, b.auth.authenticate, managementBackoff{})
	management.SetSessionCounter(b.sessionsOf)
	management.SetAuthorizer(b.auth.Contains)
	// Bound the wait even for a caller with no deadline (the supervisor's
	// lifetime context), so an instance whose interface never comes up
	// cannot hold the sync lock forever. A process that exits ends the wait
	// at once: the interface of a dead process never comes up, and holding
	// the lock for the rest of the timeout only turns a readable error into
	// the panel's "Request timed out".
	connectCtx, cancel := context.WithTimeout(ctx, managementStartupTimeout)
	defer cancel()
	connectErr := make(chan error, 1)
	go func() { connectErr <- management.Connect(connectCtx) }()
	select {
	case err = <-connectErr:
	case <-proc.waitDone:
		// The connect goroutine is still retrying a socket that will never
		// exist; closing the client ends it.
		management.Close()
		<-connectErr
		err = errProcessExited
	case <-connectCtx.Done():
		err = fmt.Errorf("management interface not ready: %w", connectCtx.Err())
	}
	if err != nil {
		proc.stop()
		management.Close()
		return fmt.Errorf("instance %q: management interface: %w; recent output:\n%s",
			inst.cfg.Tag, err, strings.Join(proc.tail(10), "\n"))
	}
	inst.setManagement(management)

	// The tun device exists once the process is up, so the forward rules
	// can name it.
	inst.hostRouting = applyHostRouting(newHostRoutingPlan(
		[]string{inst.cfg.Network}, inst.dev, b.egressInterface(), newHostRoutingOwnerID(inst.dev)))
	return nil
}

// writeInstanceFiles renders the config and writes the password file.
func writeInstanceFiles(inst *instance, pki PKI) error {
	passwordPath := inst.passwordPath()
	rendered, err := RenderInstance(inst.cfg, pki, inst.socketPath, passwordPath, inst.dir, inst.dev)
	if err != nil {
		return err
	}
	if err := os.WriteFile(passwordPath, []byte(inst.password+"\n"), secretFileMode); err != nil {
		return fmt.Errorf("write management password: %w", err)
	}
	if err := os.Chmod(passwordPath, secretFileMode); err != nil {
		return fmt.Errorf("restrict management password file: %w", err)
	}
	return os.WriteFile(inst.configPath, []byte(rendered), secretFileMode)
}

func (inst *instance) passwordPath() string { return filepath.Join(inst.dir, "management.pass") }

// egressInterface is the interface client traffic leaves through: the
// configured one, else the IPv4 default route's.
func (b *OpenVPN) egressInterface() string {
	if out := strings.TrimSpace(b.cfg.WGNATOutputInterface); out != "" {
		return out
	}
	return defaultRouteInterface()
}

// sessionsOf counts a user's established sessions over every instance, so
// the concurrent-connection limit is per user, not per instance.
func (b *OpenVPN) sessionsOf(email string) int {
	n := 0
	for _, inst := range b.instances {
		if c := inst.managementClient(); c != nil {
			n += c.localOnline(email)
		}
	}
	return n
}

// Started reports whether every instance is running.
func (b *OpenVPN) Started() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.running
}

func (b *OpenVPN) Version() string { return b.version }

func (b *OpenVPN) SubscribeLogs(ctx context.Context) <-chan string {
	return b.logs.Subscribe(ctx)
}

// Restart stops every instance and starts them again, as one operation no
// other sync, restart or shutdown can interleave with.
func (b *OpenVPN) Restart() error {
	b.syncMu.Lock()
	defer b.syncMu.Unlock()
	if b.closed {
		return errBackendClosed
	}
	b.mu.Lock()
	b.running = false
	b.mu.Unlock()

	var errs []error
	for _, inst := range b.instances {
		inst.stop()
	}
	for _, inst := range b.instances {
		if err := b.startInstance(context.Background(), inst); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	b.mu.Lock()
	b.running = true
	b.mu.Unlock()
	log.Println("openvpn restarted")
	return nil
}

// Shutdown stops every instance, removes its files and nft rules, and
// closes the log stream. Every call afterwards returns errBackendClosed.
func (b *OpenVPN) Shutdown() {
	b.cancel()

	b.syncMu.Lock()
	if !b.closed {
		b.closed = true
		for _, inst := range b.instances {
			inst.stop()
			inst.removeFiles()
		}
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
		b.logs.Close()
	}
	b.syncMu.Unlock()
	b.wg.Wait()
	log.Println("openvpn shutdown complete")
}

// stop ends the instance's management client and process, and removes its
// nft rules. The client's last counters are handed to the sampler first: a
// closed client is sampled once more, so a session open across a restart
// is billed to its last byte. Idempotent.
func (inst *instance) stop() {
	if c := inst.managementClient(); c != nil {
		inst.retireManagement(c)
		inst.setManagement(nil)
	}
	if inst.hostRouting != nil {
		inst.hostRouting()
		inst.hostRouting = nil
	}
	if inst.process != nil {
		inst.process.stop()
		inst.process = nil
	}
}

// retireManagement closes a client after telling the backend to keep
// sampling it. The backend installs it; an instance assembled without one
// (the tests) simply closes the client.
func (inst *instance) retireManagement(c *managementClient) {
	if inst.retire != nil {
		inst.retire(c)
	}
	c.Close()
}

// removeFiles deletes the config, the management password and the socket,
// all of which hold secrets or name a stale endpoint.
func (inst *instance) removeFiles() {
	for _, path := range []string{inst.configPath, inst.passwordPath(), inst.socketPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("warning: openvpn: failed to remove %s: %v", path, err)
		}
	}
}

// supervise restarts an instance whose process has exited, until Shutdown.
func (b *OpenVPN) supervise() {
	defer b.wg.Done()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.lifetime.Done():
			return
		case <-ticker.C:
		}
		b.syncMu.Lock()
		if b.closed {
			b.syncMu.Unlock()
			return
		}
		var failed []*instance
		for _, inst := range b.instances {
			if inst.process != nil && !inst.process.running() {
				failed = append(failed, inst)
			}
		}
		for _, inst := range failed {
			log.Printf("openvpn instance %q is not running, restarting it", inst.cfg.Tag)
			inst.stop()
			if err := b.startInstance(b.lifetime, inst); err != nil {
				log.Printf("failed to restart openvpn instance %q: %v", inst.cfg.Tag, err)
			}
		}
		b.syncMu.Unlock()
		if len(failed) > 0 {
			b.sampleUsage()
		}
	}
}

// sampleUsage feeds every instance's counters into the shared tracker, and
// first those of the clients a restart closed since the last sample.
func (b *OpenVPN) sampleUsage() {
	b.sampler.sampleRetired()
	b.mu.RLock()
	instances := slices.Clone(b.instances)
	b.mu.RUnlock()
	for _, inst := range instances {
		if c := inst.managementClient(); c != nil {
			b.sampler.sample(c)
		}
	}
}
