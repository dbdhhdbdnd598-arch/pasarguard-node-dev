package openvpn

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/pkg/logstream"
)

// A backend assembled around real management clients and a fake process, so
// syncs, kills and stats run through the assembled code without OpenVPN.
type assembled struct {
	b    *OpenVPN
	fake *fakeManagement
	cfg  *config.Config
}

// newAssembled builds a one-instance backend whose instance directory holds
// a fake management server on the very socket path the backend computed.
func newAssembled(t *testing.T) *assembled {
	t.Helper()
	ovConfig := mustConfig(t, validConfigJSON(t, func(map[string]any, map[string]any) {}))
	cfg := config.NewTestConfig(t.TempDir(), uuid.New())
	cfg.OpenVPNExecutablePath = fakeOpenVPNBinary(t)

	base, err := prepareBaseDir(cfg.GeneratedConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := newInstance(ovConfig.Instances[0], ovConfig.PKI, base)
	if err != nil {
		t.Fatal(err)
	}
	_ = inst
	// The fake listens where the backend will look, and knows the password
	// the backend generated.
	f := &fakeManagement{t: t, path: inst.socketPath, password: inst.password}
	f.start(t)

	b := &OpenVPN{
		config:    ovConfig,
		cfg:       cfg,
		auth:      newAuthStore(),
		sampler:   newStatsSampler(),
		logs:      logstream.NewBuffer(cfg.LogBufferSize),
		instances: []*instance{inst},
	}
	b.lifetime, b.cancel = context.WithCancel(context.Background())
	if err := writeInstanceFiles(inst, ovConfig.PKI); err != nil {
		t.Fatal(err)
	}
	// No real process: one that has already exited, so stop() has nothing
	// to signal and the supervisor sees nothing to restart.
	finished := make(chan struct{})
	close(finished)
	inst.process = &osProcess{waitDone: finished}
	m := newManagementClient(inst.cfg.Tag, inst.socketPath, inst.password, b.auth.authenticate, managementBackoff{time.Millisecond, 5 * time.Millisecond})
	m.SetSessionCounter(b.sessionsOf)
	m.SetAuthorizer(b.auth.Contains)
	if err := m.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	inst.setManagement(m)
	b.mu.Lock()
	b.running = true
	b.mu.Unlock()
	t.Cleanup(func() {
		inst.setManagement(nil)
		m.Close()
		f.close()
	})
	return &assembled{b: b, fake: f, cfg: cfg}
}

// start makes the fake listen on its socket path.
func (f *fakeManagement) start(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	f.listener = listener
	f.wg.Add(1)
	go f.serve()
}

func fakeOpenVPNBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in --version) echo 'OpenVPN 2.7.10'; exit 1;; esac\nexit 2\n"
	p := filepath.Join(dir, "openvpn")
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func vpnUser(email, username, password string, inbounds ...string) *common.User {
	return &common.User{Email: email, Inbounds: inbounds, Proxies: &common.Proxy{OpenVpn: &common.OpenVpnUser{Username: username, Password: password}}}
}

// Removing a user cuts its live session inside the same Sync call.
func TestUpdateUsersRemovingAUserKillsItsSession(t *testing.T) {
	a := newAssembled(t)
	ctx := context.Background()
	if err := a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "u", "pw", "main")}); err != nil {
		t.Fatal(err)
	}

	a.fake.push(connectEvent("1", "u", "pw")...)
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-auth 1 0") }, "connect")
	a.fake.push(establishedEvent("1")...)
	a.fake.waitFor(t, func() bool { return a.b.sessionsOf("u@example.com") == 1 }, "online")

	// The panel removes the user: it arrives with no inbounds.
	if err := a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "", "")}); err != nil {
		t.Fatal(err)
	}
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-kill 1") }, "client-kill")
	if a.b.auth.Contains("u") {
		t.Fatal("the removed user can still authenticate")
	}
}

// A full sync carries a user with no inbounds when the panel has limited,
// expired or disabled it: the user must be gone afterwards, exactly as it is
// after a delta update.
func TestSyncUsersDropsAUserWithNoInbounds(t *testing.T) {
	a := newAssembled(t)
	ctx := context.Background()
	_ = a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "u", "pw", "main"), vpnUser("v@example.com", "v", "pw", "main")})

	a.fake.push(connectEvent("1", "u", "pw")...)
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-auth 1 0") }, "connect")
	a.fake.push(establishedEvent("1")...)
	a.fake.waitFor(t, func() bool { return a.b.sessionsOf("u@example.com") == 1 }, "online")

	if err := a.b.SyncUsers(ctx, []*common.User{
		vpnUser("u@example.com", "u", "pw"), // limited: no instance any more
		vpnUser("v@example.com", "v", "pw", "main"),
	}); err != nil {
		t.Fatal(err)
	}
	if a.b.auth.Contains("u") {
		t.Error("a user with no inbounds survived a full sync and can still authenticate")
	}
	if !a.b.auth.Contains("v") {
		t.Error("the user on the instance was dropped by the full sync")
	}
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-kill 1") }, "client-kill")
}

// A session the kill missed is refused at its next renegotiation.
func TestRemovedUserIsRefusedAtReauthEvenIfTheKillWasMissed(t *testing.T) {
	a := newAssembled(t)
	ctx := context.Background()
	_ = a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "u", "pw", "main")})

	a.fake.push(connectEvent("1", "u", "pw")...)
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-auth 1 0") }, "connect")
	a.fake.push(establishedEvent("1")...)
	a.fake.waitFor(t, func() bool { return a.b.sessionsOf("u@example.com") == 1 }, "online")

	// Remove the user while OpenVPN's management interface is unreachable,
	// so the kill cannot be delivered: the server is down for the whole
	// sync. The user is removed from the store regardless.
	a.fake.close()
	a.fake.waitFor(t, func() bool { return !a.b.instances[0].managementClient().Connected() }, "detached")
	if err := a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "", "")}); err != nil {
		t.Fatalf("UpdateUsers with the management interface down: %v", err)
	}
	if a.b.auth.Contains("u") {
		t.Fatal("the removed user can still authenticate")
	}

	// The interface comes back; the session, still inside OpenVPN,
	// renegotiates and must be refused.
	a.fake.restart()
	a.fake.waitFor(t, func() bool { return a.b.instances[0].managementClient().Connected() }, "reattached")
	a.fake.push(clientNotification("REAUTH", "1", "1", map[string]string{"username": "u", "password": "pw"})...)
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-deny 1 1") }, "client-deny at reauth")
	if hasCommand(a.fake.commandLog(), "client-auth 1 1") {
		t.Fatal("a removed user was accepted at renegotiation")
	}
}

// A session that outlives a management reconnect is still cut when its user
// is removed afterwards. OpenVPN does not replay CONNECT for it on the new
// connection, so the node must remember it across the reconnect; relying on
// the next renegotiation leaves a limited user online for up to reneg-sec.
func TestRemovalAfterAManagementReconnectKillsTheParkedSession(t *testing.T) {
	a := newAssembled(t)
	ctx := context.Background()
	if err := a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "u", "pw", "main")}); err != nil {
		t.Fatal(err)
	}
	a.fake.push(connectEvent("1", "u", "pw")...)
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-auth 1 0") }, "connect")
	a.fake.push(establishedEvent("1")...)
	a.fake.waitFor(t, func() bool { return a.b.sessionsOf("u@example.com") == 1 }, "online")

	// The management socket blips. OpenVPN keeps the session; the node reconnects.
	a.fake.dropAll()
	c := a.b.instances[0].managementClient()
	a.fake.waitFor(t, func() bool { return c.dialAttempts() >= 2 && c.Connected() }, "reconnected")

	if err := a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "", "")}); err != nil {
		t.Fatal(err)
	}
	a.fake.waitFor(t, func() bool { return hasCommand(a.fake.commandLog(), "client-kill 1") }, "client-kill of the parked session")
}

// Restart under concurrency: no panic, no deadlock, and the backend comes
// back started. Run with -race.
func TestRestartIsSafeUnderConcurrentCalls(t *testing.T) {
	a := newAssembled(t)
	ctx := context.Background()
	_ = a.b.UpdateUsers(ctx, []*common.User{vpnUser("u@example.com", "u", "pw", "main")})

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_ = a.b.Restart()
			_ = a.b.UpdateUsers(ctx, []*common.User{vpnUser(fmt.Sprintf("u%d@example.com", i), fmt.Sprintf("u%d", i), "pw", "main")})
			_, _ = a.b.GetStats(ctx, &common.StatRequest{Type: common.StatType_UsersStat})
			_, _ = a.b.GetSysStats(ctx)
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Restart / sync / stats deadlocked against each other")
	}
}

func TestShutdownIsIdempotentAndRefusesFurtherWork(t *testing.T) {
	a := newAssembled(t)
	a.b.wg.Add(1)
	go a.b.supervise()

	a.b.Shutdown()
	a.b.Shutdown() // must not panic or block

	if a.b.Started() {
		t.Fatal("still started after Shutdown")
	}
	if err := a.b.Restart(); err == nil {
		t.Fatal("Restart succeeded after Shutdown")
	}
	if err := a.b.UpdateUsers(context.Background(), nil); err == nil {
		t.Fatal("UpdateUsers succeeded after Shutdown")
	}
	// The config and the password file are gone.
	for _, p := range []string{a.b.instances[0].configPath, a.b.instances[0].passwordPath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s survived Shutdown", p)
		}
	}
}

func TestManagementPasswordFileIsOwnerOnly(t *testing.T) {
	a := newAssembled(t)
	info, err := os.Stat(a.b.instances[0].passwordPath())
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("password file mode = %o, want 600", mode)
	}
	dir, err := os.Stat(a.b.instances[0].dir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := dir.Mode().Perm(); mode != 0o700 {
		t.Fatalf("instance directory mode = %o, want 700", mode)
	}
	// The password is never in the config.
	config, _ := os.ReadFile(a.b.instances[0].configPath)
	if strings.Contains(string(config), a.b.instances[0].password) {
		t.Fatal("the management password is written into the server config")
	}
	// A fresh backend gets a fresh password.
	other, err := newInstance(a.b.config.Instances[0], a.b.config.PKI, a.b.cfg.GeneratedConfigPath+"/openvpn")
	if err != nil {
		t.Fatal(err)
	}
	if other.password == a.b.instances[0].password {
		t.Fatal("two instances share a management password")
	}
}

// When the process dies at once, as OpenVPN does when it rejects its config
// ("Options error: Temporary directory ... Read-only file system"), the start
// must fail right away and carry the process's last words. Waiting out the
// whole management timeout turns a readable error into the panel's "Request
// timed out", and nothing then says what was wrong.
func TestStartFailsFastWhenTheProcessDiesAtOnce(t *testing.T) {
	ovConfig := mustConfig(t, validConfigJSON(t, func(map[string]any, map[string]any) {}))
	cfg := config.NewTestConfig(t.TempDir(), uuid.New())
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in --version) echo 'OpenVPN 2.7.10'; exit 1;; esac\necho 'Options error: Temporary directory (--tmp-dir) fails with /tmp: Read-only file system'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "openvpn"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.OpenVPNExecutablePath = filepath.Join(dir, "openvpn")

	began := time.Now()
	_, err := New(context.Background(), cfg, ovConfig, nil)
	if err == nil {
		t.Fatal("New succeeded although the process exits at once")
	}
	if took := time.Since(began); took > managementStartupTimeout/3 {
		t.Errorf("New took %s; a process that dies at once must fail the start long before %s", took, managementStartupTimeout)
	}
	if !strings.Contains(err.Error(), "Temporary directory") {
		t.Errorf("the error does not carry the process output; got:\n%s", err)
	}
}
