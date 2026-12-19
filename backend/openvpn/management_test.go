package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeManagement is a scriptable OpenVPN management endpoint on a real unix
// socket. It follows the protocol OpenVPN's manage.c implements: a connecting
// client is greeted with ENTER PASSWORD:, answers on its first line, and gets
// SUCCESS or ERROR. Tests script client notifications through push.
type fakeManagement struct {
	t         *testing.T
	path      string
	password  string
	listener  net.Listener
	mu        sync.Mutex
	conns     []net.Conn
	commands  []string
	onCommand func(cmd string) []string
	// wrongPasswordOnce makes the next password check fail, as a stale
	// password file would.
	wrongPasswordOnce bool
	closed            bool
	wg                sync.WaitGroup
}

func newFakeManagement(t *testing.T, password string) *fakeManagement {
	t.Helper()
	dir := t.TempDir()
	f := &fakeManagement{t: t, path: filepath.Join(dir, "mgmt.sock"), password: password}
	listener, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f.listener = listener
	t.Cleanup(f.close)
	f.wg.Add(1)
	go f.serve()
	return f
}

func (f *fakeManagement) serve() {
	defer f.wg.Done()
	for {
		f.mu.Lock()
		listener := f.listener
		closed := f.closed
		f.mu.Unlock()
		if closed || listener == nil {
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed || f.listener != listener {
			f.mu.Unlock()
			conn.Close()
			return
		}
		f.conns = append(f.conns, conn)
		f.mu.Unlock()
		f.wg.Add(1)
		go f.handle(conn)
	}
}

// handle runs one management session: password, then commands.
func (f *fakeManagement) handle(conn net.Conn) {
	defer f.wg.Done()
	defer conn.Close()

	f.mu.Lock()
	wrong := f.wrongPasswordOnce
	f.wrongPasswordOnce = false
	password := f.password
	f.mu.Unlock()

	// OpenVPN writes the prompt without a line break (manage.c
	// man_prompt), unlike every other line it sends.
	if _, err := fmt.Fprint(conn, "ENTER PASSWORD:"); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	got := strings.TrimRight(line, "\r\n")
	if wrong || got != password {
		fmt.Fprintln(conn, "ERROR: bad password")
		return
	}
	fmt.Fprintln(conn, "SUCCESS: password is correct")
	fmt.Fprintln(conn, ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info")

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		if cmd == "END" {
			// The terminator of the multi-line client-auth block the client
			// sent; it belongs to the command before it.
			continue
		}
		f.mu.Lock()
		f.commands = append(f.commands, cmd)
		// A scripted reply wins; otherwise the command is acknowledged the
		// way OpenVPN acknowledges it, with no reference to any client.
		var reply []string
		if f.onCommand != nil {
			reply = f.onCommand(cmd)
		}
		f.mu.Unlock()
		if reply == nil {
			reply = []string{"SUCCESS: " + strings.Fields(cmd)[0] + " command succeeded"}
		}
		for _, l := range reply {
			if _, err := fmt.Fprintln(conn, l); err != nil {
				return
			}
		}
	}
}

// push sends a real-time notification line to every connected client. The
// writes happen outside the lock: a slow client must not stall the server's
// own command handling.
func (f *fakeManagement) push(lines ...string) {
	f.t.Helper()
	f.mu.Lock()
	conns := append([]net.Conn(nil), f.conns...)
	f.mu.Unlock()
	for _, conn := range conns {
		for _, line := range lines {
			fmt.Fprintln(conn, line)
		}
	}
}

// dropAll closes every connection, as an OpenVPN restart does.
func (f *fakeManagement) dropAll() {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, conn := range f.conns {
		conn.Close()
	}
	f.conns = nil
}

func (f *fakeManagement) commandLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func (f *fakeManagement) waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// stop ends the server the way an OpenVPN process dying does: the listener
// and every live session are closed, and the handlers are waited for.
// Releases and retakes mu. A no-op when the server is already down.
func (f *fakeManagement) stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listener == nil {
		return
	}
	f.closed = true
	conns := f.conns
	f.conns = nil
	listener := f.listener
	f.listener = nil
	f.mu.Unlock()
	listener.Close()
	for _, conn := range conns {
		conn.Close()
	}
	f.wg.Wait()
	f.mu.Lock()
}

func (f *fakeManagement) close() {
	f.stop()
}

// restart models OpenVPN dying and coming back on the same socket path: the
// socket file disappears with the process and reappears when it is back.
func (f *fakeManagement) restart() {
	f.t.Helper()
	f.stop()
	f.mu.Lock()
	os.Remove(f.path)
	listener, err := net.Listen("unix", f.path)
	if err != nil {
		f.mu.Unlock()
		f.t.Fatalf("relaunch: %v", err)
	}
	f.listener = listener
	f.closed = false
	f.wg.Add(1)
	f.mu.Unlock()
	go f.serve()
}

// newAuthStoreForTest builds the credential store with a couple of users.
func newAuthStoreForTest() *authStore {
	s := newAuthStore()
	s.Replace(map[string]credential{
		"alice": {password: "pw-a", email: "alice@example.com", maxConcurrent: 1},
		"bob":   {password: "pw-b", email: "bob@example.com", maxConcurrent: 0},
	})
	return s
}

func newTestClient(t *testing.T, f *fakeManagement) (*managementClient, *authStore) {
	t.Helper()
	store := newAuthStoreForTest()
	backoff := managementBackoff{initial: 5 * time.Millisecond, max: 20 * time.Millisecond}
	c := newManagementClient("test", f.path, f.password, store.authenticate, backoff)
	return c, store
}

func connectOrFail(t *testing.T, c *managementClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
}

func clientNotification(kind, cid, kid string, env map[string]string) []string {
	lines := []string{fmt.Sprintf(">CLIENT:%s,%s,%s", kind, cid, kid)}
	for k, v := range env {
		lines = append(lines, fmt.Sprintf(">CLIENT:ENV,%s=%s", k, v))
	}
	return append(lines, ">CLIENT:ENV,END")
}

// connectEvent is a CLIENT:CONNECT notification with a username/password.
func connectEvent(cid, username, password string) []string {
	return clientNotification("CONNECT", cid, "0", map[string]string{"username": username, "password": password, "trusted_ip": "203.0.113.7"})
}

func establishedEvent(cid string) []string {
	return clientNotification("ESTABLISHED", cid, "", map[string]string{"trusted_ip": "203.0.113.7", "trusted_ip6": ""})
}

func disconnectEvent(cid string, sent, received int) []string {
	return clientNotification("DISCONNECT", cid, "", map[string]string{
		"bytes_sent": strconv.Itoa(sent), "bytes_received": strconv.Itoa(received), "trusted_ip": "203.0.113.7",
	})
}

func TestManagementClientAuthenticatesWithThePassword(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	if !c.Connected() {
		t.Fatal("client does not report connected after a successful handshake")
	}
	// The password was the first line; every command came after it, and the
	// subscriptions were the first commands.
	f.waitFor(t, func() bool {
		cmds := f.commandLog()
		return len(cmds) >= 2 && strings.HasPrefix(cmds[0], "bytecount") && strings.HasPrefix(cmds[1], "state")
	}, "bytecount and state subscriptions")
}

func TestManagementClientReportsUnhealthyWhileDisconnected(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	if !c.Connected() {
		t.Fatal("not connected")
	}

	// An outage the client must notice: keep the server down until it has.
	dials := c.dialAttempts()
	f.close()
	f.waitFor(t, func() bool { return !c.Connected() && c.dialAttempts() > dials }, "the client to notice the drop")

	// It reconnects on its own and becomes healthy again without help.
	f.restart()
	f.waitFor(t, func() bool { return c.Connected() }, "the client to reconnect")
}

func TestManagementClientReconnectsForever(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	// Drop the connection again and again, longer than any finite retry
	// budget a "give up after N" design would have. The client must keep
	// coming back every time.
	// Each drop is followed by a recovery. The recovery can be faster than
	// the test polls, so each round waits for a new dial that ends connected,
	// never for the disconnected moment itself.
	for i := range 8 {
		dials := c.dialAttempts()
		f.dropAll()
		f.waitFor(t, func() bool { return c.dialAttempts() > dials && c.Connected() }, fmt.Sprintf("recovery %d", i))
	}
	if attempts := c.dialAttempts(); attempts < 8 {
		t.Fatalf("%d dial attempts; the client stopped retrying", attempts)
	}
}

func TestManagementClientReconnectsAfterTheSocketDisappears(t *testing.T) {
	// The real failure: OpenVPN dies, the socket file goes with it, and it
	// comes back later under the same path. The client must not give up in
	// between.
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	path := f.path
	f.close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the socket file is still there after the server died: %v", err)
	}
	f.waitFor(t, func() bool { return !c.Connected() }, "the client to notice")

	// A long outage by the client's clock: many failed dials.
	time.Sleep(150 * time.Millisecond)
	if c.Closed() {
		t.Fatal("the client gave up during an outage")
	}

	// The server comes back on the same path.
	f.restart()
	f.waitFor(t, func() bool { return c.Connected() }, "the client to reconnect to the relaunched server")
}

func TestManagementClientRetriesWhenThePasswordIsStale(t *testing.T) {
	// OpenVPN restarts with a new password file before the client knows:
	// the first attempt is rejected, the next one must succeed.
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	dials := c.dialAttempts()
	f.dropAll()
	f.mu.Lock()
	f.wrongPasswordOnce = true
	f.mu.Unlock()
	f.waitFor(t, func() bool { return c.dialAttempts() > dials+1 && c.Connected() }, "a reconnect past the stale password")
}

func TestManagementClientRejectsAWrongPassword(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	store := newAuthStoreForTest()
	c := newManagementClient("test", f.path, "wrong", store.authenticate, managementBackoff{5 * time.Millisecond, 20 * time.Millisecond})
	t.Cleanup(c.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := c.Connect(ctx); err == nil {
		t.Fatal("Connect succeeded with a wrong password")
	}
	if c.Connected() {
		t.Fatal("reports connected with a wrong password")
	}
}

func TestAuthAcceptsValidCredentials(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "client-auth")
	if hasCommand(f.commandLog(), "client-deny") {
		t.Fatalf("a valid user was denied: %v", f.commandLog())
	}
}

func TestAuthDeniesWrongPasswordUnknownUserAndEmptyPassword(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	cases := []struct{ cid, user, pass string }{
		{"1", "alice", "wrong"}, {"2", "nobody", "pw-a"}, {"3", "alice", ""},
	}
	for _, tc := range cases {
		f.push(connectEvent(tc.cid, tc.user, tc.pass)...)
		f.waitFor(t, func() bool { return hasCommand(f.commandLog(), fmt.Sprintf("client-deny %s 0", tc.cid)) }, "client-deny "+tc.cid)
	}
	for _, cmd := range f.commandLog() {
		if strings.HasPrefix(cmd, "client-auth") {
			t.Fatalf("an invalid login was accepted: %v", f.commandLog())
		}
	}
}

func TestAuthDenyReasonNeverContainsThePassword(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	f.push(connectEvent("1", "alice", "hunter2-hunter2")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-deny 1 0") }, "client-deny")
	for _, cmd := range f.commandLog() {
		if strings.Contains(cmd, "hunter2") {
			t.Fatalf("a command leaked the password: %q", cmd)
		}
	}
}

func TestAuthDeniesARemovedUser(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, store := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	store.Delete("alice")
	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-deny 1 0") }, "client-deny for a removed user")
}

func TestConcurrentLimitRefusesTheExtraSessionOnly(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	// alice: max 1. First session connects and establishes.
	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "first session")
	f.push(establishedEvent("1")...)

	// A second concurrent session is refused; the first one is left alone.
	f.push(connectEvent("2", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-deny 2 0") }, "second session refused")
	if hasCommand(f.commandLog(), "client-kill 1") {
		t.Fatal("the limit killed the existing session")
	}

	// bob has no limit (0): several sessions are fine.
	f.push(connectEvent("3", "bob", "pw-b")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 3 0") }, "bob 1")
	f.push(establishedEvent("3")...)
	f.push(connectEvent("4", "bob", "pw-b")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 4 0") }, "bob 2")
}

func TestConcurrentLimitNeverRejectsAReauth(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	// alice at her limit of exactly one session, renegotiating TLS.
	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "connect")
	f.push(establishedEvent("1")...)
	f.push(clientNotification("REAUTH", "1", "1", map[string]string{"username": "alice", "password": "pw-a"})...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 1") }, "reauth accepted")
	if hasCommand(f.commandLog(), "client-deny") {
		t.Fatalf("a renegotiation was refused against its own session: %v", f.commandLog())
	}
}

func TestConcurrentLimitFreesASlotWhenASessionEnds(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "connect 1")
	f.push(establishedEvent("1")...)
	f.push(connectEvent("2", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-deny 2 0") }, "connect 2 refused")

	f.push(disconnectEvent("1", 10, 20)...)
	f.waitFor(t, func() bool { return c.OnlineUserCount("alice@example.com") == 0 }, "slot freed")

	f.push(connectEvent("3", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 3 0") }, "connect 3 accepted")
}

func TestConcurrentLimitIsEnforcedAcrossInstances(t *testing.T) {
	// The limit counts the user's sessions on every instance of the backend.
	fa := newFakeManagement(t, "pa")
	fb := newFakeManagement(t, "pb")
	store := newAuthStoreForTest()
	// alice: max 1 across both.
	backoff := managementBackoff{5 * time.Millisecond, 20 * time.Millisecond}
	ca := newManagementClient("a", fa.path, "pa", store.authenticate, backoff)
	cb := newManagementClient("b", fb.path, "pb", store.authenticate, backoff)
	t.Cleanup(ca.Close)
	t.Cleanup(cb.Close)
	ca.SetSessionCounter(func(email string) int { return ca.localOnline(email) + cb.localOnline(email) })
	cb.SetSessionCounter(func(email string) int { return ca.localOnline(email) + cb.localOnline(email) })
	connectOrFail(t, ca)
	connectOrFail(t, cb)

	fa.push(connectEvent("1", "alice", "pw-a")...)
	fa.waitFor(t, func() bool { return hasCommand(fa.commandLog(), "client-auth 1 0") }, "alice on a")
	fa.push(establishedEvent("1")...)
	fa.waitFor(t, func() bool { return ca.OnlineUserCount("alice@example.com") == 1 }, "alice online on a")

	// The same user on the other instance is over the limit.
	fb.push(connectEvent("1", "alice", "pw-a")...)
	fb.waitFor(t, func() bool { return hasCommand(fb.commandLog(), "client-deny 1 0") }, "alice refused on b")
}

func TestKillSendsClientKillByCid(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	if err := c.Kill("7"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-kill 7") }, "client-kill 7")
	// Never the bare kill command, which addresses by common name or address.
	for _, cmd := range f.commandLog() {
		if cmd == "kill 7" || strings.HasPrefix(cmd, "kill ") {
			t.Fatalf("used the address-form kill: %q", cmd)
		}
	}
}

func TestKillReportsARefusal(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	f.onCommand = func(cmd string) []string {
		if strings.HasPrefix(cmd, "client-kill") {
			return []string{"ERROR: client-kill: invalid CID"}
		}
		return nil
	}
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	if err := c.Kill("999"); err == nil || !strings.Contains(err.Error(), "client-kill") {
		t.Fatalf("Kill of an unknown cid = %v, want an error naming client-kill", err)
	}
}

func TestKillFailsWhileDisconnected(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	f.close()
	f.waitFor(t, func() bool { return !c.Connected() }, "the drop")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := c.KillContext(ctx, "1"); err == nil {
		t.Fatal("Kill succeeded with no management connection")
	}
}

func TestByteCountParsing(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "connect")
	f.push(establishedEvent("1")...)
	f.waitFor(t, func() bool { return c.OnlineUserCount("alice@example.com") == 1 }, "established")
	// BYTES_IN is what the server received (downlink), BYTES_OUT what it sent (uplink).
	f.push(">BYTECOUNT_CLI:1,1500,700")
	f.waitFor(t, func() bool { return c.UserStats("alice@example.com").Downlink == 1500 }, "the bytecount")

	stats := c.UserStats("alice@example.com")
	if stats.Downlink != 1500 || stats.Uplink != 700 {
		t.Fatalf("stats = %+v, want down 1500 up 700", stats)
	}

	// Garbage lines are ignored, not fatal.
	f.push(">BYTECOUNT_CLI:nope", ">BYTECOUNT_CLI:1,x,y", ">BYTECOUNT_CLI:1,1,2,3")
	time.Sleep(20 * time.Millisecond)
	if stats = c.UserStats("alice@example.com"); stats.Downlink != 1500 {
		t.Fatalf("a malformed bytecount changed the stats: %+v", stats)
	}
}

func TestDisconnectFinalisesCounters(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "connect")
	f.push(establishedEvent("1")...)
	f.push(">BYTECOUNT_CLI:1,100,200")
	f.waitFor(t, func() bool { return c.UserStats("alice@example.com").Downlink == 100 }, "first bytecount")

	// The final counters in DISCONNECT are authoritative.
	f.push(disconnectEvent("1", 250, 130)...)
	f.waitFor(t, func() bool { return c.OnlineUserCount("alice@example.com") == 0 }, "disconnect")

	stats := c.UserStats("alice@example.com")
	if stats.Downlink != 130 || stats.Uplink != 250 {
		t.Fatalf("stats after disconnect = %+v, want down 130 up 250", stats)
	}
}

func TestReconnectKeepsAccountedTraffic(t *testing.T) {
	// A management reconnect must not lose or double count traffic the
	// client already observed.
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)

	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "connect")
	f.push(">BYTECOUNT_CLI:1,100,200")
	f.waitFor(t, func() bool { return c.UserStats("alice@example.com").Downlink == 100 }, "bytecount")

	// The connection drops and the client recovers on its own. The recovery
	// can be faster than the test, so wait for a new dial rather than for
	// the disconnected moment to be observed.
	dials := c.dialAttempts()
	f.dropAll()
	f.waitFor(t, func() bool { return c.dialAttempts() > dials && c.Connected() }, "reconnect")

	// The session is unknown to the new connection; its last counters stay accounted.
	stats := c.UserStats("alice@example.com")
	if stats.Downlink < 100 || stats.Uplink < 200 {
		t.Fatalf("traffic observed before a reconnect was lost: %+v", stats)
	}
}

func TestUserStatsEmptyForUnknownUser(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	if stats := c.UserStats("ghost@example.com"); stats != (traffic{}) {
		t.Fatalf("unknown user has stats %+v", stats)
	}
}

func TestCloseStopsTheClientAndItsGoroutines(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	f.close()
	f.waitFor(t, func() bool { return !c.Connected() }, "drop")

	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return while the client was reconnecting")
	}
	if !c.Closed() {
		t.Fatal("client is not closed")
	}
	// After Close nothing reconnects.
	time.Sleep(50 * time.Millisecond)
	if c.Connected() {
		t.Fatal("reconnected after Close")
	}
	// Close is idempotent.
	c.Close()
}

// hasCommand reports whether the server received a command that starts with
// want: client-auth is sent as a multi-line block and client-deny carries a
// quoted reason after the cid and kid.
func hasCommand(log []string, want string) bool {
	for _, cmd := range log {
		if cmd == want || strings.HasPrefix(cmd, want+" ") || strings.HasPrefix(cmd, want+"\n") {
			return true
		}
	}
	return false
}

func TestAuthStoreReplaceAndDelete(t *testing.T) {
	store := newAuthStoreForTest()
	if _, _, ok := store.authenticate("alice", "pw-a"); !ok {
		t.Fatal("alice rejected")
	}
	store.Delete("alice")
	if _, _, ok := store.authenticate("alice", "pw-a"); ok {
		t.Fatal("alice accepted after Delete")
	}
	store.Replace(map[string]credential{"carol": {password: "pw-c", email: "carol@example.com"}})
	if _, _, ok := store.authenticate("bob", "pw-b"); ok {
		t.Fatal("bob survived Replace")
	}
	if _, _, ok := store.authenticate("carol", "pw-c"); !ok {
		t.Fatal("carol rejected after Replace")
	}
	if len(store.Emails()) != 1 {
		t.Fatalf("emails = %v", store.Emails())
	}
}

func TestAuthStoreAuthenticateReturnsLimit(t *testing.T) {
	store := newAuthStore()
	store.Replace(map[string]credential{"d": {password: "p", email: "d@x", maxConcurrent: 3}})
	_, limit, ok := store.authenticate("d", "p")
	if !ok || limit != 3 {
		t.Fatalf("limit = %d ok=%v, want 3 true", limit, ok)
	}
}

// A real OpenVPN creates its management socket some time after the process
// starts, so the first dials find nothing. That must not fail Connect: it
// keeps trying until the socket appears, within ctx.
func TestConnectWaitsForASocketThatAppearsLate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "late.sock")
	// Nothing listens yet.
	c := newManagementClient("late", path, "pw", nil, managementBackoff{initial: 5 * time.Millisecond, max: 20 * time.Millisecond})
	t.Cleanup(c.Close)

	connected := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { connected <- c.Connect(ctx) }()

	// Still nothing after several retry intervals.
	time.Sleep(60 * time.Millisecond)
	select {
	case err := <-connected:
		t.Fatalf("Connect returned %v while the socket did not exist yet", err)
	default:
	}

	// The socket appears, as it does when the process finishes starting.
	f := &fakeManagement{t: t, path: path, password: "pw"}
	f.start(t)
	t.Cleanup(f.close)

	select {
	case err := <-connected:
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Connect did not return once the socket appeared")
	}
	if !c.Connected() {
		t.Fatal("not connected after the socket appeared")
	}
}

// When the socket never appears, Connect ends with ctx's error rather than
// hanging, and the client still reports closed once Close is called.
func TestConnectEndsWithTheContextWhenTheSocketNeverAppears(t *testing.T) {
	c := newManagementClient("never", filepath.Join(t.TempDir(), "nope.sock"), "pw", nil, managementBackoff{5 * time.Millisecond, 20 * time.Millisecond})
	t.Cleanup(c.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	begin := time.Now()
	err := c.Connect(ctx)
	if err == nil {
		t.Fatal("Connect succeeded with no socket")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Connect error = %v, want the context's deadline", err)
	}
	if elapsed := time.Since(begin); elapsed < 100*time.Millisecond {
		t.Fatalf("Connect gave up after %s, before the context ended", elapsed)
	}
	if c.Connected() {
		t.Fatal("reports connected with no socket")
	}
	if c.dialAttempts() < 2 {
		t.Fatalf("%d dial attempts; Connect did not keep retrying until the context ended", c.dialAttempts())
	}
}
