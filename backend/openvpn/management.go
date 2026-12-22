package openvpn

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// traffic is a byte count per direction, from the node's point of view:
// uplink is what the server sent to the client, downlink what it received.
type traffic struct {
	Uplink   uint64
	Downlink uint64
}

// managementBackoff is the reconnect schedule. It starts at initial, doubles
// up to max, and never gives up: the loop runs until Close.
type managementBackoff struct {
	initial time.Duration
	max     time.Duration
}

// authenticateFunc validates a username/password pair presented by a
// connecting client and returns the panel user and its session limit.
type authenticateFunc func(username, password string) (email string, maxConcurrent uint32, ok bool)

const (
	defaultManagementBackoffInitial = 150 * time.Millisecond
	defaultManagementBackoffMax     = 5 * time.Second
	// managementHandshakeTimeout bounds the password exchange and the
	// subscriptions, so a socket that accepts but never answers cannot wedge
	// the reconnect loop. It is lifted once the connection is in use.
	managementHandshakeTimeout = 10 * time.Second
	// managementCommandTimeout bounds one command's wait for its reply.
	managementCommandTimeout = 10 * time.Second
	// bytecountInterval is how often OpenVPN reports per-client byte counts.
	bytecountInterval = 5
	// maxManagementLine caps one line read from the socket.
	maxManagementLine = 256 * 1024
)

var (
	errManagementClosed = errors.New("openvpn management client is closed")
	errNotConnected     = errors.New("openvpn management interface is not connected")
	errCommandInFlight  = errors.New("openvpn: another management command is in flight")
	errConnectionLost   = errors.New("openvpn: management connection lost before a reply")
)

// refusedError is a management command OpenVPN refused (an ERROR: reply).
type refusedError struct{ reply string }

func (e *refusedError) Error() string { return e.reply }

// command is one request handed to the connection goroutine, which resolves
// result with the command's reply lines or its error. disconnectRevoked is
// a request of a different kind: the goroutine ends every session whose
// username authorized no longer accepts, using the session state only it
// holds, and resolves when the kills are written.
type command struct {
	text              string
	lines             []string // reply lines received so far
	disconnectRevoked func(username string) bool
	result            chan commandResult
}

type commandResult struct {
	lines []string
	err   error
}

// session is one client connection as the management interface sees it.
// counted is the session's latest cumulative counters; settled is the part
// of them already folded into the user's total. OpenVPN's counters keep
// running across a management reconnect, so a parked session resumes from
// its counted values and only the growth after that point is billed.
type session struct {
	username string
	email    string
	counted  traffic
	settled  traffic
} // clientEvent accumulates one CLIENT notification and its ENV block.
type clientEvent struct {
	kind string
	cid  string
	kid  string
	env  map[string]string
}

// managementClient speaks OpenVPN's management interface over a unix socket.
//
// One goroutine, run, owns the socket for its whole life: it dials, sends the
// password, subscribes, and processes every line it reads and every command
// callers hand it, in order, in a single thread. So a reply can never be
// attributed to another command, and the authentication replies run writes
// while handling a notification never block on themselves. The protocol
// state below (pending, event, sessions) is touched by run only; mu guards
// just the snapshots other goroutines read.
//
// When the connection drops, run reconnects with backoff forever. Connected
// reports whether a connection is up, which the backend reports as health.
type managementClient struct {
	tag        string
	socketPath string
	password   string
	auth       authenticateFunc
	backoff    managementBackoff

	// sessionsOf counts a user's sessions across every instance, so the
	// limit is per user. Nil means this client's sessions only.
	sessionsOf func(email string) int

	// authorized reports whether a username may connect right now. On every
	// (re)connection the sessions whose user it no longer accepts are cut.
	authorized func(username string) bool

	stop chan struct{}
	done chan struct{}
	once sync.Once // makes Close idempotent

	// Protocol state, owned by run alone (no lock): the command awaiting
	// its reply, the notification being assembled, and the sessions.
	pending    *command
	event      *clientEvent
	identified map[string]*session // passed authentication, by cid
	online     map[string]*session // among them, reached ESTABLISHED
	// parked holds the sessions a dropped management connection left behind.
	// OpenVPN keeps them running and does not replay their CONNECT on the
	// next connection, so they are remembered here: a byte count, a
	// disconnect or a removal of their user still reaches them.
	parked map[string]*session // by cid

	mu sync.Mutex
	// conn, commands and gone describe the current connection and are set
	// together while one is up. run serves commands; gone is closed when
	// run stops serving it, so a request waiting to hand over a command
	// gives up at once rather than waiting for a goroutine that has moved on.
	conn      net.Conn
	commands  chan *command
	gone      chan struct{}
	connected bool
	totals    map[string]traffic // traffic of finished sessions, per email
	// lastSeenIPs is when a real address was last seen, per email.
	lastSeenIPs map[string]map[string]int64
	dials       int
}

func newManagementClient(tag, socketPath, password string, auth authenticateFunc, backoff managementBackoff) *managementClient {
	if backoff.initial <= 0 {
		backoff.initial = defaultManagementBackoffInitial
	}
	if backoff.max < backoff.initial {
		backoff.max = backoff.initial
	}
	return &managementClient{
		tag:         tag,
		socketPath:  socketPath,
		password:    password,
		auth:        auth,
		backoff:     backoff,
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		identified:  make(map[string]*session),
		online:      make(map[string]*session),
		parked:      make(map[string]*session),
		totals:      make(map[string]traffic),
		lastSeenIPs: make(map[string]map[string]int64),
	}
}

// Connect starts the client and returns once the management interface is
// attached, or when ctx ends. A socket that is not there yet is not a
// failure: OpenVPN creates it some time after the process starts, so the
// first attempts are retried like any other. Either way the client then
// keeps the connection up on its own, until Close.
func (m *managementClient) Connect(ctx context.Context) error {
	ready := make(chan error, 1)
	go m.run(ready)

	select {
	case err := <-ready:
		return err
	case <-ctx.Done():
		return fmt.Errorf("openvpn[%s]: management interface not ready: %w", m.tag, ctx.Err())
	case <-m.stop:
		return errManagementClosed
	}
}

// run owns the connection until Close. It reports on ready once, when the
// interface is first attached (nil) or when the client is closed before
// that (an error), then reconnects for as long as it takes.
func (m *managementClient) run(ready chan<- error) {
	defer close(m.done)
	backoff := m.backoff.initial
	reported := false
	defer func() {
		if !reported {
			ready <- errManagementClosed
		}
	}()

	for {
		conn, lines, err := m.open()
		if err != nil {
			// A fresh process has no socket yet, and a dropped one is
			// retried the same way: both are only logged.
			log.Printf("openvpn[%s]: management interface not reachable, retrying in %s: %v", m.tag, backoff, err)
			if !m.sleep(backoff) {
				return
			}
			backoff = min(backoff*2, m.backoff.max)
			continue
		}

		backoff = m.backoff.initial
		m.locked(func() { m.connected = true })
		if !reported {
			ready <- nil
			reported = true
		} else {
			log.Printf("openvpn[%s]: management interface reconnected", m.tag)
		}

		m.serve(conn, lines)

		// The sessions this connection knew went with it: OpenVPN does not
		// replay them on a new one. They are parked so their user's removal,
		// their byte counts and their disconnect still reach them.
		m.forgetConnection()
		if !m.sleep(backoff) {
			return
		}
	}
}

// open dials, authenticates with the password and subscribes. It returns the
// connection and the channel its lines arrive on; the reader goroutine ends
// when the connection does, closing lines.
func (m *managementClient) open() (net.Conn, <-chan string, error) {
	m.mu.Lock()
	m.dials++
	m.mu.Unlock()

	conn, err := net.Dial("unix", m.socketPath)
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s: %w", m.socketPath, err)
	}
	fail := func(format string, args ...any) (net.Conn, <-chan string, error) {
		conn.Close()
		return nil, nil, fmt.Errorf(format, args...)
	}
	// The deadline covers the whole handshake only; see the end of this function.
	if err := conn.SetDeadline(time.Now().Add(managementHandshakeTimeout)); err != nil {
		return fail("set deadline: %w", err)
	}
	reader := bufio.NewReaderSize(conn, maxManagementLine)

	if err := m.awaitPasswordPrompt(reader); err != nil {
		return fail("%w", err)
	}
	// OpenVPN greets a connecting client with ENTER PASSWORD: and takes the
	// password as the next line. Three wrong passwords close the connection.
	if _, err := fmt.Fprintln(conn, m.password); err != nil {
		return fail("send password: %w", err)
	}
	reply, err := reader.ReadString('\n')
	if err != nil {
		return fail("read password reply: %w", err)
	}
	if reply = strings.TrimRight(reply, "\r\n"); !strings.HasPrefix(reply, "SUCCESS:") {
		// The reply is OpenVPN's text and never carries the password.
		return fail("management password rejected: %s", reply)
	}

	// Each subscription is acknowledged with a SUCCESS line. They are read
	// here, before any command can be pending: left on the socket, the next
	// command would take one of them as its own reply.
	for _, subscription := range []string{fmt.Sprintf("bytecount %d", bytecountInterval), "state on"} {
		if _, err := fmt.Fprintln(conn, subscription); err != nil {
			return fail("send %q: %w", strings.Fields(subscription)[0], err)
		}
		if err := m.awaitAcknowledgement(reader); err != nil {
			return fail("subscribe %q: %w", strings.Fields(subscription)[0], err)
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fail("clear deadline: %w", err)
	}

	// A reader goroutine is needed because run must be free to write replies
	// and commands while a read is pending. It owns reading; run owns writing.
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				lines <- strings.TrimRight(line, "\r\n")
			}
			if err != nil {
				return
			}
		}
	}()
	return conn, lines, nil
}

// awaitPasswordPrompt reads until OpenVPN's ENTER PASSWORD: greeting. The
// greeting carries no line break (OpenVPN writes it without one), so it is
// recognised by its prefix rather than read as a line. Real-time lines such
// as the welcome banner, which do end in a newline, may come first.
func (m *managementClient) awaitPasswordPrompt(reader *bufio.Reader) error {
	var got []byte
	prompt := []byte("ENTER PASSWORD:")
	buf := make([]byte, 256)
	for len(got) < maxManagementLine {
		n, err := reader.Read(buf)
		got = append(got, buf[:n]...)
		if bytes.HasPrefix(got, prompt) {
			return nil
		}
		// Anything else is a whole line, such as the welcome banner or the
		// reply to an earlier command: consume it and keep waiting.
		if idx := bytes.IndexByte(got, '\n'); idx >= 0 {
			line := strings.TrimSpace(string(got[:idx]))
			if !strings.HasPrefix(line, ">") && line != "" {
				return fmt.Errorf("management interface did not ask for a password: %s", line)
			}
			got = got[idx+1:]
		}
		if err != nil {
			return fmt.Errorf("waiting for the password prompt: %w", err)
		}
	}
	return errors.New("management interface sent no password prompt")
}

// awaitAcknowledgement reads lines until a SUCCESS or ERROR reply to the
// command just sent, skipping real-time notifications. A refused command is
// an error; the reply text is OpenVPN's.
func (m *managementClient) awaitAcknowledgement(reader *bufio.Reader) error {
	for range 32 {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, ">"), line == "":
			continue
		case strings.HasPrefix(line, "ERROR:"):
			return fmt.Errorf("management interface refused a command: %s", line)
		case strings.HasPrefix(line, "SUCCESS:"):
			return nil
		default:
			return fmt.Errorf("unexpected management reply %q", line)
		}
	}
	return errors.New("management interface sent no acknowledgement")
}

// serve processes lines and commands until the connection fails or the
// client is closed. Only run calls it, so it touches protocol state freely.
func (m *managementClient) serve(conn net.Conn, lines <-chan string) {
	defer conn.Close()
	commands := make(chan *command)
	gone := make(chan struct{})
	m.locked(func() {
		m.conn = conn
		m.commands = commands
		m.gone = gone
	})
	defer func() {
		m.locked(func() {
			m.commands = nil
			m.gone = nil
			m.conn = nil
		})
		// Anything still waiting to hand a command to this connection stops
		// waiting now.
		close(gone)
	}()

	// A user removed while the interface was down, or whose kill was lost with
	// the dropped connection, is cut now that its session is reachable again.
	m.mu.Lock()
	authorized := m.authorized
	m.mu.Unlock()
	if authorized != nil {
		m.killUnauthorized(conn, authorized)
	}

	for {
		select {
		case <-m.stop:
			return
		case cmd := <-commands:
			if cmd.disconnectRevoked != nil {
				m.killUnauthorized(conn, cmd.disconnectRevoked)
				cmd.result <- commandResult{}
				continue
			}
			m.writeCommand(conn, cmd)
		case line, ok := <-lines:
			if !ok {
				return
			}
			m.handleLine(conn, line)
		}
	}
}

func (m *managementClient) writeCommand(conn net.Conn, cmd *command) {
	if m.pending != nil {
		cmd.result <- commandResult{err: errCommandInFlight}
		return
	}
	m.pending = cmd
	if _, err := fmt.Fprintln(conn, cmd.text); err != nil {
		m.pending = nil
		cmd.result <- commandResult{err: fmt.Errorf("send %q: %w", firstLine(cmd.text), err)}
	}
}

// killUnauthorized ends every session, live or parked, whose username
// authorized no longer accepts. Only run calls it. A kill that OpenVPN
// refuses (the session already ended) is not an error. The authentication
// path reads the live store anyway, so a session a kill misses is refused
// at its next renegotiation.
func (m *managementClient) killUnauthorized(conn net.Conn, authorized func(username string) bool) {
	if authorized == nil {
		return
	}
	type victim struct{ cid, username string }
	var victims []victim
	m.locked(func() {
		for cid, s := range m.identified {
			if !authorized(s.username) {
				victims = append(victims, victim{cid, s.username})
			}
		}
		// A parked session is dropped here: nothing will report its end,
		// and a later byte count for its id, refused above, belongs to a
		// new session if OpenVPN reused the id.
		for cid, s := range m.parked {
			if !authorized(s.username) {
				victims = append(victims, victim{cid, s.username})
				delete(m.parked, cid)
			}
		}
	})
	for _, v := range victims {
		log.Printf("openvpn[%s]: disconnecting cid=%s: user %q was removed", m.tag, v.cid, v.username)
		fmt.Fprintf(conn, "client-kill %s\n", v.cid)
	}
}

// KillUnauthorized hands such a request to the connection goroutine and
// waits for the kills to be written, or ctx.
func (m *managementClient) KillUnauthorized(ctx context.Context, authorized func(username string) bool) error {
	_, err := m.request(ctx, "", authorized)
	return err
}

func firstLine(s string) string { return strings.SplitN(s, "\n", 2)[0] }

// handleLine dispatches one line read from the socket.
func (m *managementClient) handleLine(conn net.Conn, line string) {
	switch {
	case strings.HasPrefix(line, ">CLIENT:"):
		m.handleClientNotification(conn, line)
	case strings.HasPrefix(line, ">BYTECOUNT_CLI:"):
		m.handleByteCount(line)
	case isAuthAcknowledgement(line):
		// client-auth and client-deny answer notifications, not commands, so
		// their acknowledgements belong to no pending command.
	case strings.HasPrefix(line, ">"):
		// >INFO:, >STATE:, >LOG: and the like need no action.
	default:
		m.handleCommandReply(line)
	}
}

func isAuthAcknowledgement(line string) bool {
	if !strings.HasPrefix(line, "SUCCESS:") && !strings.HasPrefix(line, "ERROR:") {
		return false
	}
	lower := strings.ToLower(line)
	return strings.Contains(lower, "client-auth") || strings.Contains(lower, "client-deny")
}

func (m *managementClient) handleClientNotification(conn net.Conn, line string) {
	verb, payload, _ := strings.Cut(strings.TrimPrefix(line, ">CLIENT:"), ",")
	switch verb {
	case "CONNECT", "REAUTH", "ESTABLISHED", "DISCONNECT":
		cid, kid, _ := strings.Cut(payload, ",")
		m.event = &clientEvent{kind: verb, cid: cid, kid: kid, env: map[string]string{}}
	case "ENV":
		ev := m.event
		if ev == nil {
			return
		}
		if payload == "END" {
			m.event = nil
			m.dispatchClientEvent(conn, ev)
			return
		}
		if key, value, ok := strings.Cut(payload, "="); ok {
			ev.env[key] = value
		}
	}
}

func (m *managementClient) dispatchClientEvent(conn net.Conn, ev *clientEvent) {
	switch ev.kind {
	case "CONNECT", "REAUTH":
		m.authenticateClient(conn, ev)
	case "ESTABLISHED":
		m.clientEstablished(ev)
	case "DISCONNECT":
		m.clientDisconnected(ev)
	}
}

// authenticateClient answers a CONNECT or REAUTH notification. Both are
// checked against the live credential store, so a user removed mid-session
// is refused at its next renegotiation even if its session was never killed.
func (m *managementClient) authenticateClient(conn net.Conn, ev *clientEvent) {
	username := ev.env["username"]
	email, limit, allowed := "", uint32(0), false
	if m.auth != nil {
		email, limit, allowed = m.auth(username, ev.env["password"])
	}
	// The session limit applies to a new connection only: a renegotiation
	// adds no session, and its own is already counted.
	if allowed && ev.kind == "CONNECT" && limit > 0 && m.OnlineUserCount(email) >= int(limit) {
		log.Printf("openvpn[%s]: refusing cid=%s: user %q is at its limit of %d concurrent connections", m.tag, ev.cid, username, limit)
		allowed = false
	}

	if !allowed {
		// The reason is logged without the password; the client is told a
		// generic sentence so it learns nothing about which part failed.
		log.Printf("openvpn[%s]: refusing cid=%s: authentication failed", m.tag, ev.cid)
		fmt.Fprintf(conn, "client-deny %s %s %q\n", ev.cid, ev.kid, "authentication failed")
		return
	}

	m.locked(func() {
		// A renegotiation of a parked session continues it. A fresh
		// connection on a client id a parked session held is a new session:
		// OpenVPN reused the id once the old one ended.
		if s, parked := m.parked[ev.cid]; parked && ev.kind == "REAUTH" {
			delete(m.parked, ev.cid)
			m.identified[ev.cid] = s
			return
		}
		if s, parked := m.parked[ev.cid]; parked {
			m.finish(s)
			delete(m.parked, ev.cid)
		}
		m.identified[ev.cid] = &session{username: username, email: email}
	})
	fmt.Fprintf(conn, "client-auth %s %s\nEND\n", ev.cid, ev.kid)
}

// clientEstablished records the session as online and its real address.
func (m *managementClient) clientEstablished(ev *clientEvent) {
	m.locked(func() {
		s, known := m.identified[ev.cid]
		if !known {
			return
		}
		m.online[ev.cid] = s
		if ip := clientRealIP(ev.env); ip != "" {
			if m.lastSeenIPs[s.email] == nil {
				m.lastSeenIPs[s.email] = make(map[string]int64)
			}
			m.lastSeenIPs[s.email][ip] = time.Now().Unix()
		}
	})
}

// clientDisconnected folds the session's final counters, which OpenVPN
// reports in the DISCONNECT environment, into the user's total. The session
// may be one a management reconnect parked.
func (m *managementClient) clientDisconnected(ev *clientEvent) {
	m.locked(func() {
		s, known := m.identified[ev.cid]
		if !known {
			if s, known = m.parked[ev.cid]; !known {
				return
			}
			delete(m.parked, ev.cid)
		} else {
			delete(m.identified, ev.cid)
			delete(m.online, ev.cid)
		}
		m.advance(s, traffic{Uplink: parseUint(ev.env["bytes_sent"]), Downlink: parseUint(ev.env["bytes_received"])})
		m.finish(s)
	})
}

// advance moves a session's counters forward to current.
func (m *managementClient) advance(s *session, current traffic) {
	s.counted = traffic{
		Uplink:   max(s.counted.Uplink, current.Uplink),
		Downlink: max(s.counted.Downlink, current.Downlink),
	}
}

// finish folds the part of a session's counters not yet in its user's
// total. Called with mu held.
func (m *managementClient) finish(s *session) {
	t := m.totals[s.email]
	t.Uplink += s.counted.Uplink - s.settled.Uplink
	t.Downlink += s.counted.Downlink - s.settled.Downlink
	m.totals[s.email] = t
	s.settled = s.counted
}

func clientRealIP(env map[string]string) string {
	if ip := strings.TrimSpace(env["trusted_ip6"]); ip != "" {
		return ip
	}
	return strings.TrimSpace(env["trusted_ip"])
}

func parseUint(s string) uint64 {
	v, _ := strconv.ParseUint(s, 10, 64)
	return v
}

// handleByteCount processes ">BYTECOUNT_CLI:CID,BYTES_IN,BYTES_OUT", a
// session's cumulative totals. BYTES_IN is what the server received from the
// client; BYTES_OUT what it sent.
func (m *managementClient) handleByteCount(line string) {
	fields := strings.Split(strings.TrimPrefix(line, ">BYTECOUNT_CLI:"), ",")
	if len(fields) != 3 {
		return
	}
	in, errIn := strconv.ParseUint(fields[1], 10, 64)
	out, errOut := strconv.ParseUint(fields[2], 10, 64)
	if errIn != nil || errOut != nil {
		return
	}
	m.locked(func() {
		if s, known := m.identified[fields[0]]; known {
			m.advance(s, traffic{Uplink: out, Downlink: in})
		} else if s, parked := m.parked[fields[0]]; parked {
			m.advance(s, traffic{Uplink: out, Downlink: in})
		}
	})
}

// handleCommandReply collects the lines of the pending command's reply and
// resolves it at its terminator: END, SUCCESS: or ERROR:.
func (m *managementClient) handleCommandReply(line string) {
	cmd := m.pending
	if cmd == nil {
		return
	}
	terminated := strings.HasPrefix(line, "SUCCESS:") || strings.HasPrefix(line, "ERROR:") || line == "END"
	if !terminated {
		cmd.lines = append(cmd.lines, line)
		return
	}
	m.pending = nil
	var err error
	if strings.HasPrefix(line, "ERROR:") {
		err = &refusedError{reply: line}
	}
	cmd.result <- commandResult{lines: cmd.lines, err: err}
}

// forgetConnection drops the connection and the sessions it knew, folding
// their last counters into the users' totals. Called by run only.
func (m *managementClient) forgetConnection() {
	m.locked(func() {
		if m.conn != nil {
			m.conn.Close()
			m.conn = nil
		}
		m.commands = nil
		m.gone = nil
		m.connected = false
		// What these sessions counted so far is folded in; from here their
		// byte counts continue from the same cumulative values, so the next
		// sample after the reconnect is the growth over this point.
		for cid, s := range m.identified {
			m.finish(s)
			m.parked[cid] = s
		}
		m.identified = make(map[string]*session)
		m.online = make(map[string]*session)
	})
	if cmd := m.pending; cmd != nil {
		m.pending = nil
		cmd.result <- commandResult{err: errConnectionLost}
	}
	m.event = nil
}

// locked runs f with mu held: the short, never-blocking critical sections
// through which run publishes session state and callers read it.
func (m *managementClient) locked(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

func (m *managementClient) sleep(d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-m.stop:
		return false
	}
}

// Connected reports whether the management interface is attached now. While
// it is not, authentication, kills and counters do not work, so the backend
// reports unhealthy until it is back.
func (m *managementClient) Connected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connected
}

// Closed reports whether Close was called.
func (m *managementClient) Closed() bool {
	select {
	case <-m.stop:
		return true
	default:
		return false
	}
}

func (m *managementClient) dialAttempts() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dials
}

// Close stops the client for good: no further reconnection, and its
// goroutine ends. It blocks until that goroutine has exited.
func (m *managementClient) Close() {
	m.once.Do(func() { close(m.stop) })
	<-m.done
}

// KillContext disconnects the session with the given cid, waiting for
// OpenVPN's reply or ctx.
func (m *managementClient) KillContext(ctx context.Context, cid string) error {
	_, err := m.request(ctx, fmt.Sprintf("client-kill %s", cid), nil)
	return err
}

func (m *managementClient) Kill(cid string) error {
	ctx, cancel := context.WithTimeout(context.Background(), managementCommandTimeout)
	defer cancel()
	return m.KillContext(ctx, cid)
}

// request hands a command to run and waits for its reply. One command is in
// flight at a time.
func (m *managementClient) request(ctx context.Context, text string, authorized func(string) bool) ([]string, error) {
	// The command channel is captured under the lock so a request never
	// goes to a connection that is being replaced.
	m.mu.Lock()
	commands, gone := m.commands, m.gone
	m.mu.Unlock()
	if commands == nil {
		return nil, errNotConnected
	}

	cmd := &command{text: text, disconnectRevoked: authorized, result: make(chan commandResult, 1)}
	select {
	case commands <- cmd:
	case <-gone:
		return nil, errNotConnected
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.stop:
		return nil, errManagementClosed
	}
	select {
	case res := <-cmd.result:
		return res.lines, res.err
	case <-gone:
		return nil, errConnectionLost
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.stop:
		return nil, errManagementClosed
	}
}

// localOnline is this client's established session count for a user.
func (m *managementClient) localOnline(email string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onlineCountLocked(email)
}

func (m *managementClient) onlineCountLocked(email string) int {
	n := 0
	for _, s := range m.online {
		if s.email == email {
			n++
		}
	}
	return n
}

// SetSessionCounter makes the limit count the user's sessions on every
// instance of the backend, not only this one.
func (m *managementClient) SetSessionCounter(f func(email string) int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionsOf = f
}

// SetAuthorizer tells the client how to tell a username it may still serve,
// so a reconnection can cut the sessions of a user removed meanwhile.
func (m *managementClient) SetAuthorizer(f func(username string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authorized = f
}

// OnlineUserCount is how many sessions the user holds.
func (m *managementClient) OnlineUserCount(email string) int {
	m.mu.Lock()
	f := m.sessionsOf
	m.mu.Unlock()
	if f != nil {
		return f(email)
	}
	return m.localOnline(email)
}

// UserStats is the traffic accounted for a panel user: its finished sessions
// plus what its open sessions reported so far.
func (m *managementClient) UserStats(email string) traffic {
	return m.AllUserStats()[email]
}

// AllUserStats is the traffic accounted for every user this client saw: its
// finished sessions plus what its live and parked sessions reported since
// they were last folded in.
func (m *managementClient) AllUserStats() map[string]traffic {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]traffic, len(m.totals))
	for email, t := range m.totals {
		out[email] = t
	}
	addUnsettled := func(s *session) {
		t := out[s.email]
		t.Uplink += s.counted.Uplink - s.settled.Uplink
		t.Downlink += s.counted.Downlink - s.settled.Downlink
		out[s.email] = t
	}
	for _, s := range m.identified {
		addUnsettled(s)
	}
	for _, s := range m.parked {
		addUnsettled(s)
	}
	return out
}

// OnlineIPs is when each of the user's real addresses was last seen.
func (m *managementClient) OnlineIPs(email string) map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	src := m.lastSeenIPs[email]
	out := make(map[string]int64, len(src))
	for ip, ts := range src {
		out[ip] = ts
	}
	return out
}
