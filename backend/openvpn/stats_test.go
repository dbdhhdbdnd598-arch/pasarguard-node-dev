package openvpn

import (
	"context"
	"maps"
	"testing"

	"github.com/pasarguard/node/common"
)

// wiredStats returns a pkg/stats tracker fed from one management client the
// way the backend wires them, without an OpenVPN process.
func wiredStats(t *testing.T, f *fakeManagement) (*statsSampler, *managementClient) {
	t.Helper()
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	return newStatsSampler(), c
}

// The panel polls a node with two jobs that both reset what they read: the
// users' traffic every 10 s and the node's total every 30 s. The node total
// must come from its own counters, so neither read takes the other's bytes.
func TestNodeTotalAndUserTrafficDoNotDrainEachOther(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 100, 200)
	onlineSession(t, f, c, "2", "bob", "pw-b", 300, 400)
	// The node total is one row per direction, named after the instance. Like
	// every interface counter, the first read only sets its baseline.
	sampler.sample(c)
	assertTraffic(t, sampler.nodesStats(true), map[string]traffic{})

	// alice and bob move 50/60 and 70/80 more.
	f.push(">BYTECOUNT_CLI:1,150,260")
	f.push(">BYTECOUNT_CLI:2,370,480")
	f.waitFor(t, func() bool {
		return c.UserStats(emailOf("alice")).Downlink == 150 && c.UserStats(emailOf("bob")).Downlink == 370
	}, "byte counts")
	sampler.sample(c)
	node := sampler.nodesStats(true)
	got := statTraffic(t, node)
	if len(got) != 1 {
		t.Fatalf("node total = %d rows (%v), want one", len(got), got)
	}
	for _, s := range node.GetStats() {
		if s.GetName() != c.tag || s.GetLink() != c.tag {
			t.Errorf("node total row is %+v, want name and link %q", s, c.tag)
		}
	}
	if got[c.tag] != (traffic{Uplink: 140, Downlink: 120}) {
		t.Errorf("node total = %v, want {140 120}", got[c.tag])
	}

	// The users' read still sees every byte: the node read took none of them.
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 260, Downlink: 150},
		emailOf("bob"):   {Uplink: 480, Downlink: 370},
	})

	// And a users' read takes nothing from the next node read either.
	f.push(">BYTECOUNT_CLI:1,160,270")
	f.waitFor(t, func() bool { return c.UserStats(emailOf("alice")).Downlink == 160 }, "alice's byte count")
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 10, Downlink: 10},
	})
	sampler.sample(c)
	got = statTraffic(t, sampler.nodesStats(true))
	if got[c.tag] != (traffic{Uplink: 10, Downlink: 10}) {
		t.Errorf("second node total = %v, want {10 10}", got[c.tag])
	}
	assertTraffic(t, sampler.nodesStats(true), map[string]traffic{})
}

// TestThePanelSeesUplinkAsWhatTheUserSent pins the direction on the wire to the panel. OpenVPN reports
// ">BYTECOUNT_CLI:cid,BYTES_IN,BYTES_OUT": BYTES_IN is what the server received from the client. The panel
// shows that as the user's uplink and BYTES_OUT as the downlink, which is also how the shared tracker
// reads every backend (an interface's rx is the uplink).
func TestThePanelSeesUplinkAsWhatTheUserSent(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	f.push(connectEvent("1", "alice", "pw-a")...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 1 0") }, "connect 1")
	f.push(establishedEvent("1")...)
	f.push(">BYTECOUNT_CLI:1,1000,7") // the user sent 1000 bytes and received 7
	f.waitFor(t, func() bool { return c.UserStats(emailOf("alice")).Downlink == 1000 }, "bytecount")
	sampler.sample(c)

	reported := map[string]int64{}
	for _, s := range sampler.usersStats(context.Background(), true).GetStats() {
		reported[s.GetType()] += s.GetValue()
	}
	if reported["uplink"] != 1000 || reported["downlink"] != 7 {
		t.Fatalf("a user who sent 1000 and received 7 is reported as uplink=%d downlink=%d", reported["uplink"], reported["downlink"])
	}
}

// statTraffic reads a report the way this package names traffic (Uplink is what the server sent), so
// the expectations below can keep comparing against the counters the tests feed in. The report itself
// is the user's: its uplink is what the user sent, which is the server's Downlink here. That the two
// line up is what TestThePanelSeesUplinkAsWhatTheUserSent checks.
func statTraffic(t *testing.T, resp *common.StatResponse) map[string]traffic {
	t.Helper()
	got := make(map[string]traffic)
	for _, s := range resp.GetStats() {
		v := got[s.GetName()]
		switch s.GetType() {
		case "uplink":
			v.Downlink += uint64(s.GetValue())
		case "downlink":
			v.Uplink += uint64(s.GetValue())
		default:
			t.Errorf("unexpected stat type %q", s.GetType())
		}
		got[s.GetName()] = v
	}
	return got
}

// assertTraffic checks that resp reports exactly want, every stat with the
// panel's shape.
func assertTraffic(t *testing.T, resp *common.StatResponse, want map[string]traffic) {
	t.Helper()
	got := statTraffic(t, resp)
	if !maps.Equal(got, want) {
		t.Fatalf("stats = %v, want %v", got, want)
	}
	for _, s := range resp.GetStats() {
		if s.GetLink() != statsLink || s.GetValue() <= 0 {
			t.Errorf("stat %+v: want link %q and a positive value", s, statsLink)
		}
	}
}

// onlineSession drives a client through authentication to an established
// session whose counters stand at down/up, and waits for the node to have
// recorded exactly that growth on top of what it already held for the user.
func onlineSession(t *testing.T, f *fakeManagement, c *managementClient, cid, username, password string, down, up uint64) {
	t.Helper()
	before := c.UserStats(emailOf(username))
	f.push(connectEvent(cid, username, password)...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth "+cid+" 0") }, "connect "+cid)
	f.push(establishedEvent(cid)...)
	f.push(">BYTECOUNT_CLI:" + cid + "," + utoa(down) + "," + utoa(up))
	f.waitFor(t, func() bool {
		s := c.UserStats(emailOf(username))
		return s.Downlink >= before.Downlink+down && s.Uplink >= before.Uplink+up
	}, "bytecount "+cid)
}

func emailOf(username string) string { return username + "@example.com" }

func utoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func TestRemovedUserTrafficIsBilled(t *testing.T) {
	// Traffic the node counted for a user it no longer holds must still be
	// reported: the panel bills it, and removing the user must not erase it.
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 100, 200)

	// The user leaves the panel: its session ends with the final counters
	// and nothing authenticates it again.
	// The final counters of the session: 250 sent to the user, 130 received.
	f.push(disconnectEvent("1", 250, 130)...)
	f.waitFor(t, func() bool { return c.OnlineUserCount(emailOf("alice")) == 0 }, "disconnect")

	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 250, Downlink: 130},
	})
	// Reported once.
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{})
}

func TestRemovedUserTrafficIsBilledWhileItsSessionIsStillOpen(t *testing.T) {
	// The harder case: the panel drops the user while its session is still
	// established, so its counters are live and unreported.
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 40, 60)

	// The panel removes alice. The node kills the session; until OpenVPN
	// confirms it, the traffic already counted must still come out.
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 60, Downlink: 40},
	})
}

func TestUsageIsSampledOncePerCounter(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 100, 100)

	// Sampling the same counters twice must not double the traffic.
	sampler.sample(c)
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 100, Downlink: 100},
	})

	f.push(">BYTECOUNT_CLI:1,150,160")
	f.waitFor(t, func() bool { return c.UserStats(emailOf("alice")).Downlink == 150 }, "bytecount 2")
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 60, Downlink: 50},
	})
}

func TestUsageSurvivesAManagementReconnect(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 100, 100)
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 100, Downlink: 100},
	})

	// The connection drops and comes back; the user's total is unchanged
	// and nothing is reported a second time.
	dials := c.dialAttempts()
	f.dropAll()
	f.waitFor(t, func() bool { return c.dialAttempts() > dials && c.Connected() }, "reconnect")
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{})
}

func TestUsageSurvivesAnOpenVPNRestart(t *testing.T) {
	// A restarted OpenVPN forgets every session, and a user may reconnect
	// with its counters starting over inside OpenVPN. The node keeps each
	// user's accounted total across the restart, so the shared tracker sees
	// one monotonic counter and reports every byte exactly once.
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 100, 100)
	sampler.sample(c)
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 100, Downlink: 100},
	})

	dials := c.dialAttempts()
	f.restart()
	f.waitFor(t, func() bool { return c.dialAttempts() > dials && c.Connected() }, "restart")
	// The user reconnects after the restart and moves 30/40 more.
	onlineSession(t, f, c, "2", "alice", "pw-a", 30, 40)
	sampler.sample(c)

	// Only the new traffic is reported; nothing is lost or counted twice.
	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 40, Downlink: 30},
	})
}

func TestUsageSeparatesUsers(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)

	onlineSession(t, f, c, "1", "alice", "pw-a", 10, 20)
	onlineSession(t, f, c, "2", "bob", "pw-b", 30, 40)
	sampler.sample(c)

	assertTraffic(t, sampler.usersStats(context.Background(), true), map[string]traffic{
		emailOf("alice"): {Uplink: 20, Downlink: 10},
		emailOf("bob"):   {Uplink: 40, Downlink: 30},
	})
	// One user's stat does not report the other's.
	assertTraffic(t, sampler.userStats(context.Background(), emailOf("bob"), true), map[string]traffic{})
}

// reconnectMgmt drops the management connection and waits for the client to
// be back on a new one, as OpenVPN's socket blip does.
func reconnectMgmt(t *testing.T, f *fakeManagement, c *managementClient) {
	t.Helper()
	dials := c.dialAttempts()
	f.dropAll()
	f.waitFor(t, func() bool { return c.dialAttempts() > dials && c.Connected() }, "management reconnect")
}

// A session that outlives a management reconnect is billed once: what it
// counted before the reconnect, then only its growth after it.
func TestAManagementReconnectBillsAnOpenSessionOnce(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)
	read := func() *common.StatResponse {
		sampler.sample(c)
		return sampler.usersStats(context.Background(), true)
	}

	onlineSession(t, f, c, "7", "alice", "pw-a", 100, 10)
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 10, Downlink: 100},
	})

	reconnectMgmt(t, f, c)
	// OpenVPN's counters for the session did not reset: the next byte count
	// is cumulative, 3 more in each direction.
	f.push(">BYTECOUNT_CLI:7,103,13")
	f.waitFor(t, func() bool { return c.UserStats(emailOf("alice")).Downlink == 103 }, "byte count after the reconnect")
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 3, Downlink: 3},
	})

	// The session renegotiates on the new connection and keeps counting.
	f.push(clientNotification("REAUTH", "7", "1", map[string]string{"username": "alice", "password": "pw-a"})...)
	f.waitFor(t, func() bool { return hasCommand(f.commandLog(), "client-auth 7 1") }, "reauth")
	f.push(">BYTECOUNT_CLI:7,106,16")
	f.waitFor(t, func() bool { return c.UserStats(emailOf("alice")).Downlink == 106 }, "byte count after the reauth")
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 3, Downlink: 3},
	})

	// And it ends with the authoritative final counters.
	f.push(disconnectEvent("7", 18, 108)...)
	f.waitFor(t, func() bool {
		s := c.AllUserStats()[emailOf("alice")]
		return s.Downlink == 108 && s.Uplink == 18
	}, "disconnect with the final counters")
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 2, Downlink: 2},
	})
	assertTraffic(t, read(), map[string]traffic{})
}

// A session that ends after a management reconnect, without ever
// renegotiating, is still billed for its final counters.
func TestASessionThatEndsAfterAManagementReconnectIsBilled(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)
	read := func() *common.StatResponse {
		sampler.sample(c)
		return sampler.usersStats(context.Background(), true)
	}

	onlineSession(t, f, c, "7", "alice", "pw-a", 50, 5)
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 5, Downlink: 50},
	})

	reconnectMgmt(t, f, c)
	// No byte count after the reconnect: the disconnect carries the final counters.
	f.push(disconnectEvent("7", 8, 60)...)
	f.waitFor(t, func() bool {
		s := c.AllUserStats()[emailOf("alice")]
		return s.Downlink == 60 && s.Uplink == 8
	}, "disconnect with the final counters")
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 3, Downlink: 10},
	})
	assertTraffic(t, read(), map[string]traffic{})
}

// A connection that reuses a parked client id is a new session: its counters
// start over, and nothing of the old session is billed again.
func TestAConnectThatReusesAParkedClientIdIsANewSession(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)
	read := func() *common.StatResponse {
		sampler.sample(c)
		return sampler.usersStats(context.Background(), true)
	}

	onlineSession(t, f, c, "7", "alice", "pw-a", 9000, 90000)
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 90000, Downlink: 9000},
	})

	reconnectMgmt(t, f, c)
	// OpenVPN hands the id to a new connection of the same user.
	onlineSession(t, f, c, "7", "alice", "pw-a", 300, 2000)
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 2000, Downlink: 300},
	})
}

// An instance restart closes the management client with sessions still open
// inside OpenVPN. Their counters must be billed: the next read sees what the
// closed client last knew, then only the growth the new client reports.
func TestAnInstanceRestartBillsTheFinalCountersOfItsOpenSessions(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)
	read := func() *common.StatResponse {
		sampler.sampleRetired()
		sampler.sample(c)
		return sampler.usersStats(context.Background(), true)
	}

	onlineSession(t, f, c, "1", "alice", "pw-a", 100, 200)
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 200, Downlink: 100},
	})
	f.push(">BYTECOUNT_CLI:1,150,260")
	f.waitFor(t, func() bool { return c.UserStats(emailOf("alice")).Downlink == 150 }, "byte count")

	// The restart: the client is retired and closed (sampled once after it
	// closes) and a fresh one takes over, as instance.stop and startInstance do.
	sampler.retire(c)
	old := c
	c.Close()
	replacement, _ := newTestClient(t, f)
	t.Cleanup(replacement.Close)
	connectOrFail(t, replacement)
	c = replacement
	_ = old

	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 60, Downlink: 50},
	})
	// Sampled once: nothing comes out of the closed client again.
	assertTraffic(t, read(), map[string]traffic{})
}

// Two reconnects in a row, with no byte count between them, bill the
// session's counters once.
func TestTwoManagementReconnectsWithoutAByteCountBillTheSessionOnce(t *testing.T) {
	f := newFakeManagement(t, "s3cret")
	sampler, c := wiredStats(t, f)
	read := func() *common.StatResponse {
		sampler.sample(c)
		return sampler.usersStats(context.Background(), true)
	}

	onlineSession(t, f, c, "7", "alice", "pw-a", 50, 5)
	reconnectMgmt(t, f, c)
	reconnectMgmt(t, f, c)
	assertTraffic(t, read(), map[string]traffic{
		emailOf("alice"): {Uplink: 5, Downlink: 50},
	})
	assertTraffic(t, read(), map[string]traffic{})
}

// A two-instance core (tcp + udp), as the client runs. The user is active on
// one instance with large counters and holds a fresh session, no bytes yet,
// on the other. Both feed the same tracker, so the counters must be kept per
// instance: a zero from the second instance is not a reset of the first, and
// every byte is billed once to the user and once to the node.
func TestTwoInstancesKeepTheirCountersApart(t *testing.T) {
	f0 := newFakeManagement(t, "s3cret")
	f1 := newFakeManagement(t, "s3cret")
	c0, _ := newTestClient(t, f0)
	c1, _ := newTestClient(t, f1)
	c0.tag, c1.tag = "tcp", "udp" // newTestClient gives every client the same tag
	t.Cleanup(c0.Close)
	t.Cleanup(c1.Close)
	connectOrFail(t, c0)
	connectOrFail(t, c1)
	sampler := newStatsSampler()
	b := &OpenVPN{auth: newAuthStore(), sampler: sampler, instances: []*instance{
		{cfg: &InstanceConfig{Tag: "tcp"}, management: c0},
		{cfg: &InstanceConfig{Tag: "udp"}, management: c1},
	}}
	b.mu.Lock()
	b.running = true
	b.mu.Unlock()
	poll := func(typ common.StatType) int64 {
		r, err := b.GetStats(context.Background(), &common.StatRequest{Type: typ, Reset_: true})
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, s := range r.GetStats() {
			n += s.GetValue()
		}
		return n
	}

	// The node counter's first read only sets its baseline, as every interface counter.
	_ = poll(common.StatType_Outbounds)

	// 6 GB down / 4 GB up on tcp; a byte-less session on udp.
	onlineSession(t, f0, c0, "1", "alice", "pw-a", 6_000_000_000, 4_000_000_000)
	f1.push(connectEvent("1", "alice", "pw-a")...)
	f1.push(establishedEvent("1")...)
	f1.waitFor(t, func() bool { return c1.OnlineUserCount(emailOf("alice")) == 1 }, "session on udp")

	var userJob, nodeJob int64
	for range 6 {
		userJob += poll(common.StatType_UsersStat)
		nodeJob += poll(common.StatType_Outbounds)
	}
	// Then the udp session moves 1 GB too: 11 GB real in all.
	f1.push(">BYTECOUNT_CLI:1,600000000,400000000")
	f1.waitFor(t, func() bool { return c1.UserStats(emailOf("alice")).Downlink == 600000000 }, "udp byte count")
	userJob += poll(common.StatType_UsersStat)
	nodeJob += poll(common.StatType_Outbounds)

	if userJob != 11_000_000_000 || nodeJob != 11_000_000_000 {
		t.Errorf("misbilled: want user=11e9 node=11e9, got user=%d node=%d", userJob, nodeJob)
	}
}
