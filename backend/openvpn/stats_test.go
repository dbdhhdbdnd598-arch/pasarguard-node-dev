package openvpn

import (
	"context"
	"maps"
	"testing"

	"github.com/pasarguard/node/common"
)

// statsLink is the Link of every user stat: the panel reads it as the
// inbound the traffic belongs to.
const statsLink = "openvpn"

// wiredStats returns a pkg/stats tracker fed from one management client the
// way the backend wires them, without an OpenVPN process.
func wiredStats(t *testing.T, f *fakeManagement) (*statsSampler, *managementClient) {
	t.Helper()
	c, _ := newTestClient(t, f)
	t.Cleanup(c.Close)
	connectOrFail(t, c)
	return newStatsSampler(), c
}

func statTraffic(t *testing.T, resp *common.StatResponse) map[string]traffic {
	t.Helper()
	got := make(map[string]traffic)
	for _, s := range resp.GetStats() {
		v := got[s.GetName()]
		switch s.GetType() {
		case "uplink":
			v.Uplink += uint64(s.GetValue())
		case "downlink":
			v.Downlink += uint64(s.GetValue())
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
