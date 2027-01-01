package openvpn

import (
	"context"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/pkg/stats"
)

// statsLink is the Link of every user stat: the panel reads it as the
// inbound the traffic belongs to.
const statsLink = "openvpn"

// statsSampler feeds the traffic the management client accounted into the
// shared stats tracker, which turns cumulative counters into the deltas each
// poll reports and keeps a removed user's traffic until it was reported.
// The node's own total is kept apart, per instance: the panel reads it with
// a reset of its own, so it must not be the users' counters.
type statsSampler struct {
	tracker *stats.Tracker
	// nodes is the per-instance counter behind the node total. Keyed by
	// the client, which is one per instance for the backend's life.
	nodes map[*managementClient]*nodeTotal
	// retired holds clients closed by a restart or shutdown whose last
	// counters were not sampled yet. Each is sampled once and dropped.
	retired []*managementClient
}

// nodeTotal is one instance's cumulative traffic over all its users, and
// the part of it the node read has already reported.
type nodeTotal struct {
	tag  string
	rx   int64 // the latest cumulative total
	tx   int64
	base *stats.InterfaceCountersTracker
}

func newStatsSampler() *statsSampler {
	return &statsSampler{tracker: stats.New(), nodes: make(map[*managementClient]*nodeTotal)}
}

// retire takes a client that is about to close: its final counters are
// sampled before it is forgotten.
func (s *statsSampler) retire(c *managementClient) {
	s.retired = append(s.retired, c)
}

// sampleRetired samples every client a restart closed. Called from
// sampleUsage before the live ones.
func (s *statsSampler) sampleRetired() {
	for _, c := range s.retired {
		s.sample(c)
	}
	s.retired = nil
}

// sample records every user's cumulative counters, and the instance's total
// over all of them. The shared tracker reports what a node received as the
// user's uplink and what it sent as the downlink. This package's traffic is
// named from the server's side (Uplink is what it sent), so the two swap here:
// what the server received from the user is Rx, which is the user's uplink.
func (s *statsSampler) sample(c *managementClient) {
	// One entry per instance and user: the instances' counters are
	// independent, and a zero from one is not a reset of the other.
	totals := c.AllUserStats()
	samples := make([]stats.Sample, 0, len(totals))
	var rx, tx int64
	for email, t := range totals {
		samples = append(samples, stats.Sample{
			PublicKey:  statsKey(c.tag, email),
			Email:      email,
			Rx:         int64(t.Downlink),
			Tx:         int64(t.Uplink),
			EndpointIP: "",
		})
		rx += int64(t.Downlink)
		tx += int64(t.Uplink)
	}
	s.tracker.UpdateStatsBatch(samples)

	n := s.nodes[c]
	if n == nil {
		// The tag is the client's: the rows are named after the instance.
		n = &nodeTotal{tag: c.tag, base: stats.NewInterfaceCountersTracker()}
		s.nodes[c] = n
	}
	// Only remembered here; nodesStats reads it, and its first read sets the
	// baseline and reports nothing, like every interface counter.
	n.rx, n.tx = rx, tx
}

// usersStats reports every user with traffic since its last report.
func (s *statsSampler) usersStats(ctx context.Context, reset bool) *common.StatResponse {
	resp := s.tracker.GetUsersStats(ctx, reset)
	for _, stat := range resp.GetStats() {
		stat.Link = statsLink
	}
	return resp
}

// userStats reports one user's traffic since its last report, including a
// user the node no longer holds.
func (s *statsSampler) userStats(ctx context.Context, email string, reset bool) *common.StatResponse {
	resp := s.tracker.GetStats(ctx, s.keysForEmail(email), reset)
	for _, stat := range resp.GetStats() {
		stat.Link = statsLink
	}
	return resp
}

// statsKey is the tracker key of one user's counters on one instance.
func statsKey(tag, email string) string { return tag + "|" + email }

// keysForEmail lists the keys a user's traffic is kept under, over every
// instance the sampler has seen and the tags the backend configures.
func (s *statsSampler) keysForEmail(email string) []string {
	seen := make(map[string]struct{}, len(s.nodes))
	for c := range s.nodes {
		seen[c.tag] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for tag := range seen {
		keys = append(keys, statsKey(tag, email))
	}
	return keys
}

// nodesStats reports each instance's traffic since its last report, one row
// per direction named after the instance. It is the node total the
// dashboard reads, and it shares no reset with the users' traffic.
func (s *statsSampler) nodesStats(reset bool) *common.StatResponse {
	var out []*common.Stat
	for _, n := range s.nodes {
		rx, tx := n.base.Delta(n.rx, n.tx, reset)
		out = append(out, stats.BuildInterfaceStats(n.tag, n.tag, rx, tx)...)
	}
	return &common.StatResponse{Stats: out}
}
