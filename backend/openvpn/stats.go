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
type statsSampler struct {
	tracker *stats.Tracker
	// retired holds clients closed by a restart or shutdown whose last
	// counters were not sampled yet. Each is sampled once and dropped.
	retired []*managementClient
}

func newStatsSampler() *statsSampler {
	return &statsSampler{tracker: stats.New()}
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

// sample records every user's cumulative counters. Rx is what the node
// received from the user and Tx what it sent, the orientation of the
// shared tracker (downlink is the user's download).
func (s *statsSampler) sample(c *managementClient) {
	totals := c.AllUserStats()
	samples := make([]stats.Sample, 0, len(totals))
	for email, t := range totals {
		samples = append(samples, stats.Sample{
			PublicKey:  email,
			Email:      email,
			Rx:         int64(t.Downlink),
			Tx:         int64(t.Uplink),
			EndpointIP: "",
		})
	}
	s.tracker.UpdateStatsBatch(samples)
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
	resp := s.tracker.GetStats(ctx, []string{email}, reset)
	for _, stat := range resp.GetStats() {
		stat.Link = statsLink
	}
	return resp
}
