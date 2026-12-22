package openvpn

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"time"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
)

// SyncUser applies one user. A user with no OpenVPN credentials, or with
// none of this backend's instances among its inbounds, is removed.
func (b *OpenVPN) SyncUser(ctx context.Context, user *common.User) error {
	// The batch paths skip a user that fails validation; a single-user sync
	// reports it to the caller instead.
	if user != nil {
		if _, _, err := credentialFromUser(user); err != nil && user.GetProxies().GetOpenVpn() != nil {
			return err
		}
	}
	return b.UpdateUsers(ctx, []*common.User{user})
}

// SyncUsers replaces the whole user set. A user that names none of this
// backend's instances is not in it: that is how a limited, expired or
// disabled user arrives.
func (b *OpenVPN) SyncUsers(ctx context.Context, users []*common.User) error {
	if err := b.lock(ctx); err != nil {
		return backend.RetryLater(err)
	}
	credentials, _ := credentialsFromUsers(users, b.tagSet())
	b.applyCredentials(credentials)
	b.syncMu.Unlock()
	return nil
}

// UpdateUsers applies users on top of the current set: new or changed ones
// replace their credentials, a user with none of this backend's instances
// among its inbounds is removed. No restart is involved.
func (b *OpenVPN) UpdateUsers(ctx context.Context, users []*common.User) error {
	if err := b.lock(ctx); err != nil {
		return backend.RetryLater(err)
	}
	next := b.auth.snapshot()
	onInstance := b.tagSet()
	for _, user := range users {
		if user == nil {
			continue
		}
		// A user the panel removed arrives with no inbounds at all; one moved
		// off every OpenVPN instance arrives without one of ours. Either way
		// its current credentials go, so a renamed username leaves no orphan.
		email := user.GetEmail()
		if !overlaps(user.GetInbounds(), onInstance) {
			delete(next, b.auth.usernameOf(email))
			continue
		}
		cred, username, err := credentialFromUser(user)
		if err != nil {
			logSkippedUser(email, err)
			continue
		}
		delete(next, b.auth.usernameOf(email))
		next[username] = cred
	}
	b.applyCredentials(next)
	b.syncMu.Unlock()
	return nil
}

// UpdateUsersAndRestart applies users the same way: nothing here needs a
// restart, so it is the same operation.
func (b *OpenVPN) UpdateUsersAndRestart(ctx context.Context, users []*common.User) error {
	return b.UpdateUsers(ctx, users)
}

// applyCredentials installs the credential set and cuts the live sessions of
// every user it no longer holds, in this same call. Requires syncMu.
func (b *OpenVPN) applyCredentials(next map[string]credential) {
	b.auth.Replace(next)
	b.disconnectRevoked()
}

// disconnectRevoked asks every instance to end the sessions of users the
// store no longer holds. A session the kill misses is still refused at its
// next renegotiation, since authentication reads the live store.
func (b *OpenVPN) disconnectRevoked() {
	for _, inst := range b.instances {
		c := inst.managementClient()
		if c == nil {
			continue
		}
		c.KillUnauthorized(context.Background(), b.auth.Contains)
	}
}

// lock takes syncMu for a sync. A caller waiting behind another operation
// gives up at its own deadline, and a shut-down backend is refused.
func (b *OpenVPN) lock(ctx context.Context) error {
	if err := b.syncMu.LockContext(ctx, b.lifetime.Done()); err != nil {
		return err
	}
	if b.closed {
		b.syncMu.Unlock()
		return errBackendClosed
	}
	return ctx.Err()
}

// tagSet is the configured instance tags, for testing whether a user's
// inbounds name one of them.
func (b *OpenVPN) tagSet() map[string]struct{} {
	return tagsOf(b.config)
}

func tagsOf(c *Config) map[string]struct{} {
	tags := make(map[string]struct{}, len(c.Instances))
	for _, inst := range c.Instances {
		tags[inst.Tag] = struct{}{}
	}
	return tags
}

// overlaps reports whether any of values is a key of set.
func overlaps(values []string, set map[string]struct{}) bool {
	return slices.ContainsFunc(values, func(v string) bool {
		_, ok := set[v]
		return ok
	})
}

// --- stats ---

// GetStats answers the panel's polls from the shared tracker. The user
// families report per-user traffic; the node-wide families report the same
// traffic as one figure, which is what the dashboard's node total reads.
func (b *OpenVPN) GetStats(ctx context.Context, request *common.StatRequest) (*common.StatResponse, error) {
	if !b.Started() {
		return nil, errNotStarted
	}
	b.sampleUsage()
	switch request.GetType() {
	case common.StatType_UserStat:
		return b.sampler.userStats(ctx, request.GetName(), request.GetReset_()), nil
	case common.StatType_UsersStat:
		return b.sampler.usersStats(ctx, request.GetReset_()), nil
	case common.StatType_Outbounds, common.StatType_Outbound, common.StatType_Inbounds, common.StatType_Inbound:
		// OpenVPN has no outbounds of its own; the node total is the users'
		// traffic, reported here the same way for every one of these types.
		return b.sampler.usersStats(ctx, request.GetReset_()), nil
	default:
		return nil, errors.New("unsupported openvpn stat type")
	}
}

// GetUserOnlineStats is the number of sessions the user holds, over every
// instance.
func (b *OpenVPN) GetUserOnlineStats(_ context.Context, email string) (*common.OnlineStatResponse, error) {
	if !b.Started() {
		return nil, errNotStarted
	}
	return &common.OnlineStatResponse{Name: email, Value: int64(b.sessionsOf(email))}, nil
}

// GetUserOnlineIpListStats is when each of the user's real addresses was
// last seen, over every instance.
func (b *OpenVPN) GetUserOnlineIpListStats(_ context.Context, email string) (*common.StatsOnlineIpListResponse, error) {
	if !b.Started() {
		return nil, errNotStarted
	}
	ips := make(map[string]int64)
	for _, inst := range b.instances {
		c := inst.managementClient()
		if c == nil {
			continue
		}
		for ip, seen := range c.OnlineIPs(email) {
			if prev, ok := ips[ip]; !ok || seen > prev {
				ips[ip] = seen
			}
		}
	}
	return &common.StatsOnlineIpListResponse{Name: email, Ips: ips}, nil
}

// GetOutboundsLatency: OpenVPN has no outbounds to test.
func (b *OpenVPN) GetOutboundsLatency(_ context.Context, _ *common.LatencyRequest) (*common.LatencyResponse, error) {
	return &common.LatencyResponse{Latencies: []*common.Latency{}}, nil
}

// GetSysStats is the health check the controller uses to tell a running
// backend from a broken one. It fails while any instance's management
// interface is detached, since authentication and accounting are down then.
func (b *OpenVPN) GetSysStats(_ context.Context) (*common.BackendStatsResponse, error) {
	if !b.Started() {
		return nil, errNotStarted
	}
	for _, inst := range b.instances {
		c := inst.managementClient()
		if c == nil || !c.Connected() {
			return nil, fmt.Errorf("%w: instance %q is not attached to its management interface", errNotStarted, inst.cfg.Tag)
		}
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return &common.BackendStatsResponse{
		NumGoroutine: uint32(runtime.NumGoroutine()),
		NumGc:        mem.NumGC,
		Alloc:        mem.Alloc,
		TotalAlloc:   mem.TotalAlloc,
		Sys:          mem.Sys,
		Mallocs:      mem.Mallocs,
		Frees:        mem.Frees,
		LiveObjects:  mem.Mallocs - mem.Frees,
		PauseTotalNs: mem.PauseTotalNs,
		Uptime:       uint32(time.Since(b.startTime).Seconds()),
	}, nil
}
