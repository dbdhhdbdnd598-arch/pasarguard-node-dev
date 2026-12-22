package openvpn

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"

	"github.com/pasarguard/node/common"
)

// credential is what the node knows about one OpenVPN username: the password
// clients present, the panel user (email) it belongs to, and how many
// simultaneous sessions that user may hold across all instances. 0 means
// unlimited.
//
// max_concurrent_connections is enforced at connection time only: the session
// that would exceed it is refused with client-deny and the sessions already
// established stay up.
type credential struct {
	password      string
	email         string
	maxConcurrent uint32
}

// authStore holds the credentials every instance authenticates against. It is
// the single source of truth: a sync updates it, and a removed user is
// refused at the next authentication attempt even if its live session was
// never killed.
type authStore struct {
	mu    sync.RWMutex
	users map[string]credential
}

func newAuthStore() *authStore {
	return &authStore{users: make(map[string]credential)}
}

// Replace swaps the whole credential set.
func (s *authStore) Replace(users map[string]credential) {
	if users == nil {
		users = make(map[string]credential)
	}
	s.mu.Lock()
	s.users = users
	s.mu.Unlock()
}

// Delete removes one username.
func (s *authStore) Delete(username string) {
	s.mu.Lock()
	delete(s.users, username)
	s.mu.Unlock()
}

// Contains reports whether the username may authenticate right now.
func (s *authStore) Contains(username string) bool {
	s.mu.RLock()
	_, ok := s.users[username]
	s.mu.RUnlock()
	return ok
}

// Emails lists the panel users the store holds credentials for.
func (s *authStore) Emails() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	emails := make([]string, 0, len(s.users))
	for _, c := range s.users {
		emails = append(emails, c.email)
	}
	return emails
}

// Authenticate validates a username/password pair and returns the panel
// user and the session limit on success. The comparison is constant time,
// and a missing user goes through the same comparison against a fixed
// string, so timing reveals neither the password nor which usernames exist.
// The empty-password refusal is defence in depth: a credential is only ever
// stored with a non-empty password (see credentialFromUser), and
// ConstantTimeCompare returns 0 for an empty input anyway.
func (s *authStore) authenticate(username, password string) (email string, maxConcurrent uint32, ok bool) {
	s.mu.RLock()
	c, exists := s.users[username]
	s.mu.RUnlock()

	// Compare against a fixed string when the user is unknown, so the work
	// done is the same as for a known user with a wrong password.
	stored := c.password
	if !exists || len(stored) == 0 {
		stored = dummyCompareTarget
	}
	if subtle.ConstantTimeCompare([]byte(password), []byte(stored)) != 1 || !exists || password == "" {
		return "", 0, false
	}
	return c.email, c.maxConcurrent, true
}

// dummyCompareTarget is what an unknown username's password is compared
// against, so that case costs the same as any other rejection.
const dummyCompareTarget = "0000000000000000000000000000000000000000000000000000000000000000"

// credentialsFromUsers builds the credential set for the OpenVPN users in a
// panel sync. A user counts when it carries the OpenVPN proxy and names one
// of the backend's instances among its inbounds; one the panel limited,
// expired or disabled arrives with none and is left out. A record that
// fails validation is skipped and logged, so one bad user cannot fail a
// whole sync.
func credentialsFromUsers(users []*common.User, onInstance map[string]struct{}) (map[string]credential, map[string]string) {
	credentials := make(map[string]credential, len(users))
	byEmail := make(map[string]string, len(users))
	for _, user := range users {
		cred, username, err := credentialFromUser(user)
		if err != nil {
			if user != nil {
				logSkippedUser(user.GetEmail(), err)
			}
			continue
		}
		if !overlaps(user.GetInbounds(), onInstance) {
			continue
		}
		credentials[username] = cred
		byEmail[cred.email] = username
	}
	return credentials, byEmail
}

var validUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

// credentialFromUser validates one panel user's OpenVPN credentials. The
// username is written into management replies (client-deny) and log lines,
// and is the X509 common name of the session, so it is held to a strict
// character set and length.
func credentialFromUser(user *common.User) (credential, string, error) {
	if user == nil {
		return credential{}, "", errors.New("openvpn user must not be nil")
	}
	email := strings.TrimSpace(user.GetEmail())
	if email == "" {
		return credential{}, "", errors.New("openvpn user has no email")
	}
	proxy := user.GetProxies().GetOpenVpn()
	if proxy == nil {
		return credential{}, "", fmt.Errorf("openvpn user %q has no proxies.open_vpn", email)
	}
	username := strings.TrimSpace(proxy.GetUsername())
	if !validUsernamePattern.MatchString(username) {
		return credential{}, "", fmt.Errorf("openvpn user %q has an invalid username; expected 1..64 of [A-Za-z0-9_.@-]", email)
	}
	password := proxy.GetPassword()
	if password == "" {
		return credential{}, "", fmt.Errorf("openvpn user %q has an empty password", email)
	}
	return credential{password: password, email: email, maxConcurrent: proxy.GetMaxConcurrentConnections()}, username, nil
}

// logSkippedUser reports a panel user the backend could not use. The reason
// never includes the password.
func logSkippedUser(email string, err error) {
	log.Printf("openvpn: skipping user %q: %v", email, err)
}

// snapshot is a copy of the credential set.
func (s *authStore) snapshot() map[string]credential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]credential, len(s.users))
	for k, v := range s.users {
		out[k] = v
	}
	return out
}

// usernameOf is the OpenVPN username a panel user currently holds, or "".
func (s *authStore) usernameOf(email string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for username, c := range s.users {
		if c.email == email {
			return username
		}
	}
	return ""
}
