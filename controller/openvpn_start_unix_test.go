//go:build !windows

package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/pkg/netutil"
)

// The fake openvpn is a shell script: it answers --version so the backend can
// report a version, and nothing else. No OpenVPN runs in these tests.
func fakeOpenVPNConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in --version) echo 'OpenVPN 2.7.10 x86_64-pc-linux-gnu'; exit 1;; esac\nexit 2\n"
	executable := filepath.Join(dir, "openvpn")
	if err := os.WriteFile(executable, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewTestConfig(t.TempDir(), uuid.New())
	cfg.OpenVPNExecutablePath = executable
	return cfg
}

func testPEM(blockType string) string {
	return "-----BEGIN " + blockType + "-----\nMIIBAgMBAAE=\n-----END " + blockType + "-----\n"
}

func testTLSCryptKey() string {
	return "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("00000000000000000000000000000000\n", 4) + "-----END OpenVPN Static key V1-----\n"
}

func openvpnStartRequest() *common.Backend {
	return &common.Backend{
		Type: common.BackendType_OPEN_VPN,
		Config: fmt.Sprintf(`{"instances":[{"tag":"main","protocol":"udp","port":%d,"network":"10.8.0.0/24"}],"pki":{`+
			`"ca_cert":%q,"server_cert":%q,"server_key":%q,"tls_crypt_key":%q}}`,
			netutil.FindFreePort(), testPEM("CERTIFICATE"), testPEM("CERTIFICATE"), testPEM("PRIVATE KEY"), testTLSCryptKey()),
		KeepAlive: 60,
		Users: []*common.User{{
			Email:    "1",
			Inbounds: []string{"main"},
			Proxies:  &common.Proxy{OpenVpn: &common.OpenVpnUser{Username: "one", Password: "pw-one"}},
		}},
	}
}

// StartBackend must know OPEN_VPN: it reaches the OpenVPN backend's own
// validation instead of refusing the type.
func TestStartBackendKnowsOpenVPN(t *testing.T) {
	c := New(fakeOpenVPNConfig(t))
	t.Cleanup(c.Disconnect)

	request := openvpnStartRequest()
	request.Config = "{" // the backend rejects it, but it is the backend that does
	err := c.StartBackend(context.Background(), request)
	if err == nil {
		t.Fatal("StartBackend accepted a broken OpenVPN config")
	}
	if err.Error() == "invalid backend type" {
		t.Fatal("StartBackend treats OPEN_VPN as an unknown backend type")
	}
	if !strings.Contains(err.Error(), "openvpn") {
		t.Fatalf("the error does not come from the OpenVPN backend: %v", err)
	}
	if c.Backend() != nil {
		t.Fatal("a failed OpenVPN start left a backend attached")
	}
}

// A valid OpenVPN Start that fails for a reason of its own (here: the fake
// binary cannot run a server) must still be the backend's error, and must
// leave no backend attached.
func TestStartBackendOpenVPNFailureIsTheBackends(t *testing.T) {
	c := New(fakeOpenVPNConfig(t))
	t.Cleanup(c.Disconnect)

	err := c.StartBackend(context.Background(), openvpnStartRequest())
	if err == nil {
		t.Fatal("StartBackend started OpenVPN with a binary that cannot serve")
	}
	if err.Error() == "invalid backend type" {
		t.Fatalf("an OpenVPN start failure was reported as an unknown type: %v", err)
	}
	if c.Backend() != nil {
		t.Fatal("a failed OpenVPN start left a backend attached")
	}
}

// The panel tells an old node from a broken one by this exact text. Adding
// a backend type must not change it.
func TestUnknownBackendTypeKeepsItsErrorAfterOpenVPN(t *testing.T) {
	c := New(fakeOpenVPNConfig(t))
	t.Cleanup(c.Disconnect)
	c.LockControl()
	err := c.StartOrAttach(context.Background(), &common.Backend{Type: common.BackendType(99), Config: "{}"})
	c.UnlockControl()
	if err == nil || err.Error() != "invalid backend type" {
		t.Fatalf("Start with an unknown backend type = %v, want exactly %q", err, "invalid backend type")
	}
	// And the number after the last known one is unknown too, not OpenVPN.
	c.LockControl()
	err = c.StartOrAttach(context.Background(), &common.Backend{Type: common.BackendType(4), Config: "{}"})
	c.UnlockControl()
	if err == nil || err.Error() != "invalid backend type" {
		t.Fatalf("BackendType(4) = %v, want exactly %q", err, "invalid backend type")
	}
}
