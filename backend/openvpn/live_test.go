//go:build linux

package openvpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/config"
)

// The live test runs a real openvpn server through the backend and a real
// openvpn client against it. It needs root (a tun device, nftables) and a
// binary, so it runs only in CI, where OPENVPN_BIN is set.
func requireLive(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("OPENVPN_BIN")
	if bin == "" {
		t.Skip("set OPENVPN_BIN to run the live OpenVPN test")
	}
	if os.Geteuid() != 0 {
		t.Skip("the live OpenVPN test needs root (tun device, nftables)")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("OPENVPN_BIN %s is not an executable: %v", bin, err)
	}
	return bin
}

// freeUDPPort finds a UDP port nothing is bound to, and releases it so the
// server can bind it.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find a free UDP port: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}

// livePKI builds a throwaway CA, server certificate and tls-crypt key. The
// tls-crypt key comes from openvpn's own --genkey, so it is exactly the
// format a real one has.
func livePKI(t *testing.T, bin string) PKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pg-live-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pg-live-test-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"pg-live-test-server"},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(t.TempDir(), "tls-crypt.key")
	if out, err := exec.Command(bin, "--genkey", "secret", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("openvpn --genkey: %v: %s", err, out)
	}
	tlsCrypt, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	pemBlock := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	return PKI{
		CACert:      pemBlock("CERTIFICATE", caDER),
		ServerCert:  pemBlock("CERTIFICATE", serverDER),
		ServerKey:   pemBlock("EC PRIVATE KEY", serverKeyDER),
		TLSCryptKey: string(tlsCrypt),
	}
}

func liveConfigJSON(t *testing.T, port int, network string, pki PKI) string {
	return liveConfigJSONWith(t, port, network, pki, "")
}

// liveConfigJSONWith is liveConfigJSON with extra instance fields appended
// verbatim, for a test that needs a particular server setting switched on.
func liveConfigJSONWith(t *testing.T, port int, network string, pki PKI, extraFields string) string {
	t.Helper()
	if extraFields != "" {
		extraFields = "," + extraFields
	}
	q := func(s string) string { return fmt.Sprintf("%q", s) }
	return `{"instances":[{"tag":"live","protocol":"udp","port":` + fmt.Sprint(port) + `,"network":` + q(network) + extraFields + `}],` +
		`"pki":{"ca_cert":` + q(pki.CACert) + `,"server_cert":` + q(pki.ServerCert) + `,"server_key":` + q(pki.ServerKey) + `,"tls_crypt_key":` + q(pki.TLSCryptKey) + `}}`
}

// TestLiveServerAcceptsAClientAndCutsARemovedUser is the end-to-end proof:
// the backend starts a real openvpn server, a real client authenticates
// through the management interface with panel credentials, traffic is
// counted, and removing the user ends the session.
func TestLiveServerAcceptsAClientAndCutsARemovedUser(t *testing.T) {
	bin := requireLive(t)
	port := freeUDPPort(t)
	const network = "10.254.254.0/24"
	pki := livePKI(t, bin)

	ovConfig, err := NewConfig(liveConfigJSON(t, port, network, pki))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	cfg := config.NewTestConfig(t.TempDir(), uuid.New())
	cfg.OpenVPNExecutablePath = bin

	user := &common.User{
		Email:    "live@example.com",
		Inbounds: []string{"live"},
		Proxies:  &common.Proxy{OpenVpn: &common.OpenVpnUser{Username: "live", Password: "live-pass"}},
	}
	b, err := New(context.Background(), cfg, ovConfig, []*common.User{user})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer b.Shutdown()
	if !b.Started() {
		t.Fatal("backend did not start")
	}
	t.Logf("openvpn %s started on udp/%d", b.Version(), port)

	// A real client, configured the way the panel's .ovpn will be.
	dir := t.TempDir()
	userpass := filepath.Join(dir, "userpass.txt")
	if err := os.WriteFile(userpass, []byte("live\nlive-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clientConf := filepath.Join(dir, "client.ovpn")
	client := fmt.Sprintf(`client
dev tun
proto udp
remote 127.0.0.1 %d
resolv-retry infinite
nobind
explicit-exit-notify 1
auth-user-pass %s
remote-cert-tls server
verb 3
<ca>
%s
</ca>
<tls-crypt>
%s
</tls-crypt>
`, port, userpass, strings.TrimSpace(pki.CACert), strings.TrimSpace(pki.TLSCryptKey))
	if err := os.WriteFile(clientConf, []byte(client), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config", clientConf)
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}
	clientDone := make(chan error, 1)
	go func() { clientDone <- cmd.Wait() }()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-clientDone:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}()

	// The client authenticates through the management interface.
	deadline := time.Now().Add(30 * time.Second)
	for b.sessionsOf("live@example.com") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the client did not connect; client output:\n%s", out.String())
		}
		select {
		case err := <-clientDone:
			t.Fatalf("the client exited early: %v\n%s", err, out.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Log("a real client authenticated through the management interface")

	// Traffic through the tunnel is counted: the client's keepalive alone
	// moves bytes on the data channel, so a non-zero counter proves the
	// bytecount path end to end.
	sample := func() int64 {
		stats, err := b.GetStats(context.Background(), &common.StatRequest{Type: common.StatType_UserStat, Name: "live@example.com"})
		if err != nil {
			t.Fatalf("GetStats: %v", err)
		}
		var total int64
		for _, s := range stats.GetStats() {
			total += s.GetValue()
		}
		return total
	}
	deadline = time.Now().Add(30 * time.Second)
	for sample() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no traffic was counted for the connected client; client output:\n%s", out.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("traffic counted: %d bytes", sample())

	// Removing the user ends its session, in the same call.
	if err := b.UpdateUsers(context.Background(), []*common.User{{Email: "live@example.com"}}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	deadline = time.Now().Add(30 * time.Second)
	for b.sessionsOf("live@example.com") != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the removed user's session is still up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Log("the removed user's session was cut")

	// NAT was installed for the instance's network and is gone after Shutdown.
	if !nftHasRule(network) {
		t.Fatalf("no masquerade rule for %s while the backend runs", network)
	}
	b.Shutdown()
	if nftHasRule(network) {
		t.Fatalf("the masquerade rule for %s survived Shutdown", network)
	}
}

// nftHasRule reports whether a masquerade rule for the network exists. A
// listing failure reads as absent, which only weakens this check.
func nftHasRule(network string) bool {
	out, err := exec.Command("nft", "list", "table", nftTableFamily, nftTableName).CombinedOutput()
	return err == nil && strings.Contains(string(out), network) && strings.Contains(string(out), "masquerade")
}

// The server must not depend on the system's /tmp. OpenVPN writes a temporary
// file there while starting (it does not consult TMPDIR for this), and
// wherever /tmp is not writable (a unit with ProtectSystem=strict and no
// PrivateTmp, a container with a read-only /tmp) it exits at once, before its
// management interface exists. This is the failure the node's own config used
// to cause by leaving tmp-dir to OpenVPN's default.
//
// The read-only /tmp is made with a private mount namespace, so the runner's
// own /tmp is untouched. Inside it the test's own files go under /var/tmp,
// which stays writable: only OpenVPN's default is taken away, and the test
// checks that it really was.
func TestLiveServerStartsWithReadOnlyTmp(t *testing.T) {
	bin := requireLive(t)
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not available to make /tmp read-only")
	}
	// Can this runner create a mount namespace at all? If not, the test
	// cannot make /tmp read-only and must say so rather than pass blind.
	probe := exec.Command("unshare", "-m", "true")
	if err := probe.Run(); err != nil {
		t.Skipf("cannot create a mount namespace here, so /tmp cannot be made read-only: %v", err)
	}
	port := freeUDPPort(t)
	pki := livePKI(t, bin)

	ovConfig, err := NewConfig(liveConfigJSON(t, port, "10.254.254.0/24", pki))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	// Inside the namespace the base path is a short subdirectory of the work
	// directory, not t.TempDir(): the latter appends the whole test name, and
	// Linux caps a unix socket path at 108 bytes (/…/openvpn/tun0/management.sock).
	base := t.TempDir()
	if work := os.Getenv("PG_OPENVPN_LIVE_WORK"); work != "" {
		base = filepath.Join(work, "d")
	}
	cfg := config.NewTestConfig(base, uuid.New())
	cfg.OpenVPNExecutablePath = bin

	// The re-exec below must run this very test, not the whole file. Inside
	// the namespace TMPDIR points to a short directory outside /tmp, so the
	// test's own temporary files can still be written while OpenVPN's default
	// cannot.
	if os.Getenv("PG_OPENVPN_LIVE_RO_TMP") != "1" {
		work, err := os.MkdirTemp("/var/tmp", "pg-")
		if err != nil {
			t.Fatalf("a work directory outside /tmp: %v", err)
		}
		defer os.RemoveAll(work)
		cmd := exec.Command("unshare", "-m", "sh", "-c",
			`mount --bind /tmp /tmp && mount -o remount,bind,ro /tmp && exec "$@"`, "sh", os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), "PG_OPENVPN_LIVE_RO_TMP=1", "PG_OPENVPN_LIVE_WORK="+work, "OPENVPN_BIN="+bin, "TMPDIR="+work)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("with a read-only /tmp the server did not come up: %v\n%s", err, out)
		}
		return
	}

	// The point of the test: /tmp must really be read-only here, or the
	// start below proves nothing.
	if err := os.WriteFile("/tmp/.pg-openvpn-live-probe", nil, 0o600); err == nil {
		os.Remove("/tmp/.pg-openvpn-live-probe")
		t.Fatal("/tmp is writable inside the namespace; the read-only mount did not take effect")
	}

	began := time.Now()
	b, err := New(context.Background(), cfg, ovConfig, nil)
	if err != nil {
		t.Fatalf("New with a read-only /tmp: %v", err)
	}
	defer b.Shutdown()
	if !b.Started() {
		t.Fatal("backend did not start")
	}
	// A start that only looks slow is how this failure used to reach the
	// panel: a timeout with no reason.
	if took := time.Since(began); took > managementStartupTimeout/3 {
		t.Errorf("start took %s with a read-only /tmp", took)
	}
}

// TestLiveServerStartsWithEveryServerSettingOn proves the server-side
// settings against the real binary, not only that it parses them: a server
// with all of them switched on comes up, a real client connects through
// the hardened TLS settings, and the directives are where the file says.
func TestLiveServerStartsWithEveryServerSettingOn(t *testing.T) {
	bin := requireLive(t)
	port := freeUDPPort(t)
	pki := livePKI(t, bin)

	settings := `"client_to_client":true,"tcp_nodelay":true,"reneg_sec":7200,"sndbuf":393216,"rcvbuf":393216,` +
		`"verb":4,"tls_version_min":"1.2","tls_groups":["secp384r1","X25519"]`
	ovConfig, err := NewConfig(liveConfigJSONWith(t, port, "10.254.254.0/24", pki, settings))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	cfg := config.NewTestConfig(t.TempDir(), uuid.New())
	cfg.OpenVPNExecutablePath = bin
	user := &common.User{
		Email:    "live@example.com",
		Inbounds: []string{"live"},
		Proxies:  &common.Proxy{OpenVpn: &common.OpenVpnUser{Username: "live", Password: "live-pass"}},
	}
	b, err := New(context.Background(), cfg, ovConfig, []*common.User{user})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer b.Shutdown()
	if !b.Started() {
		t.Fatal("backend did not start")
	}

	// The file the process runs on carries every setting as its directive.
	raw, err := os.ReadFile(filepath.Join(cfg.GeneratedConfigPath, "openvpn", ovConfig.Instances[0].Dev, "server.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nclient-to-client\n", "\ntcp-nodelay\n", "\nreneg-sec 7200\n", "\nsndbuf 393216\n",
		"\nrcvbuf 393216\n", "\nverb 4\n", "\ntls-version-min 1.2\n", "\ntls-groups secp384r1:X25519\n",
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("server.conf lacks %q", want)
		}
	}

	// And a real client gets through the hardened TLS settings.
	dir := t.TempDir()
	userpass := filepath.Join(dir, "userpass.txt")
	if err := os.WriteFile(userpass, []byte("live\nlive-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clientConf := filepath.Join(dir, "client.ovpn")
	client := fmt.Sprintf(`client
dev tun
proto udp
remote 127.0.0.1 %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-256-GCM
auth SHA256
auth-user-pass %s
verb 3
<ca>
%s
</ca>
<tls-crypt>
%s
</tls-crypt>
`, port, userpass, strings.TrimSpace(pki.CACert), strings.TrimSpace(pki.TLSCryptKey))
	if err := os.WriteFile(clientConf, []byte(client), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config", clientConf)
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}
	clientDone := make(chan error, 1)
	go func() { clientDone <- cmd.Wait() }()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-clientDone:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}()
	deadline := time.Now().Add(30 * time.Second)
	for b.sessionsOf("live@example.com") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the client did not connect through the hardened TLS settings; client output:\n%s", out.String())
		}
		select {
		case err := <-clientDone:
			t.Fatalf("the client exited early: %v\n%s", err, out.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Log("a real client connected through every server setting switched on")
}

// liveConfigJSON must be valid JSON with and without extra fields: the live
// tests skip off CI, so a broken helper would otherwise only show up there.
func TestLiveConfigJSONIsAlwaysValidJSON(t *testing.T) {
	pki := testPKI(t)
	for name, raw := range map[string]string{
		"plain": liveConfigJSON(t, 1194, "10.0.0.0/24", pki),
		"extra": liveConfigJSONWith(t, 1194, "10.0.0.0/24", pki, `"verb":4,"tls_groups":["X25519"]`),
	} {
		var decoded struct {
			Instances []map[string]any `json:"instances"`
		}
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, raw)
		}
		if len(decoded.Instances) != 1 || decoded.Instances[0]["port"] != float64(1194) {
			t.Fatalf("%s: decoded as %v", name, decoded)
		}
		// And it is a config the node accepts, with the extra fields read.
		cfg, err := NewConfig(raw)
		if err != nil {
			t.Fatalf("%s: NewConfig: %v", name, err)
		}
		if verb, groups := cfg.Instances[0].Verb, len(cfg.Instances[0].TLSGroups); name == "extra" && (verb != 4 || groups != 1) {
			t.Fatalf("extra fields not read: verb=%d groups=%d", verb, groups)
		}
	}
}
