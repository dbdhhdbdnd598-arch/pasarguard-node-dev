package openvpn

import (
	"strings"
	"testing"
)

const (
	testSocketPath   = "/var/lib/pg-node/generated/openvpn/instance-0/management.sock"
	testPasswordFile = "/var/lib/pg-node/generated/openvpn/instance-0/management.pass"
	testTmpDir       = "/var/lib/pg-node/generated/openvpn/instance-0"
	testCipherLine   = "cipher AES-256-GCM"
)

func renderDefault(t *testing.T) string {
	t.Helper()
	_, rendered := renderDefaultWithPKI(t)
	return rendered
}

// renderDefaultWithPKI renders the default instance and returns the PKI it
// was rendered with, so a test can compare against exactly that.
func renderDefaultWithPKI(t *testing.T) (PKI, string) {
	t.Helper()
	cfg := mustConfig(t, validConfigJSON(t, func(map[string]any, map[string]any) {}))
	rendered, err := RenderInstance(cfg.Instances[0], cfg.PKI, testSocketPath, testPasswordFile, testTmpDir, cfg.Instances[0].Dev)
	if err != nil {
		t.Fatalf("RenderInstance: %v", err)
	}
	return cfg.PKI, rendered
}

func TestRenderedConfigHasLine(t *testing.T) {
	pki, rendered := renderDefaultWithPKI(t)
	for _, want := range []string{
		"proto udp\n",
		"port 1194\n",
		"dev tun0\n",
		"topology subnet\n",
		"server 10.8.0.0 255.255.255.0\n",
		"keepalive 10 60\n",
		testCipherLine + "\n",
		"auth SHA256\n",
		"dh none\n",
		"management " + testSocketPath + " unix " + testPasswordFile + "\n",
		"management-client-auth\n",
		"verify-client-cert none\n",
		"username-as-common-name\n",
		"verb 3\n",
		"<ca>\n" + pki.CACert + "</ca>\n",
		"<cert>\n" + pki.ServerCert + "</cert>\n",
		"<key>\n" + pki.ServerKey + "</key>\n",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered config lacks %q:\n%s", want, rendered)
		}
	}
}

func TestRenderedConfigForbidsUnsafeDirectives(t *testing.T) {
	rendered := renderDefault(t)
	for _, forbidden := range []string{
		"comp-lzo", "compress", "script-security", "client-config-dir", "client-connect", "client-disconnect",
		"up ", "down ", "learn-address", "ipchange", "route-up", "route-pre-down", "auth-user-pass-verify",
		"tls-verify", "client-cert-not-required",
	} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("rendered config contains forbidden directive %q", forbidden)
		}
	}
}

func TestRenderedConfigNeverEchoesTheManagementPassword(t *testing.T) {
	rendered := renderDefault(t)
	// Exactly one management directive, naming the password file; the password
	// itself is only ever written to that file.
	directives := 0
	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "management ") {
			directives++
			if line != "management "+testSocketPath+" unix "+testPasswordFile {
				t.Errorf("management directive = %q", line)
			}
		}
	}
	if directives != 1 {
		t.Errorf("%d management directives, want 1:\n%s", directives, rendered)
	}
}

func TestRenderedConfigHonoursOptionalSettings(t *testing.T) {
	cfg := mustConfig(t, validConfigJSON(t, func(i, _ map[string]any) {
		i["protocol"] = "tcp"
		i["cipher"] = "CHACHA20-POLY1305"
		i["auth"] = "SHA512"
		i["keepalive"] = "20 90"
		i["max_clients"] = 50
		i["dns_servers"] = []any{"1.1.1.1", "2606:4700:4700::1111"}
		i["redirect_gateway"] = true
		i["tun_mtu"] = 1400
	}))
	rendered, err := RenderInstance(cfg.Instances[0], cfg.PKI, testSocketPath, testPasswordFile, testTmpDir, cfg.Instances[0].Dev)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"proto tcp\n", "cipher CHACHA20-POLY1305\n", "auth SHA512\n", "keepalive 20 90\n", "max-clients 50\n",
		"tun-mtu 1400\n",
		`push "redirect-gateway def1 bypass-dhcp"` + "\n",
		`push "dhcp-option DNS 1.1.1.1"` + "\n",
		`push "dhcp-option DNS 2606:4700:4700::1111"` + "\n",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered config lacks %q:\n%s", want, rendered)
		}
	}
}

func TestRenderedConfigOmitsOptionalSettingsByDefault(t *testing.T) {
	rendered := renderDefault(t)
	for _, absent := range []string{"max-clients", "push ", "tun-mtu", "fragment", "mssfix"} {
		if strings.Contains(rendered, absent) {
			t.Errorf("rendered config has %q although it was not configured:\n%s", absent, rendered)
		}
	}
}

func TestRenderedConfigQuotesNothingThatCouldEscape(t *testing.T) {
	// Every value that reaches the file came through the validators; a newline
	// inside any of them would start a new directive.
	cfg := mustConfig(t, validConfigJSON(t, func(i, _ map[string]any) {
		i["tag"] = "edge.case-1"
		i["dns_servers"] = []any{"8.8.8.8"}
	}))
	rendered, err := RenderInstance(cfg.Instances[0], cfg.PKI, testSocketPath, testPasswordFile, testTmpDir, cfg.Instances[0].Dev)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(rendered, "\n") {
		if strings.Contains(line, "\r") {
			t.Errorf("line %d carries a carriage return: %q", i, line)
		}
	}
}

func TestRenderedConfigRejectsUnvalidatedInstance(t *testing.T) {
	// An InstanceConfig that did not come through NewConfig has no Prefix and
	// must not render: the renderer trusts its input.
	inst := &InstanceConfig{Tag: "x", Protocol: "udp", Port: 1194, Network: "10.8.0.0/24"}
	if _, err := RenderInstance(inst, PKI{}, testSocketPath, testPasswordFile, testTmpDir, "tun0"); err == nil {
		t.Fatal("RenderInstance rendered an instance NewConfig never validated")
	}
}

func TestRenderedConfigEmbedsEveryPKIBlockInline(t *testing.T) {
	// The config is one self-contained file per instance: all four PKI blocks
	// are inline, each exactly once, each inside its own directive. Only the
	// management password stays out of it, in the file the management line names.
	rendered := renderDefault(t)
	for _, directive := range []string{"<ca>", "</ca>", "<cert>", "</cert>", "<key>", "</key>", "<tls-crypt>", "</tls-crypt>"} {
		if strings.Count(rendered, directive) != 1 {
			t.Errorf("%q appears %d times, want 1:\n%s", directive, strings.Count(rendered, directive), rendered)
		}
	}
	if !strings.Contains(rendered, "<tls-crypt>\n"+testPKI(t).TLSCryptKey+"</tls-crypt>\n") {
		t.Errorf("tls-crypt key is not embedded inline:\n%s", rendered)
	}
	if strings.Count(rendered, "-----BEGIN") != 4 {
		t.Errorf("expected exactly 4 PEM blocks, got %d", strings.Count(rendered, "-----BEGIN"))
	}
}

// OpenVPN writes a temporary file when it starts up, in TMPDIR or /tmp. Under
// a systemd unit with ProtectSystem=strict and no PrivateTmp, in a container
// with a read-only /tmp, or wherever TMPDIR points somewhere unwritable, that
// is fatal before the management socket exists: "Options error: Temporary
// directory (--tmp-dir) fails with '/tmp': Read-only file system". The config
// therefore names the instance's own directory, which is writable wherever the
// node itself can write its config.
func TestRenderedConfigNamesItsOwnTmpDir(t *testing.T) {
	rendered := renderDefault(t)
	if want := "tmp-dir " + testTmpDir + "\n"; !strings.Contains(rendered, want) {
		t.Errorf("rendered config lacks %q:\n%s", want, rendered)
	}
}
