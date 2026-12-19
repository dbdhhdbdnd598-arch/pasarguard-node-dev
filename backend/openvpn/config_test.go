package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// validConfigJSON builds a config with one instance, overriding fields
// through mutate. It starts from a known-good shape so each rejection
// case changes exactly one thing.
func validConfigJSON(t *testing.T, mutate func(inst map[string]any, pki map[string]any)) string {
	t.Helper()
	inst := map[string]any{
		"tag":      "main",
		"protocol": "udp",
		"port":     1194,
		"network":  "10.8.0.0/24",
	}
	pki := pkiMap(testPKI(t))
	mutate(inst, pki)
	raw, err := json.Marshal(map[string]any{"instances": []any{inst}, "pki": pki})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// testPKI is a real PKI: parseable CA and server certificates, an EC server
// key and a well-formed tls-crypt key. Every test builds on it, so the
// validator is exercised against what the panel really sends.
func testPKI(t *testing.T) PKI {
	t.Helper()
	return realPKI(t, "EC PRIVATE KEY")
}

func pkiMap(pki PKI) map[string]any {
	return map[string]any{
		"ca_cert":       pki.CACert,
		"server_cert":   pki.ServerCert,
		"server_key":    pki.ServerKey,
		"tls_crypt_key": pki.TLSCryptKey,
	}
}

// testPEM is a well-formed PEM block whose contents are not a real
// certificate or key: for the cases that must be refused.
func testPEM(blockType string) string {
	return "-----BEGIN " + blockType + "-----\nMIIBAgMBAAE=\n-----END " + blockType + "-----\n"
}

func testTLSCryptKey() string {
	return "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("00000000000000000000000000000000\n", 4) + "-----END OpenVPN Static key V1-----\n"
}

// configJSON assembles a config from raw instance JSON and a valid PKI.
func configJSON(t *testing.T, instances ...string) string {
	t.Helper()
	pki := testPKI(t)
	raw := `{"instances":[` + strings.Join(instances, ",") + `],"pki":{` +
		`"ca_cert":` + mustQuote(pki.CACert) + `,"server_cert":` + mustQuote(pki.ServerCert) + `,` +
		`"server_key":` + mustQuote(pki.ServerKey) + `,"tls_crypt_key":` + mustQuote(pki.TLSCryptKey) + `}}`
	if !json.Valid([]byte(raw)) {
		t.Fatalf("test built invalid JSON: %s", raw)
	}
	return raw
}

func mustQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

const instA = `{"tag":"a","protocol":"udp","port":1194,"network":"10.8.0.0/24"}`

func mustConfig(t *testing.T, raw string) *Config {
	t.Helper()
	cfg, err := NewConfig(raw)
	if err != nil {
		t.Fatalf("NewConfig rejected a valid config: %v", err)
	}
	return cfg
}

func TestNewConfigAcceptsTheMinimumShape(t *testing.T) {
	cfg := mustConfig(t, validConfigJSON(t, func(map[string]any, map[string]any) {}))

	if len(cfg.Instances) != 1 {
		t.Fatalf("instances = %d, want 1", len(cfg.Instances))
	}
	inst := cfg.Instances[0]
	if inst.Tag != "main" || inst.Protocol != "udp" || inst.Port != 1194 {
		t.Fatalf("instance = %+v", inst)
	}
	// Defaults are the pinned, modern choices, never inherited from the panel.
	if inst.Cipher != "AES-256-GCM" || inst.Auth != "SHA256" {
		t.Fatalf("defaults: cipher=%q auth=%q", inst.Cipher, inst.Auth)
	}
	if inst.KeepaliveInterval != 10 || inst.KeepaliveTimeout != 60 {
		t.Fatalf("keepalive defaults: %d %d", inst.KeepaliveInterval, inst.KeepaliveTimeout)
	}
	if inst.Dev != "tun0" {
		t.Fatalf("dev = %q, want tun0 (assigned by tag order)", inst.Dev)
	}
}

func TestNewConfigRejects(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{"empty", "", "must not be empty"},
		{"not json", "{", "decode"},
		{"not an object", `[1,2]`, "decode"},
		{"trailing document", `{} {}`, "exactly one JSON object"},
		{"no instances", `{"pki":{}}`, "at least one instance"},
		{"null instance", `{"instances":[null],"pki":{}}`, "instances[0] is null"},
		{"instance not object", `{"instances":[1],"pki":{}}`, "instances.0"},
		{"tag missing", validConfigJSON(t, func(i, _ map[string]any) { delete(i, "tag") }), "instances[0].tag"},
		{"tag blank", validConfigJSON(t, func(i, _ map[string]any) { i["tag"] = "  " }), "instances[0].tag"},
		{"tag not a string", validConfigJSON(t, func(i, _ map[string]any) { i["tag"] = 7 }), "instances.0.tag"},
		{"tag unsafe characters", validConfigJSON(t, func(i, _ map[string]any) { i["tag"] = "ma/in\"x" }), "tag"},
		{"tag too long", validConfigJSON(t, func(i, _ map[string]any) { i["tag"] = strings.Repeat("a", 65) }), "tag"},
		{"duplicate tags", configJSON(t, instA, `{"tag":"a","protocol":"udp","port":1195,"network":"10.9.0.0/24"}`), "duplicate instance tag"},
		{"protocol missing", validConfigJSON(t, func(i, _ map[string]any) { delete(i, "protocol") }), "protocol"},
		{"protocol unknown", validConfigJSON(t, func(i, _ map[string]any) { i["protocol"] = "tcp-server" }), "protocol"},
		{"protocol injection", validConfigJSON(t, func(i, _ map[string]any) { i["protocol"] = "udp\nscript-security 2" }), "protocol"},
		{"port missing", validConfigJSON(t, func(i, _ map[string]any) { delete(i, "port") }), "port"},
		{"port zero", validConfigJSON(t, func(i, _ map[string]any) { i["port"] = 0 }), "port"},
		{"port too high", validConfigJSON(t, func(i, _ map[string]any) { i["port"] = 65536 }), "port"},
		{"port negative", validConfigJSON(t, func(i, _ map[string]any) { i["port"] = -1 }), "port"},
		{"port not an integer", validConfigJSON(t, func(i, _ map[string]any) { i["port"] = "1194" }), "port"},
		{"port fractional", validConfigJSON(t, func(i, _ map[string]any) { i["port"] = 1194.5 }), "port"},
		{"duplicate ports", configJSON(t, instA, `{"tag":"b","protocol":"udp","port":1194,"network":"10.9.0.0/24"}`), "duplicate port"},
		{"network missing", validConfigJSON(t, func(i, _ map[string]any) { delete(i, "network") }), "network"},
		{"network not cidr", validConfigJSON(t, func(i, _ map[string]any) { i["network"] = "10.8.0.0" }), "network"},
		{"network ipv6", validConfigJSON(t, func(i, _ map[string]any) { i["network"] = "fd00::/64" }), "IPv4"},
		{"network host bits set", validConfigJSON(t, func(i, _ map[string]any) { i["network"] = "10.8.0.1/24" }), "host bits"},
		{"network too wide", validConfigJSON(t, func(i, _ map[string]any) { i["network"] = "10.0.0.0/8" }), "at least 24"},
		{"network too narrow", validConfigJSON(t, func(i, _ map[string]any) { i["network"] = "10.8.0.0/31" }), "at most 30"},
		{"network injection", validConfigJSON(t, func(i, _ map[string]any) { i["network"] = "10.8.0.0/24\nscript-security 2" }), "network"},
		{"cipher not allowed", validConfigJSON(t, func(i, _ map[string]any) { i["cipher"] = "BF-CBC" }), "cipher"},
		{"cipher injection", validConfigJSON(t, func(i, _ map[string]any) { i["cipher"] = "AES-256-GCM\ncomp-lzo" }), "cipher"},
		{"auth not allowed", validConfigJSON(t, func(i, _ map[string]any) { i["auth"] = "MD5" }), "auth"},
		{"auth injection", validConfigJSON(t, func(i, _ map[string]any) { i["auth"] = "SHA256\ncompress" }), "auth"},
		{"keepalive one number", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "10" }), "keepalive"},
		{"keepalive three numbers", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "10 60 90" }), "keepalive"},
		{"keepalive not numbers", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "10s 60s" }), "keepalive"},
		{"keepalive zero", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "0 60" }), "keepalive"},
		{"keepalive negative", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "10 -1" }), "keepalive"},
		{"keepalive injection", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "10 60\nscript-security 2" }), "keepalive"},
		{"keepalive timeout shorter than interval", validConfigJSON(t, func(i, _ map[string]any) { i["keepalive"] = "60 10" }), "keepalive"},
		{"max_clients negative", validConfigJSON(t, func(i, _ map[string]any) { i["max_clients"] = -1 }), "max_clients"},
		{"max_clients fractional", validConfigJSON(t, func(i, _ map[string]any) { i["max_clients"] = 1.5 }), "max_clients"},
		{"dns not an ip", validConfigJSON(t, func(i, _ map[string]any) { i["dns_servers"] = []any{"not-an-ip"} }), "dns_servers"},
		{"dns hostname", validConfigJSON(t, func(i, _ map[string]any) { i["dns_servers"] = []any{"1.1.1.1", "dns.google"} }), "dns_servers"},
		{"dns injection", validConfigJSON(t, func(i, _ map[string]any) { i["dns_servers"] = []any{"1.1.1.1\nscript-security 2"} }), "dns_servers"},
		{"dns not a list", validConfigJSON(t, func(i, _ map[string]any) { i["dns_servers"] = "1.1.1.1" }), "dns_servers"},
		{"dns item not a string", validConfigJSON(t, func(i, _ map[string]any) { i["dns_servers"] = []any{1} }), "dns_servers"},
		{"redirect_gateway not bool", validConfigJSON(t, func(i, _ map[string]any) { i["redirect_gateway"] = "yes" }), "redirect_gateway"},
		{"mtu too small", validConfigJSON(t, func(i, _ map[string]any) { i["tun_mtu"] = 575 }), "tun_mtu"},
		{"mtu too large", validConfigJSON(t, func(i, _ map[string]any) { i["tun_mtu"] = 9001 }), "tun_mtu"},
		{"mtu fractional", validConfigJSON(t, func(i, _ map[string]any) { i["tun_mtu"] = 1400.5 }), "tun_mtu"},
		{"pki missing", `{"instances":[{"tag":"a","protocol":"udp","port":1194,"network":"10.0.0.0/24"}]}`, "pki"},
		{"pki ca missing", validConfigJSON(t, func(_, p map[string]any) { delete(p, "ca_cert") }), "ca_cert"},
		{"pki key missing", validConfigJSON(t, func(_, p map[string]any) { p["server_key"] = "" }), "server_key"},
		{"pki tls-crypt missing", validConfigJSON(t, func(_, p map[string]any) { p["tls_crypt_key"] = "  " }), "tls_crypt_key"},
		{"pki cert not pem", validConfigJSON(t, func(_, p map[string]any) { p["server_cert"] = "hello" }), "server_cert"},
		{"pki ca wrong block type", validConfigJSON(t, func(_, p map[string]any) { p["ca_cert"] = testPEM("PRIVATE KEY") }), "ca_cert"},
		{"pki key wrong block type", validConfigJSON(t, func(_, p map[string]any) { p["server_key"] = testPEM("CERTIFICATE") }), "server_key"},
		{"pki cert two blocks", validConfigJSON(t, func(_, p map[string]any) { p["server_cert"] = testPEM("CERTIFICATE") + testPEM("CERTIFICATE") }), "server_cert"},
		{"pki cert closes its block early", validConfigJSON(t, func(_, p map[string]any) {
			p["server_cert"] = strings.Replace(testPEM("CERTIFICATE"), "-----END CERTIFICATE-----\n", "", 1) + "</cert>\n<ca>\nfoo\n"
		}), "server_cert"},
		{"pki cert trailing junk", validConfigJSON(t, func(_, p map[string]any) { p["server_cert"] = testPEM("CERTIFICATE") + "script-security 2\n" }), "server_cert"},
		{"pki tls-crypt not a static key", validConfigJSON(t, func(_, p map[string]any) { p["tls_crypt_key"] = testPEM("PRIVATE KEY") }), "tls_crypt_key"},
		{"pki field not a string", validConfigJSON(t, func(_, p map[string]any) { p["ca_cert"] = 1 }), "ca_cert"},
		{"unknown instance field", validConfigJSON(t, func(i, _ map[string]any) { i["script_security"] = 2 }), "script_security"},
		{"unknown top-level field", `{"instances":[` + instA + `],"pki":{},"management":"127.0.0.1 7505"}`, "management"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewConfig(tc.raw)
			if err == nil {
				t.Fatalf("NewConfig accepted %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not name the offending field %q", err, tc.wantErr)
			}
		})
	}
}

func TestNewConfigRejectsOverlappingNetworks(t *testing.T) {
	raw := configJSON(t, instA, `{"tag":"b","protocol":"udp","port":1195,"network":"10.8.0.0/24"}`)
	if _, err := NewConfig(raw); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("two instances on the same network: err = %v, want an overlap error", err)
	}
	// A subnet of another instance's network overlaps too.
	raw = configJSON(t, instA, `{"tag":"b","protocol":"udp","port":1195,"network":"10.8.0.0/25"}`)
	if _, err := NewConfig(raw); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("a subnet inside another instance's network: err = %v, want an overlap error", err)
	}
	// Adjacent networks are fine.
	if _, err := NewConfig(configJSON(t, instA, `{"tag":"b","protocol":"udp","port":1195,"network":"10.9.0.0/24"}`)); err != nil {
		t.Fatalf("adjacent networks rejected: %v", err)
	}
}

func TestNewConfigRejectsDuplicateUDPPorts(t *testing.T) {
	raw := configJSON(t, instA, `{"tag":"b","protocol":"udp","port":1194,"network":"10.9.0.0/24"}`)
	if _, err := NewConfig(raw); err == nil || !strings.Contains(err.Error(), "duplicate port") {
		t.Fatalf("two UDP instances on one port: err = %v, want a duplicate port error", err)
	}
}

func TestNewConfigAcceptsEveryAllowedCipherAndAuth(t *testing.T) {
	for _, cipher := range allowedCiphers {
		for _, auth := range allowedAuths {
			raw := validConfigJSON(t, func(i, _ map[string]any) { i["cipher"] = cipher; i["auth"] = auth })
			cfg, err := NewConfig(raw)
			if err != nil {
				t.Fatalf("cipher %q auth %q rejected: %v", cipher, auth, err)
			}
			if cfg.Instances[0].Cipher != cipher || cfg.Instances[0].Auth != auth {
				t.Fatalf("cipher/auth not preserved: %q %q", cfg.Instances[0].Cipher, cfg.Instances[0].Auth)
			}
		}
	}
	if len(allowedCiphers) != 3 || len(allowedAuths) != 3 {
		t.Fatalf("allow-lists changed size: %v %v", allowedCiphers, allowedAuths)
	}
	if slicesContainsFold(allowedCiphers, "BF-CBC") || slicesContainsFold(allowedCiphers, "DES-CBC") || slicesContainsFold(allowedCiphers, "none") {
		t.Fatal("a weak or disabled cipher is in the allow-list")
	}
	if slicesContainsFold(allowedAuths, "MD5") || slicesContainsFold(allowedAuths, "SHA1") || slicesContainsFold(allowedAuths, "none") {
		t.Fatal("a weak or disabled digest is in the allow-list")
	}
}

func slicesContainsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(item, want) {
			return true
		}
	}
	return false
}

func TestNewConfigNormalisesProtocolCaseAndWhitespace(t *testing.T) {
	raw := validConfigJSON(t, func(i, _ map[string]any) { i["protocol"] = "  TCP " })
	cfg, err := NewConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Instances[0].Protocol != "tcp" {
		t.Fatalf("protocol = %q, want tcp", cfg.Instances[0].Protocol)
	}
}

func TestNewConfigAssignsTunDevicesByTagOrder(t *testing.T) {
	cfg := mustConfig(t, configJSON(t,
		`{"tag":"zeta","protocol":"udp","port":1194,"network":"10.8.0.0/24"}`,
		`{"tag":"alpha","protocol":"udp","port":1195,"network":"10.9.0.0/24"}`))
	// Numbered by sorted tag, so the same set of tags always maps to the same
	// devices whatever order the panel lists them in.
	if cfg.Instances[1].Dev != "tun0" || cfg.Instances[0].Dev != "tun1" {
		t.Fatalf("devices: alpha=%q zeta=%q, want tun0/tun1", cfg.Instances[1].Dev, cfg.Instances[0].Dev)
	}
}

func TestNewConfigRejectsTooManyInstances(t *testing.T) {
	var instances []string
	for i := range maxInstances + 1 {
		instances = append(instances, fmt.Sprintf(`{"tag":"i%02d","protocol":"udp","port":%d,"network":"%d.0.0.0/24"}`, i, 1194+i, 10+i))
	}
	if _, err := NewConfig(configJSON(t, instances...)); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("%d instances: err = %v, want a limit error", maxInstances+1, err)
	}
	// Exactly the limit is accepted.
	if _, err := NewConfig(configJSON(t, instances[:maxInstances]...)); err != nil {
		t.Fatalf("%d instances rejected: %v", maxInstances, err)
	}
}

// realPKI builds a PKI with a genuinely parseable CA and server certificate,
// so the validator is checked against what the panel will really send. The
// server key is returned in the given PEM encoding.
func realPKI(t *testing.T, keyEncoding string) PKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true}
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
	serverTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test-server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	var keyPEM []byte
	switch keyEncoding {
	case "EC PRIVATE KEY":
		der, err := x509.MarshalECPrivateKey(serverKey)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	case "PRIVATE KEY":
		der, err := x509.MarshalPKCS8PrivateKey(serverKey)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	default:
		t.Fatalf("unknown key encoding %q", keyEncoding)
	}
	pemBlock := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return PKI{CACert: pemBlock(caDER), ServerCert: pemBlock(serverDER), ServerKey: string(keyPEM), TLSCryptKey: testTLSCryptKey()}
}

func configJSONWithRealPKI(t *testing.T, pki PKI) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"instances": []any{map[string]any{"tag": "a", "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}},
		"pki":       map[string]any{"ca_cert": pki.CACert, "server_cert": pki.ServerCert, "server_key": pki.ServerKey, "tls_crypt_key": pki.TLSCryptKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The server key arrives in either standard private-key encoding, and the
// certificates as real certificates.
func TestNewConfigAcceptsRealPKIInBothKeyEncodings(t *testing.T) {
	for _, encoding := range []string{"EC PRIVATE KEY", "PRIVATE KEY"} {
		t.Run(encoding, func(t *testing.T) {
			if _, err := NewConfig(configJSONWithRealPKI(t, realPKI(t, encoding))); err != nil {
				t.Fatalf("NewConfig rejected a real %s server key: %v", encoding, err)
			}
		})
	}
}

func TestNewConfigRejectsAMalformedRealPKI(t *testing.T) {
	pki := realPKI(t, "EC PRIVATE KEY")
	cases := map[string]func(p *PKI){
		"certificate as server key": func(p *PKI) { p.ServerKey = p.ServerCert },
		"garbage after the key":     func(p *PKI) { p.ServerKey += "\n stray" },
		"key block is not a key": func(p *PKI) {
			p.ServerKey = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("not a key")}))
		},
		"ca is not a certificate": func(p *PKI) {
			p.CACert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a cert")}))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := pki
			mutate(&bad)
			if _, err := NewConfig(configJSONWithRealPKI(t, bad)); err == nil {
				t.Fatalf("NewConfig accepted %s", name)
			}
		})
	}
}
