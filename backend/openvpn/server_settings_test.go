package openvpn

import "testing"

// The server-side settings of an instance that the panel may set, each with
// the bounds the node enforces. They are written into server.conf verbatim
// after validation, so a value OpenVPN would refuse never reaches the file.

func TestNewConfigAcceptsEveryServerSetting(t *testing.T) {
	cfg := mustConfig(t, validConfigJSON(t, func(inst map[string]any, _ map[string]any) {
		inst["client_to_client"] = true
		inst["tcp_nodelay"] = false
		inst["reneg_sec"] = 7200
		inst["sndbuf"] = 393216
		inst["rcvbuf"] = 393216
		inst["verb"] = 4
		inst["tls_version_min"] = "1.2"
		inst["tls_groups"] = []string{"secp384r1", "prime256v1"}
	}))
	got := cfg.Instances[0]
	if !got.ClientToClient || tcpNodelay(got) {
		t.Fatalf("client_to_client/tcp_nodelay = %v/%v, want true/false", got.ClientToClient, tcpNodelay(got))
	}
	if got.RenegSec != 7200 || got.Sndbuf != 393216 || got.Rcvbuf != 393216 || got.Verb != 4 {
		t.Fatalf("reneg_sec/sndbuf/rcvbuf/verb = %d/%d/%d/%d", got.RenegSec, got.Sndbuf, got.Rcvbuf, got.Verb)
	}
	if got.TLSVersionMin != "1.2" || len(got.TLSGroups) != 2 {
		t.Fatalf("tls_version_min/tls_groups = %q/%v", got.TLSVersionMin, got.TLSGroups)
	}
}

func TestNewConfigDefaultsTheServerSettings(t *testing.T) {
	got := mustConfig(t, validConfigJSON(t, func(map[string]any, map[string]any) {})).Instances[0]
	if got.ClientToClient {
		t.Error("client_to_client must be off unless asked: it lets clients reach each other")
	}
	if !tcpNodelay(got) {
		t.Error("tcp_nodelay must be on unless asked: it only lowers latency on tcp")
	}
	if got.RenegSec != 0 || got.Sndbuf != 0 || got.Rcvbuf != 0 {
		t.Errorf("reneg_sec/sndbuf/rcvbuf must be 0 (unset) by default, got %d/%d/%d", got.RenegSec, got.Sndbuf, got.Rcvbuf)
	}
	if got.Verb != defaultVerb || got.TLSVersionMin != "" || got.TLSGroups != nil {
		t.Errorf("verb/tls_version_min/tls_groups = %d/%q/%v, want %d/\"\"/nil", got.Verb, got.TLSVersionMin, got.TLSGroups, defaultVerb)
	}
}

func TestNewConfigRejectsServerSettings(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"client_to_client as a string": func(i map[string]any) { i["client_to_client"] = "yes" },
		"tcp_nodelay as a number":      func(i map[string]any) { i["tcp_nodelay"] = 1 },
		"reneg_sec negative":           func(i map[string]any) { i["reneg_sec"] = -1 },
		"reneg_sec beyond a day":       func(i map[string]any) { i["reneg_sec"] = 86401 },
		"sndbuf too small":             func(i map[string]any) { i["sndbuf"] = 1 },
		"sndbuf too large":             func(i map[string]any) { i["sndbuf"] = 1 << 25 },
		"rcvbuf too large":             func(i map[string]any) { i["rcvbuf"] = 1 << 25 },
		"verb out of range":            func(i map[string]any) { i["verb"] = 12 },
		"verb negative":                func(i map[string]any) { i["verb"] = -1 },
		"tls_version_min unknown":      func(i map[string]any) { i["tls_version_min"] = "1.3-or-1.2" },
		"tls_version_min too old":      func(i map[string]any) { i["tls_version_min"] = "1.0" },
		"tls_groups not a list":        func(i map[string]any) { i["tls_groups"] = "secp384r1" },
		"tls_groups with a bad name":   func(i map[string]any) { i["tls_groups"] = []string{"secp384r1;drop"} },
	} {
		raw := validConfigJSON(t, func(inst map[string]any, _ map[string]any) { mutate(inst) })
		if _, err := NewConfig(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
