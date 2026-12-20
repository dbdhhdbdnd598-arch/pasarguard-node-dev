package openvpn

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// prefixNetmask is the dotted netmask of a validated IPv4 prefix, the form
// OpenVPN's server directive takes (10.8.0.0 255.255.255.0).
func prefixNetmask(prefix netip.Prefix) string {
	bits := prefix.Bits()
	var mask [4]byte
	for i := range mask {
		n := min(max(bits-8*i, 0), 8)
		mask[i] = byte(0xFF << (8 - n))
	}
	return netip.AddrFrom4(mask).String()
}

// serverConfigVersion is the verbosity OpenVPN logs at when the admin set
// none. 3 shows connection outcomes without per-packet noise.
const serverConfigVersion = 3

// serverVerb is the log level written into the config: the one the admin
// set, else serverConfigVersion.
func serverVerb(inst *InstanceConfig) int {
	if inst.Verb > 0 {
		return inst.Verb
	}
	return serverConfigVersion
}

var errUnvalidatedInstance = errors.New("openvpn: instance was not produced by NewConfig")

// RenderInstance writes the complete OpenVPN server config for one instance.
// Everything the process needs is in this one file: the four PKI blocks are
// inline, the management interface is a unix socket protected by a password
// file, and the temporary directory is the instance's own. The password itself
// is never in this text.
//
// No compression directive is ever written (VORACLE), nor script-security or
// client-config-dir: clients are authenticated and configured only through
// the management interface.
func RenderInstance(inst *InstanceConfig, pki PKI, managementSocket, managementPasswordFile, tmpDir, dev string) (string, error) {
	if inst == nil || !inst.Prefix.IsValid() || inst.Dev == "" {
		return "", errUnvalidatedInstance
	}
	if err := validatePKI(pki); err != nil {
		return "", err
	}

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("proto %s", inst.Protocol)
	line("port %d", inst.Port)
	line("dev %s", dev)
	line("topology subnet")
	line("server %s %s", inst.Prefix.Addr(), prefixNetmask(inst.Prefix))
	line("keepalive %d %d", inst.KeepaliveInterval, inst.KeepaliveTimeout)
	line("cipher %s", inst.Cipher)
	line("auth %s", inst.Auth)
	// Server mode asks for Diffie-Hellman parameters unless told otherwise.
	// The PKI carries none, and TLS negotiates an ephemeral key exchange on
	// its own, so classic DH is not used.
	line("dh none")

	if inst.MaxClients > 0 {
		line("max-clients %d", inst.MaxClients)
	}
	if inst.TunMTU > 0 {
		line("tun-mtu %d", inst.TunMTU)
	}

	// The server-side settings, each as the directive of the same name and
	// only when set. tcp-nodelay is written unless the admin turned it off.
	if inst.ClientToClient {
		line("client-to-client")
	}
	if tcpNodelay(inst) {
		line("tcp-nodelay")
	}
	if inst.RenegSec > 0 {
		line("reneg-sec %d", inst.RenegSec)
	}
	if inst.Sndbuf > 0 {
		line("sndbuf %d", inst.Sndbuf)
	}
	if inst.Rcvbuf > 0 {
		line("rcvbuf %d", inst.Rcvbuf)
	}
	if inst.TLSVersionMin != "" {
		line("tls-version-min %s", inst.TLSVersionMin)
	}
	if len(inst.TLSGroups) > 0 {
		line("tls-groups %s", strings.Join(inst.TLSGroups, ":"))
	}
	if inst.RedirectGateway {
		line(`push "redirect-gateway def1 bypass-dhcp"`)
	}
	for _, dns := range inst.DNSServers {
		line(`push "dhcp-option DNS %s"`, strings.TrimSpace(dns))
	}

	line("management %s unix %s", managementSocket, managementPasswordFile)
	// OpenVPN writes a temporary file while starting up, in TMPDIR or /tmp.
	// Wherever that is not writable (a unit with ProtectSystem=strict and no
	// PrivateTmp, a container with a read-only /tmp) it gives up before the
	// management socket exists, and the node sees only a process that keeps
	// dying. The instance directory is writable wherever the node can write
	// this config, so the process never depends on the system's /tmp.
	line("tmp-dir %s", tmpDir)
	line("management-client-auth")
	line("verify-client-cert none")
	line("username-as-common-name")

	line("<ca>")
	b.WriteString(pki.CACert)
	line("</ca>")
	line("<cert>")
	b.WriteString(pki.ServerCert)
	line("</cert>")
	line("<key>")
	b.WriteString(pki.ServerKey)
	line("</key>")
	line("<tls-crypt>")
	b.WriteString(pki.TLSCryptKey)
	line("</tls-crypt>")

	line("verb %d", serverVerb(inst))
	return b.String(), nil
}
