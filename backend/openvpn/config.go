package openvpn

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Config is the OpenVPN core configuration the panel sends in Backend.config:
// one or more server instances that share one PKI. The node never generates
// key material; it receives the PKI and embeds it in each instance's config.
type Config struct {
	Instances []*InstanceConfig `json:"instances"`
	PKI       PKI               `json:"pki"`
}

// PKI is the certificate material the panel generated. Each field holds one
// PEM block, embedded inline in the rendered config.
type PKI struct {
	CACert      string `json:"ca_cert"`
	ServerCert  string `json:"server_cert"`
	ServerKey   string `json:"server_key"`
	TLSCryptKey string `json:"tls_crypt_key"`
}

type InstanceConfig struct {
	Tag        string   `json:"tag"`
	Protocol   string   `json:"protocol"`
	Port       int      `json:"port"`
	Network    string   `json:"network"`
	Cipher     string   `json:"cipher,omitempty"`
	Auth       string   `json:"auth,omitempty"`
	Keepalive  string   `json:"keepalive,omitempty"`
	MaxClients int      `json:"max_clients,omitempty"`
	DNSServers []string `json:"dns_servers,omitempty"`
	// RedirectGateway pushes the default route through the tunnel. Off by
	// default: it changes where all of a client's traffic goes.
	RedirectGateway bool `json:"redirect_gateway,omitempty"`
	// TunMTU is left to OpenVPN's default (1500) when 0.
	TunMTU int `json:"tun_mtu,omitempty"`

	// The server-side settings below are written into server.conf as the
	// directives of the same name. Zero and false mean "not written".
	ClientToClient bool `json:"client_to_client,omitempty"`
	// TCPNodelay is a pointer because its default is ON, and a bool cannot
	// tell "off" from "not sent". Nil (an older panel, or the admin leaving
	// it alone) is on: the directive only lowers latency on tcp, and OpenVPN
	// accepts it on udp without effect.
	TCPNodelay *bool `json:"tcp_nodelay,omitempty"`
	// RenegSec, Sndbuf and Rcvbuf are 0 when unset.
	RenegSec int `json:"reneg_sec,omitempty"`
	Sndbuf   int `json:"sndbuf,omitempty"`
	Rcvbuf   int `json:"rcvbuf,omitempty"`
	// Verb is the server's own log level; defaultVerb when unset.
	Verb int `json:"verb,omitempty"`
	// TLSVersionMin and TLSGroups harden the TLS handshake; empty when unset,
	// which leaves OpenVPN's defaults.
	TLSVersionMin string   `json:"tls_version_min,omitempty"`
	TLSGroups     []string `json:"tls_groups,omitempty"`

	// KeepaliveInterval and KeepaliveTimeout are the parsed keepalive pair.
	KeepaliveInterval int
	KeepaliveTimeout  int
	// Dev is the tun device assigned at NewConfig, by tag order.
	Dev string
	// Prefix is the parsed Network.
	Prefix netip.Prefix
}

const (
	defaultCipher    = "AES-256-GCM"
	defaultAuth      = "SHA256"
	defaultKeepalive = "10 60"
	minTunMTU        = 576
	maxTunMTU        = 9000
	// Socket buffers and renegotiation: the bounds OpenVPN and a sane server
	// config stay within.
	minSocketBuffer = 65536
	maxSocketBuffer = 1 << 24
	maxRenegSec     = 86400
	defaultVerb     = 3
	minPrefixBits   = 24 // at least 254 client addresses
	maxPrefixBits   = 30
	maxInstances    = 16
)

// allowedCiphers and allowedAuths are the only values the panel may choose.
// They are written into the config file verbatim after matching exactly, so
// the lists hold modern, authenticated choices only.
var (
	allowedCiphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
	allowedAuths   = []string{"SHA256", "SHA384", "SHA512"}

	validTagPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

	// allowedTLSVersionsMin and allowedTLSGroups are written verbatim after
	// matching exactly. 1.0 and 1.1 are left out on purpose: OpenVPN itself
	// warns they lower security, and the curves are the modern ones OpenSSL
	// knows under these names (an unknown one fails the handshake at run time,
	// which is why it must be refused here).
	allowedTLSVersionsMin = []string{"1.2", "1.3"}
	allowedTLSGroups      = []string{"X25519", "X448", "secp256r1", "secp384r1", "secp521r1", "prime256v1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"}
)

var (
	errEmptyConfig     = errors.New("openvpn config string must not be empty")
	errNotOneObject    = errors.New("openvpn config must contain exactly one JSON object")
	errNoInstances     = errors.New("openvpn config needs at least one instance")
	errTooMany         = fmt.Errorf("openvpn config allows at most %d instances", maxInstances)
	errPKIMissing      = errors.New("openvpn config is missing pki")
	errPkiNotObject    = errors.New("openvpn config field pki must be an object")
	errCACert          = errors.New(`openvpn config field pki.ca_cert must hold exactly one CERTIFICATE block`)
	errServerCert      = errors.New(`openvpn config field pki.server_cert must hold exactly one CERTIFICATE block`)
	errServerKey       = errors.New(`openvpn config field pki.server_key must hold exactly one PRIVATE KEY block`)
	errTLSCryptKey     = errors.New(`openvpn config field pki.tls_crypt_key must hold exactly one OpenVPN Static key V1 block`)
	errNotIPv4CIDR     = errors.New("openvpn config field network must be an IPv4 CIDR such as 10.8.0.0/24")
	errNotIPv4         = errors.New("openvpn config field network must be an IPv4 CIDR (IPv6 is not supported)")
	errHostBits        = errors.New("openvpn config field network must be a network address with no host bits set (10.8.0.0/24, not 10.8.0.1/24)")
	errPrefixTooWide   = fmt.Errorf("openvpn config field network must have at least %d prefix bits", minPrefixBits)
	errPrefixTooNarrow = fmt.Errorf("openvpn config field network must have at most %d prefix bits", maxPrefixBits)
)

// NewConfig decodes and validates the panel's JSON. Every field is checked
// against a fixed shape, and one bad field rejects the whole configuration
// with an error naming it: the node renders these values into a file OpenVPN
// parses, so nothing unvalidated may reach it.
func NewConfig(raw string) (*Config, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errEmptyConfig
	}

	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()

	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return nil, fmt.Errorf("openvpn config: %w", err)
		}
		return nil, fmt.Errorf("failed to decode openvpn config JSON: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("failed to decode trailing openvpn config JSON: %w", err)
		}
		return nil, errNotOneObject
	}

	if len(cfg.Instances) == 0 {
		return nil, errNoInstances
	}
	if len(cfg.Instances) > maxInstances {
		return nil, errTooMany
	}

	tags := make(map[string]struct{}, len(cfg.Instances))
	ports := make(map[int]struct{}, len(cfg.Instances))
	for i, inst := range cfg.Instances {
		if inst == nil {
			return nil, fmt.Errorf("openvpn config: instances[%d] is null", i)
		}
		if err := validateInstance(inst, tags, ports, i); err != nil {
			return nil, err
		}
	}
	if err := checkOverlappingNetworks(cfg.Instances); err != nil {
		return nil, err
	}
	if err := validatePKI(cfg.PKI); err != nil {
		return nil, err
	}
	assignDevices(cfg.Instances)

	return &cfg, nil
}

func validateInstance(inst *InstanceConfig, tags map[string]struct{}, ports map[int]struct{}, index int) error {
	field := func(name string) string { return fmt.Sprintf("openvpn config: instances[%d].%s", index, name) }

	inst.Tag = strings.TrimSpace(inst.Tag)
	if !validTagPattern.MatchString(inst.Tag) {
		return fmt.Errorf("%s must be 1..64 characters from [A-Za-z0-9_.-], got %q", field("tag"), inst.Tag)
	}
	if _, dup := tags[inst.Tag]; dup {
		return fmt.Errorf("openvpn config: duplicate instance tag %q", inst.Tag)
	}
	tags[inst.Tag] = struct{}{}

	inst.Protocol = strings.ToLower(strings.TrimSpace(inst.Protocol))
	if inst.Protocol != "udp" && inst.Protocol != "tcp" {
		return fmt.Errorf("%s must be \"udp\" or \"tcp\", got %q", field("protocol"), inst.Protocol)
	}

	if inst.Port < 1 || inst.Port > 65535 {
		return fmt.Errorf("%s must be an integer between 1 and 65535, got %d", field("port"), inst.Port)
	}
	if _, dup := ports[inst.Port]; dup {
		return fmt.Errorf("openvpn config: duplicate port %d (instance %q)", inst.Port, inst.Tag)
	}
	ports[inst.Port] = struct{}{}

	prefix, err := parseNetwork(inst.Network)
	if err != nil {
		return fmt.Errorf("%s: %s", field("network"), strings.TrimPrefix(err.Error(), "openvpn config field network "))
	}
	inst.Prefix = prefix

	if inst.Cipher = strings.TrimSpace(inst.Cipher); inst.Cipher == "" {
		inst.Cipher = defaultCipher
	}
	if !slices.Contains(allowedCiphers, inst.Cipher) {
		return fmt.Errorf("%s must be one of %s, got %q", field("cipher"), strings.Join(allowedCiphers, ", "), inst.Cipher)
	}

	if inst.Auth = strings.TrimSpace(inst.Auth); inst.Auth == "" {
		inst.Auth = defaultAuth
	}
	if !slices.Contains(allowedAuths, inst.Auth) {
		return fmt.Errorf("%s must be one of %s, got %q", field("auth"), strings.Join(allowedAuths, ", "), inst.Auth)
	}

	if inst.Keepalive = strings.TrimSpace(inst.Keepalive); inst.Keepalive == "" {
		inst.Keepalive = defaultKeepalive
	}
	interval, timeout, err := parseKeepalive(inst.Keepalive)
	if err != nil {
		return fmt.Errorf("%s %w", field("keepalive"), err)
	}
	inst.KeepaliveInterval, inst.KeepaliveTimeout = interval, timeout

	if inst.MaxClients < 0 {
		return fmt.Errorf("%s must not be negative", field("max_clients"))
	}
	if inst.TunMTU != 0 && (inst.TunMTU < minTunMTU || inst.TunMTU > maxTunMTU) {
		return fmt.Errorf("%s must be an integer between %d and %d, got %d", field("tun_mtu"), minTunMTU, maxTunMTU, inst.TunMTU)
	}

	for _, dns := range inst.DNSServers {
		if net.ParseIP(strings.TrimSpace(dns)) == nil {
			return fmt.Errorf("%s holds %q, which is not an IP address", field("dns_servers"), dns)
		}
	}
	return validateServerSettings(inst, field)
}

// validateServerSettings checks the server-side settings that are written
// into server.conf as the directives of the same name: the bounds, and the
// two lists whose values must be known before they are written.
func validateServerSettings(inst *InstanceConfig, field func(string) string) error {
	if inst.RenegSec < 0 || inst.RenegSec > maxRenegSec {
		return fmt.Errorf("%s must be an integer between 0 and %d, got %d", field("reneg_sec"), maxRenegSec, inst.RenegSec)
	}
	for name, value := range map[string]int{"sndbuf": inst.Sndbuf, "rcvbuf": inst.Rcvbuf} {
		if value != 0 && (value < minSocketBuffer || value > maxSocketBuffer) {
			return fmt.Errorf("%s must be an integer between %d and %d, or 0 to leave it to the system, got %d", field(name), minSocketBuffer, maxSocketBuffer, value)
		}
	}
	if inst.Verb < 0 || inst.Verb > 11 {
		return fmt.Errorf("%s must be an integer between 0 and 11, got %d", field("verb"), inst.Verb)
	}
	if v := strings.TrimSpace(inst.TLSVersionMin); v != "" {
		if !slices.Contains(allowedTLSVersionsMin, v) {
			return fmt.Errorf("%s must be one of %s, got %q", field("tls_version_min"), strings.Join(allowedTLSVersionsMin, ", "), v)
		}
		inst.TLSVersionMin = v
	}
	for _, group := range inst.TLSGroups {
		if !slices.Contains(allowedTLSGroups, strings.TrimSpace(group)) {
			return fmt.Errorf("%s holds %q; the known groups are %s", field("tls_groups"), group, strings.Join(allowedTLSGroups, ", "))
		}
	}

	if inst.Verb == 0 {
		inst.Verb = defaultVerb
	}
	return nil
}

// tcpNodelay reports whether tcp-nodelay is written: on unless the admin
// turned it off.
func tcpNodelay(inst *InstanceConfig) bool {
	return inst.TCPNodelay == nil || *inst.TCPNodelay
}

// parseNetwork accepts a proper IPv4 CIDR: a network address with no host
// bits set, wide enough to hold clients.
func parseNetwork(value string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(value)
	addr, err := netip.ParseAddr(trimmed)
	if err == nil && addr.Is6() && !addr.Is4In6() {
		return netip.Prefix{}, errNotIPv4
	}
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil || !prefix.Addr().Is4() {
		if err == nil && !prefix.Addr().Is4() {
			return netip.Prefix{}, errNotIPv4
		}
		return netip.Prefix{}, errNotIPv4CIDR
	}
	if prefix.Masked() != prefix {
		return netip.Prefix{}, errHostBits
	}
	if prefix.Bits() < minPrefixBits {
		return netip.Prefix{}, errPrefixTooWide
	}
	if prefix.Bits() > maxPrefixBits {
		return netip.Prefix{}, errPrefixTooNarrow
	}
	return prefix, nil
}

func parseKeepalive(value string) (interval, timeout int, err error) {
	fields := strings.Fields(value)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("must be two integers \"<interval> <timeout>\", got %q", value)
	}
	values := make([]int, 2)
	for i, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil || n <= 0 {
			return 0, 0, fmt.Errorf("must be two positive integers, got %q", value)
		}
		values[i] = n
	}
	if values[1] < values[0] {
		return 0, 0, fmt.Errorf("timeout %d is shorter than interval %d", values[1], values[0])
	}
	return values[0], values[1], nil
}

func validatePKI(pki PKI) error {
	if err := validateCertificate(pki.CACert, errCACert); err != nil {
		return err
	}
	if err := validateCertificate(pki.ServerCert, errServerCert); err != nil {
		return err
	}
	if err := validatePrivateKey(pki.ServerKey, errServerKey); err != nil {
		return err
	}
	return validateTLSCryptKey(pki.TLSCryptKey, errTLSCryptKey)
}

// singlePEMBlock requires exactly one PEM block and nothing else: the
// renderer embeds the block inside an inline directive such as
// <cert>...</cert>, which ends at the first closing tag, so a second block
// or any trailing text would be read as config directives.
func singlePEMBlock(value string) (*pem.Block, error) {
	rest := []byte(strings.TrimSpace(value))
	block, rest := pem.Decode(rest)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one PEM block or trailing text")
	}
	return block, nil
}

// validateCertificate requires one PEM block that parses as an X.509
// certificate.
func validateCertificate(value string, err error) error {
	block, e := singlePEMBlock(value)
	if e != nil || block.Type != "CERTIFICATE" {
		return err
	}
	if _, e := x509.ParseCertificate(block.Bytes); e != nil {
		return err
	}
	return nil
}

// validatePrivateKey requires one PEM block that parses as a private key,
// in either standard encoding: PKCS#8 ("PRIVATE KEY") or SEC1 for an EC key
// ("EC PRIVATE KEY"). Both are PEM labels openssl writes for a key, and
// OpenVPN loads both.
func validatePrivateKey(value string, err error) error {
	block, e := singlePEMBlock(value)
	if e != nil {
		return err
	}
	switch block.Type {
	case "PRIVATE KEY":
		_, e = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		_, e = x509.ParseECPrivateKey(block.Bytes)
	default:
		return err
	}
	if e != nil {
		return err
	}
	return nil
}

// validateTLSCryptKey requires one OpenVPN Static key V1 block. The format
// is OpenVPN's own, not X.509, so the label is what identifies it.
func validateTLSCryptKey(value string, err error) error {
	block, e := singlePEMBlock(value)
	if e != nil || block.Type != "OpenVPN Static key V1" {
		return err
	}
	return nil
}

// assignDevices gives each instance a tun device, numbered by sorted tag so
// the same set of tags always maps to the same devices whatever order the
// panel lists them in.
func assignDevices(instances []*InstanceConfig) {
	tags := make([]string, 0, len(instances))
	for _, inst := range instances {
		tags = append(tags, inst.Tag)
	}
	slices.Sort(tags)
	for _, inst := range instances {
		inst.Dev = "tun" + strconv.Itoa(slices.Index(tags, inst.Tag))
	}
}

func checkOverlappingNetworks(instances []*InstanceConfig) error {
	for i, a := range instances {
		for _, b := range instances[i+1:] {
			overlaps := a.Prefix.Contains(b.Prefix.Addr()) || b.Prefix.Contains(a.Prefix.Addr())
			if overlaps || a.Prefix == b.Prefix {
				return fmt.Errorf("openvpn config: networks of instances %q and %q overlap", a.Tag, b.Tag)
			}
		}
	}
	return nil
}
