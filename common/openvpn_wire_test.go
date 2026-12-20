package common

import (
	"encoding/hex"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// goldenTelegramUserHex is a Telegram-only user as serialized by the node
// before the OpenVPN fields existed. It pins mtproto = 8 on the wire: a Telegram
// user must serialize to these exact bytes whatever is added to Proxy later.
const goldenTelegramUserHex = "0a1374672d75736572406578616d706c652e636f6d124a42480a20303132333435363738396162636465663031323334353637383961626364656612206665646362613938373635343332313066656463626139383736353433323130180320021a0a74672d696e626f756e64"

func goldenTelegramUser() *User {
	return &User{
		Email: "tg-user@example.com",
		Proxies: &Proxy{Mtproto: &Mtproto{
			Secret:       "0123456789abcdef0123456789abcdef",
			UserAdTag:    "fedcba9876543210fedcba9876543210",
			MaxTcpConns:  3,
			MaxUniqueIps: 2,
		}},
		Inbounds: []string{"tg-inbound"},
	}
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	data, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

// TestTelegramUserBytesAreUnchanged: the bytes a Telegram user serializes to
// before and after OpenVPN was added must be identical. The panel's Telegram
// proxy is in production; any drift here breaks it.
func TestTelegramUserBytesAreUnchanged(t *testing.T) {
	got := mustMarshal(t, goldenTelegramUser())

	want, err := hex.DecodeString(goldenTelegramUserHex)
	if err != nil {
		t.Fatalf("fixture is not hex: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("a Telegram user no longer serializes to its recorded bytes.\n got %x\nwant %x", got, want)
	}
}

// TestOpenVpnUserDecodesIntoItsOwnField: an OpenVPN user and a Telegram user
// are two different Proxy fields, so neither ever reads as the other.
func TestOpenVpnUserDecodesIntoItsOwnField(t *testing.T) {
	openvpnUser := &User{
		Email:    "vpn@example.com",
		Proxies:  &Proxy{OpenVpn: &OpenVpnUser{Username: "vpnuser", Password: "vpnpass", MaxConcurrentConnections: 2}},
		Inbounds: []string{"ovpn-in"},
	}
	data := mustMarshal(t, openvpnUser)

	decoded, err := unmarshalUser(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.GetProxies().GetMtproto() != nil {
		t.Fatalf("an OpenVPN user decoded as a Telegram user: %v", decoded.GetProxies().GetMtproto())
	}
	vpn := decoded.GetProxies().GetOpenVpn()
	if vpn == nil {
		t.Fatal("an OpenVPN user did not decode as an OpenVPN user")
	}
	if vpn.GetUsername() != "vpnuser" || vpn.GetPassword() != "vpnpass" || vpn.GetMaxConcurrentConnections() != 2 {
		t.Fatalf("OpenVPN user round trip = %v", vpn)
	}
	if !strings.Contains(string(data), "mtproto") {
		t.Log("no mtproto marker in an OpenVPN user's bytes (expected)")
	}
}

// TestTelegramUserDoesNotDecodeAsOpenVpn is the other half of the same guarantee.
func TestTelegramUserDoesNotDecodeAsOpenVpn(t *testing.T) {
	decoded, err := unmarshalUser(mustMarshal(t, goldenTelegramUser()))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.GetProxies().GetOpenVpn() != nil {
		t.Fatalf("a Telegram user decoded as an OpenVPN user: %v", decoded.GetProxies().GetOpenVpn())
	}
	if decoded.GetProxies().GetMtproto() == nil {
		t.Fatal("a Telegram user lost its mtproto field")
	}
}

// TestBackendTypeNumbers: MTPROTO keeps 2 and OPEN_VPN takes the next free value, 3.
func TestBackendTypeNumbers(t *testing.T) {
	if got := BackendType(2); got != BackendType_MTPROTO || got.String() != "MTPROTO" {
		t.Fatalf("BackendType(2) = %v (%s), want MTPROTO", got, got.String())
	}
	if got := BackendType(3); got != BackendType_OPEN_VPN || got.String() != "OPEN_VPN" {
		t.Fatalf("BackendType(3) = %v (%s), want OPEN_VPN", got, got.String())
	}
	// The open enum type keeps its name map; an unknown value prints as a number.
	for number, name := range map[BackendType]string{0: "XRAY", 1: "WIREGUARD", 2: "MTPROTO", 3: "OPEN_VPN"} {
		if BackendType_name[int32(number)] != name {
			t.Fatalf("BackendType %d is named %q, want %q", number, BackendType_name[int32(number)], name)
		}
	}
	if len(BackendType_value) != 4 {
		t.Fatalf("BackendType has %d named values, want 4: %v", len(BackendType_value), BackendType_value)
	}
}

// TestProxyFieldNumbersOnTheWire reads the field tags straight out of the bytes:
// mtproto is tag 0x42 (field 8, length-delimited) and open_vpn is tag 0x4a (field 9).
func TestProxyFieldNumbersOnTheWire(t *testing.T) {
	telegram := mustMarshal(t, &Proxy{Mtproto: &Mtproto{Secret: "ab"}})
	openvpn := mustMarshal(t, &Proxy{OpenVpn: &OpenVpnUser{Username: "u"}})

	if telegram[0] != 0x42 {
		t.Fatalf("mtproto serializes with tag %#02x, want 0x42 (field 8)", telegram[0])
	}
	if openvpn[0] != 0x4a {
		t.Fatalf("open_vpn serializes with tag %#02x, want 0x4a (field 9)", openvpn[0])
	}
}

func unmarshalUser(data []byte) (*User, error) {
	var u User
	if err := proto.Unmarshal(data, &u); err != nil {
		return nil, err
	}
	return &u, nil
}
