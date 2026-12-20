//go:build linux

package openvpn

import (
	"os"
	"path/filepath"
	"testing"
)

// existingTunDevices reads what the system actually has, the way the backend
// will on a real server: /sys/class/net.
func TestExistingTunDevicesReadsSysClassNet(t *testing.T) {
	netDir := t.TempDir()
	for _, name := range []string{"eth0", "tun7"} {
		if err := os.Mkdir(filepath.Join(netDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := tunDevicesIn(filepath.Join(netDir))
	if _, ok := got["tun7"]; !ok {
		t.Fatalf("tun devices = %v, want it to contain tun7", got)
	}
	if _, ok := got["eth0"]; ok {
		t.Fatalf("tun devices = %v, must not contain eth0", got)
	}
}
