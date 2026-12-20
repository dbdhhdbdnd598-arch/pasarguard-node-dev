package openvpn

import (
	"os"
	"path/filepath"
	"testing"
)

// Two PasarGuard nodes on one server each number their devices from tun0, so
// the second one's first instance asks for a tun another process owns:
// "Cannot ioctl TUNSETIFF tun0: Device or resource busy". The device is
// therefore picked from the interfaces that are free, never by index alone.
func TestPickFreeTunDevicesSkipsInterfacesInUse(t *testing.T) {
	netDir := t.TempDir()
	for _, name := range []string{"eth0", "lo", "tun0", "tun1", "wg0"} {
		if err := os.Mkdir(filepath.Join(netDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := pickTunDevices(netDir, 3, existingTunDevices)
	want := []string{"tun2", "tun3", "tun4"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("devices = %v, want %v (tun0 and tun1 are taken by another node)", got, want)
		}
	}
}

// With nothing taken, the devices are the ones the config numbered, so one
// node on a server keeps naming them tun0, tun1 as before.
func TestPickFreeTunDevicesKeepsTheNumberedOnesWhenFree(t *testing.T) {
	netDir := t.TempDir()
	got := pickTunDevices(netDir, 2, existingTunDevices)
	if got[0] != "tun0" || got[1] != "tun1" {
		t.Fatalf("devices = %v, want [tun0 tun1]", got)
	}
}

// If the list of interfaces cannot be read, the numbered names are used
// rather than failing a start over a directory.
func TestPickTunDevicesFallsBackToNumberedNames(t *testing.T) {
	got := pickTunDevices(filepath.Join(t.TempDir(), "missing"), 2, func(string) map[string]struct{} { return nil })
	if got[0] != "tun0" || got[1] != "tun1" {
		t.Fatalf("devices = %v, want [tun0 tun1]", got)
	}
}
