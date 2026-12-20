//go:build linux

package openvpn

import (
	"os"
	"strings"
)

// tunDevicesIn lists the tun interfaces in netDir, the interface directory
// /sys/class/net is. Only names tunN count: WireGuard's wg0 and the rest are
// not tun devices.
func tunDevicesIn(netDir string) map[string]struct{} {
	entries, err := os.ReadDir(netDir)
	if err != nil {
		return nil
	}
	devices := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if name := entry.Name(); isTunDevice(name) {
			devices[name] = struct{}{}
		}
	}
	return devices
}

// isTunDevice says whether name is a tun interface: "tun" followed by digits.
func isTunDevice(name string) bool {
	digits, ok := strings.CutPrefix(name, "tun")
	if !ok || digits == "" {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// existingTunDevices lists the tun interfaces this server has right now.
func existingTunDevices(netDir string) map[string]struct{} {
	return tunDevicesIn(netDir)
}
