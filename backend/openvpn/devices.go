package openvpn

import (
	"path/filepath"
	"strconv"
)

// pickTunDevices names count tun devices that no other process on this server
// holds. The config numbers an instance's files tun0, tun1 by tag order, and
// with one node per server the devices keep those names. A second node on the
// same server would otherwise ask for tun0 as well, and OpenVPN stops at once
// with "Device or resource busy". The numbered names are tried first, so
// nothing changes for a node that has the server to itself; a name in use is
// skipped for the next free one.
//
// netDir is /sys/class/net on a server; a test passes its own directory. When
// it cannot be read, the numbered names are returned as they are: a start
// must not fail over a directory, and OpenVPN reports a busy device itself.
func pickTunDevices(netDir string, count int, existing func(string) map[string]struct{}) []string {
	taken := existing(netDir)
	if taken == nil {
		taken = make(map[string]struct{}, count)
	}
	devices := make([]string, 0, count)
	next := 0
	for range count {
		for {
			name := "tun" + strconv.Itoa(next)
			next++
			if _, inUse := taken[name]; !inUse {
				devices = append(devices, name)
				taken[name] = struct{}{}
				break
			}
		}
	}
	return devices
}

// sysClassNet is where Linux lists its network interfaces.
var sysClassNet = filepath.Join("/sys", "class", "net")
