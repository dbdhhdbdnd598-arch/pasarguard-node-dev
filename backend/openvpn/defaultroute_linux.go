//go:build linux

package openvpn

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
)

// defaultRouteInterface is the interface the IPv4 default route uses, which
// is where client traffic leaves: `ip -j route show default`, else
// /proc/net/route. Empty when neither answers; the caller then logs it.
func defaultRouteInterface() string {
	if out, err := exec.Command("ip", "-4", "-j", "route", "show", "default").Output(); err == nil {
		var routes []struct {
			Dev string `json:"dev"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out), &routes); err == nil && len(routes) > 0 {
			if dev := strings.TrimSpace(routes[0].Dev); dev != "" {
				return dev
			}
		}
	}
	if out, err := os.ReadFile("/proc/net/route"); err == nil {
		if iface, ok := parseDefaultInterface(out); ok {
			return iface
		}
	}
	return ""
}

// parseDefaultInterface reads the interface of the default route from
// /proc/net/route, whose default rows carry destination 00000000.
func parseDefaultInterface(data []byte) (string, bool) {
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) < 2 || fields[0] == "Iface" {
			continue
		}
		if fields[1] == "00000000" {
			return fields[0], true
		}
	}
	return "", false
}
