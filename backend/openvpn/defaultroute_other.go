//go:build !linux

package openvpn

// defaultRouteInterface is only implemented on Linux, where OpenVPN runs.
func defaultRouteInterface() string { return "" }
