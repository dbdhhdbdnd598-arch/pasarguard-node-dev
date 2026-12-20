//go:build !linux

package openvpn

// existingTunDevices has nothing to list off Linux, where the backend does not
// run: the numbered names are then used as they are.
func existingTunDevices(string) map[string]struct{} {
	return nil
}
