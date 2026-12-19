//go:build windows

package openvpn

import "os/exec"

// setProcessGroup is a no-op: Windows has no process groups in the unix
// sense, and stop falls back to killing the process alone.
func setProcessGroup(*exec.Cmd) {}
