//go:build !windows

package openvpn

import (
	"os/exec"
	"syscall"
)

// setProcessGroup puts the process in its own group, so a stop signal
// reaches it and nothing else.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: 0}
}
