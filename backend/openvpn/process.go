package openvpn

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pasarguard/node/pkg/logstream"
)

const (
	// processStopTimeout is how long stop waits after SIGTERM before it
	// sends SIGKILL.
	processStopTimeout = 5 * time.Second
	// maxProcessLogLine caps one line of openvpn output.
	maxProcessLogLine = 64 * 1024
	// processTailSize is how many recent lines a start error carries.
	processTailSize = 20
)

// osProcess is one running openvpn process, with its output captured into
// the backend's log stream and a short tail kept for start errors.
type osProcess struct {
	cmd      *exec.Cmd
	pid      int
	logs     *logstream.Buffer
	prefix   string
	waitDone chan struct{}

	mu     sync.Mutex
	recent []string
}

// startProcess runs `openvpn --config <path>` in its own process group, so
// stopping it reaches nothing else. Relative-path artifacts go to workDir.
// label prefixes the process's lines in the log stream.
func startProcess(executable, configPath, workDir, label string, logs *logstream.Buffer) (*osProcess, error) {
	cmd := exec.Command(executable, "--config", configPath)
	cmd.Dir = workDir
	setProcessGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start the process: %w", err)
	}

	p := &osProcess{cmd: cmd, pid: cmd.Process.Pid, logs: logs, prefix: "[" + label + "]", waitDone: make(chan struct{})}
	var readers sync.WaitGroup
	readers.Add(2)
	go func() { defer readers.Done(); p.capture(stdout) }()
	go func() { defer readers.Done(); p.capture(stderr) }()
	go func() {
		// Read the output to its end before reaping: os/exec closes the
		// pipes in Wait, which would lose the last lines of a crash.
		readers.Wait()
		_ = cmd.Wait()
		close(p.waitDone)
	}()
	return p, nil
}

func (p *osProcess) capture(pipe io.Reader) {
	reader := bufio.NewReaderSize(pipe, maxProcessLogLine)
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			p.publish(string(line) + " [truncated]")
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = reader.ReadSlice('\n')
			}
			if err != nil {
				return
			}
			continue
		}
		if text := string(line); text != "" {
			p.publish(text)
		}
		if err != nil {
			return
		}
	}
}

func (p *osProcess) publish(line string) {
	line = p.prefix + " " + strings.TrimRight(line, "\r\n")
	if p.logs != nil {
		p.logs.Publish(line)
	}
	p.mu.Lock()
	p.recent = append(p.recent, line)
	if len(p.recent) > processTailSize {
		p.recent = p.recent[len(p.recent)-processTailSize:]
	}
	p.mu.Unlock()
}

// running reports whether the process has not exited yet.
func (p *osProcess) running() bool {
	select {
	case <-p.waitDone:
		return false
	default:
		return true
	}
}

func (p *osProcess) tail(n int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.recent) > n {
		return p.recent[len(p.recent)-n:]
	}
	return p.recent
}

// stop terminates the process group and waits for it, killing it after
// processStopTimeout.
func (p *osProcess) stop() {
	if p == nil || p.pid <= 0 {
		// kill(-0) would signal the node's own whole process group.
		return
	}
	select {
	case <-p.waitDone:
		return
	default:
	}
	_ = syscall.Kill(-p.pid, syscall.SIGTERM)
	select {
	case <-p.waitDone:
	case <-time.After(processStopTimeout):
		log.Printf("openvpn process %d did not exit within %s, killing it", p.pid, processStopTimeout)
		_ = syscall.Kill(-p.pid, syscall.SIGKILL)
		<-p.waitDone
	}
}
