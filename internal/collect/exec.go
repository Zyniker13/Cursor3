package collect

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// ExecRunner runs a binary with a timeout, a closed stdin, and capped output.
type ExecRunner struct {
	Timeout time.Duration
}

func (e ExecRunner) Run(ctx context.Context, hostPath string, args []string) (string, string, error) {
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, hostPath, args...)
	cmd.WaitDelay = time.Second
	var stdout, stderr limitedBuffer
	stdout.max = 64 * 1024
	stderr.max = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if cctx.Err() == context.DeadlineExceeded {
		return stdout.String(), stderr.String(), context.DeadlineExceeded
	}
	return stdout.String(), stderr.String(), err
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
	n   int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.max <= 0 {
		l.max = 64 * 1024
	}
	remain := l.max - l.n
	if remain > 0 {
		if len(p) > remain {
			_, _ = l.buf.Write(p[:remain])
			l.n += remain
		} else {
			_, _ = l.buf.Write(p)
			l.n += len(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string { return l.buf.String() }
