package collect

import (
	"context"
	"time"
)

// Input is everything a collection is allowed to observe. Tests build it
// from fixtures. The live CLI uses LiveInput.
type Input struct {
	FS      FS
	Environ []string
	System  System
	Runner  Runner
	Now     time.Time
	Probe   bool
	Lookup  func(ctx context.Context, host string) ([]string, error)
	Ctx     context.Context
}

// System is process identity. UID 0 is a real value, so callers always set
// the fields they care about rather than treating zero as "detect live".
type System struct {
	GOOS     string
	Arch     string
	Machine  string
	Kernel   string
	User     string
	UID      int
	GID      int
	Groups   []int
	Cwd      string
	Umask    int
	Hostname string
}

// Runner executes a tool by host path. It must not use a shell.
type Runner interface {
	Run(ctx context.Context, hostPath string, args []string) (stdout, stderr string, err error)
}

func (in Input) ctx() context.Context {
	if in.Ctx != nil {
		return in.Ctx
	}
	return context.Background()
}

func (in *Input) fs() FS {
	if in.FS == nil {
		in.FS = emptyFS{}
	}
	return in.FS
}
