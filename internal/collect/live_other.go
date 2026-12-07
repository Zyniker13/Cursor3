//go:build !linux

package collect

import (
	"os"
	"os/user"
	"runtime"
	"time"
)

// LiveInput reads the machine the process is running on. Kernel and machine
// strings come from Go's view of the process on non-Linux systems.
func LiveInput() Input {
	cwd, _ := os.Getwd()
	hostname, _ := os.Hostname()
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	groups, _ := os.Getgroups()
	return Input{
		FS:      DirFS{Root: "/"},
		Environ: os.Environ(),
		System: System{
			GOOS:     runtime.GOOS,
			Arch:     runtime.GOARCH,
			Machine:  runtime.GOARCH,
			User:     name,
			UID:      os.Getuid(),
			GID:      os.Getgid(),
			Groups:   groups,
			Cwd:      cwd,
			Umask:    0o022,
			Hostname: hostname,
		},
		Runner: ExecRunner{Timeout: 2 * time.Second},
		Now:    time.Now().UTC(),
	}
}
