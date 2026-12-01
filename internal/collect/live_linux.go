//go:build linux

package collect

import (
	"os"
	"os/user"
	"runtime"
	"syscall"
	"time"
)

// LiveInput reads the machine the process is running on.
func LiveInput() Input {
	return Input{
		FS:      DirFS{Root: "/"},
		Environ: os.Environ(),
		System:  detectSystem(),
		Runner:  ExecRunner{Timeout: 2 * time.Second},
		Now:     time.Now().UTC(),
	}
}

func detectSystem() System {
	cwd, _ := os.Getwd()
	hostname, _ := os.Hostname()
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	groups, _ := os.Getgroups()
	kernel, machine := unameReleaseMachine()
	return System{
		GOOS:     runtime.GOOS,
		Arch:     runtime.GOARCH,
		Machine:  machine,
		Kernel:   kernel,
		User:     name,
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Groups:   groups,
		Cwd:      cwd,
		Umask:    currentUmask(),
		Hostname: hostname,
	}
}

func currentUmask() int {
	old := syscall.Umask(0)
	syscall.Umask(old)
	return old
}

func unameReleaseMachine() (string, string) {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "", ""
	}
	return cstr(u.Release[:]), cstr(u.Machine[:])
}

func cstr(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
