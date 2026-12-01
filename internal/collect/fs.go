package collect

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// FS is the filesystem a collector reads. Paths are absolute virtual Unix
// paths ("/etc/hosts"). HostPath translates one into a path the local runner
// can execute. Tests point DirFS at a fixture root so collectors never touch
// the machine running the tests.
type FS interface {
	ReadFile(name string) ([]byte, error)
	Stat(name string) (os.FileInfo, error)
	Lstat(name string) (os.FileInfo, error)
	Readlink(name string) (string, error)
	ReadDir(name string) ([]os.DirEntry, error)
	HostPath(name string) string
}

// DirFS is a virtual Unix root backed by a host directory. A root of "/" or
// "" reads the real machine.
type DirFS struct {
	Root string
}

func (d DirFS) root() string {
	if d.Root == "" {
		return "/"
	}
	return d.Root
}

// HostPath maps a virtual absolute path onto the host directory.
func (d DirFS) HostPath(name string) string {
	v := virtualPath(name)
	if d.root() == "/" {
		return v
	}
	rel := strings.TrimPrefix(v, "/")
	if rel == "" {
		return d.root()
	}
	return filepath.Join(d.root(), filepath.FromSlash(rel))
}

func (d DirFS) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(d.HostPath(name))
}

func (d DirFS) Stat(name string) (os.FileInfo, error) {
	return os.Stat(d.HostPath(name))
}

func (d DirFS) Lstat(name string) (os.FileInfo, error) {
	return os.Lstat(d.HostPath(name))
}

func (d DirFS) Readlink(name string) (string, error) {
	return os.Readlink(d.HostPath(name))
}

func (d DirFS) ReadDir(name string) ([]os.DirEntry, error) {
	return os.ReadDir(d.HostPath(name))
}

func virtualPath(name string) string {
	if name == "" {
		return "/"
	}
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	return path.Clean(name)
}

// emptyFS fails every lookup. Collect uses it when no filesystem was provided
// so a forgotten fixture cannot accidentally read the live machine.
type emptyFS struct{}

func (emptyFS) ReadFile(string) ([]byte, error)       { return nil, os.ErrNotExist }
func (emptyFS) Stat(string) (os.FileInfo, error)      { return nil, os.ErrNotExist }
func (emptyFS) Lstat(string) (os.FileInfo, error)     { return nil, os.ErrNotExist }
func (emptyFS) Readlink(string) (string, error)       { return "", os.ErrNotExist }
func (emptyFS) ReadDir(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist }
func (emptyFS) HostPath(name string) string           { return virtualPath(name) }
