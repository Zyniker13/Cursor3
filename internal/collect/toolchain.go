package collect

import (
	"context"
	"errors"
	"path"
	"sort"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

type toolSpec struct {
	Name string
	Args []string
}

func toolSpecs() []toolSpec {
	v := func(name string, args ...string) toolSpec {
		if len(args) == 0 {
			args = []string{"--version"}
		}
		return toolSpec{Name: name, Args: args}
	}
	list := []toolSpec{
		v("bun"),
		v("bundle"),
		v("cargo"),
		v("cc"),
		v("clang"),
		v("clang++"),
		v("cmake"),
		v("composer"),
		v("curl"),
		v("deno"),
		v("docker"),
		v("dotnet"),
		v("elixir"),
		v("g++"),
		v("gcc"),
		v("gem"),
		v("git"),
		v("go", "version"),
		v("java", "-version"),
		v("javac", "-version"),
		v("lua", "-v"),
		v("make"),
		v("ninja"),
		v("node"),
		v("npm"),
		v("openssl", "version"),
		v("perl", "-version"),
		v("php"),
		v("pip"),
		v("pip3"),
		v("pkg-config"),
		v("pnpm"),
		v("podman"),
		v("python"),
		v("python3"),
		v("ruby"),
		v("rustc"),
		v("wget"),
		v("yarn"),
		v("zig", "version"),
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

func collectToolchain(in Input) report.Toolchain {
	fs := in.fs()
	var tools []report.Tool
	for _, spec := range toolSpecs() {
		virtual, host, ok := lookup(fs, in.Environ, in.System.GOOS, spec.Name)
		if !ok {
			continue
		}
		tools = append(tools, report.Tool{
			Name:    spec.Name,
			Command: spec.Name + " " + strings.Join(spec.Args, " "),
			Path:    virtual,
			Version: toolVersion(in.ctx(), in.Runner, host, spec.Args),
		})
	}
	return report.Toolchain{Tools: tools}
}

func lookup(fs FS, environ []string, goos, name string) (virtual, host string, ok bool) {
	env := envMap(environ)
	sep := ":"
	if goos == "windows" {
		sep = ";"
	}
	names := []string{name}
	if goos == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		names = append(names, name+".exe")
	}
	for _, dir := range strings.Split(env["PATH"], sep) {
		if dir == "" || !path.IsAbs(dir) {
			// Empty and relative PATH entries are preserved in the report but
			// not searched. Searching the current directory would make the
			// tool list depend on where the command was launched.
			continue
		}
		for _, n := range names {
			virtual = path.Clean(path.Join(dir, n))
			st, err := fs.Stat(virtual)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			if goos != "windows" && st.Mode()&0o111 == 0 {
				continue
			}
			return virtual, fs.HostPath(virtual), true
		}
	}
	return "", "", false
}

func toolVersion(ctx context.Context, runner Runner, host string, args []string) string {
	if runner == nil {
		return "error:no_runner"
	}
	stdout, stderr, err := runner.Run(ctx, host, args)
	line := firstLine(stdout)
	if line == "" {
		line = firstLine(stderr)
	}
	if line != "" {
		// Classify the full line. Capping first can split a token, PEM, or
		// credential URL so the stored prefix no longer matches a secret pattern.
		line = redact.Apply("", line)
		if !redact.IsRedactedPlaceholder(line) && len(line) > 200 {
			line = line[:200] + "..."
		}
		return line
	}
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "error:timeout"
	}
	return "error:failed"
}
