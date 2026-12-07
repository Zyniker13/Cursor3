package collect

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/report"
)

const maxMounts = 200

func collectHost(fs FS, env map[string]string, sys System) report.Host {
	kernel := strings.TrimSpace(sys.Kernel)
	if kernel == "" {
		if b, errStr := readLimited(fs, "/proc/sys/kernel/osrelease", 4096); errStr == "" {
			kernel = firstLine(string(b))
		}
	}
	family := sys.GOOS
	if family == "" {
		family = "unknown"
	}
	name, id, version, pretty := "", "", "", ""
	if b, errStr := readLimited(fs, "/etc/os-release", 1<<20); errStr == "" {
		name, id, version, pretty = parseOSRelease(b)
	}
	cwd := sys.Cwd
	if cwd != "" {
		cwd = path.Clean(cwd)
	}
	return report.Host{
		Arch:      sys.Arch,
		CI:        detectCI(env),
		Container: detectContainer(fs, env),
		Cwd:       cwd,
		GID:       strconv.Itoa(sys.GID),
		Groups:    formatGroups(sys.Groups),
		Kernel:    kernel,
		Libc:      detectLibc(fs),
		Machine:   sys.Machine,
		Mounts:    collectMounts(fs),
		OS: report.OSInfo{
			Family:     family,
			ID:         id,
			Name:       name,
			PrettyName: pretty,
			Version:    version,
		},
		UID:  strconv.Itoa(sys.UID),
		User: sys.User,
	}
}

func formatGroups(ids []int) []string {
	if len(ids) == 0 {
		return []string{}
	}
	cp := append([]int(nil), ids...)
	sort.Ints(cp)
	out := make([]string, 0, len(cp))
	prev := 0
	seen := false
	for _, id := range cp {
		if seen && id == prev {
			continue
		}
		out = append(out, strconv.Itoa(id))
		prev = id
		seen = true
	}
	return out
}

func parseOSRelease(data []byte) (name, id, version, pretty string) {
	vals := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[k] = unquoteOS(v)
	}
	return vals["NAME"], vals["ID"], vals["VERSION_ID"], vals["PRETTY_NAME"]
}

func unquoteOS(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	v = strings.ReplaceAll(v, `\"`, `"`)
	v = strings.ReplaceAll(v, `\\`, `\`)
	return v
}

func detectLibc(fs FS) string {
	if b, errStr := readLimited(fs, "/proc/self/maps", 4<<20); errStr == "" {
		s := string(b)
		if strings.Contains(s, "ld-musl") || strings.Contains(s, "libc.musl") {
			return "musl"
		}
		if strings.Contains(s, "libc.so.6") || strings.Contains(s, "/libc-2.") {
			return "glibc"
		}
	}
	if _, err := fs.Stat("/etc/alpine-release"); err == nil {
		return "musl"
	}
	return "unknown"
}

func detectContainer(fs FS, env map[string]string) report.Container {
	var signals []string
	add := func(s string) { signals = append(signals, s) }

	cgroup := strings.ToLower(readSmall(fs, "/proc/self/cgroup") + "\n" + readSmall(fs, "/proc/1/cgroup"))
	k8s, podman, docker, containerd, lxc := false, false, false, false, false
	if strings.Contains(cgroup, "kubepods") {
		k8s = true
		add("cgroup:kubepods")
	}
	if strings.Contains(cgroup, "libpod") {
		podman = true
		add("cgroup:libpod")
	}
	if strings.Contains(cgroup, "podman") {
		podman = true
		add("cgroup:podman")
	}
	if strings.Contains(cgroup, "docker") {
		docker = true
		add("cgroup:docker")
	}
	if strings.Contains(cgroup, "containerd") {
		containerd = true
		add("cgroup:containerd")
	}
	if strings.Contains(cgroup, "lxc") {
		lxc = true
		add("cgroup:lxc")
	}
	if exists(fs, "/.dockerenv") {
		docker = true
		add("file:/.dockerenv")
	}
	if exists(fs, "/run/.containerenv") {
		podman = true
		add("file:/run/.containerenv")
	}
	if exists(fs, "/var/run/secrets/kubernetes.io/serviceaccount/token") ||
		exists(fs, "/var/run/secrets/kubernetes.io/serviceaccount") {
		k8s = true
		add("k8s:serviceaccount")
	}
	if strings.TrimSpace(env["KUBERNETES_SERVICE_HOST"]) != "" {
		k8s = true
		add("env:KUBERNETES_SERVICE_HOST")
	}
	genericEnv := false
	switch strings.ToLower(strings.TrimSpace(env["container"])) {
	case "docker":
		docker = true
		add("env:container=docker")
	case "podman":
		podman = true
		add("env:container=podman")
	case "oci":
		genericEnv = true
		add("env:container=oci")
	case "lxc":
		lxc = true
		add("env:container=lxc")
	case "":
	default:
		genericEnv = true
		add("env:container")
	}
	dev := false
	if truthy(env["REMOTE_CONTAINERS"]) {
		dev = true
		add("env:REMOTE_CONTAINERS")
	}
	if truthy(env["DEVCONTAINER"]) {
		dev = true
		add("env:DEVCONTAINER")
	}
	if truthy(env["CODESPACES"]) {
		dev = true
		add("env:CODESPACES")
	}
	if hasUserNS(fs) {
		add("userns")
	}

	runtime := "none"
	switch {
	case k8s:
		runtime = "kubernetes"
	case podman:
		runtime = "podman"
	case docker:
		runtime = "docker"
	case containerd:
		runtime = "containerd"
	case lxc:
		runtime = "lxc"
	case dev:
		runtime = "devcontainer"
	case genericEnv:
		runtime = "container"
	}
	sort.Strings(signals)
	return report.Container{
		Devcontainer: dev,
		InContainer:  runtime != "none",
		Runtime:      runtime,
		Signals:      signals,
	}
}

func hasUserNS(fs FS) bool {
	b, errStr := readLimited(fs, "/proc/self/uid_map", 8192)
	if errStr != "" || len(b) == 0 {
		return false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 3 && fields[0] == "0" && fields[1] == "0" && fields[2] == "4294967295" {
		return false
	}
	return len(fields) >= 3
}

func detectCI(env map[string]string) report.CI {
	type check struct {
		provider string
		signal   string
		ok       bool
	}
	checks := []check{
		{"github_actions", "env:GITHUB_ACTIONS", truthy(env["GITHUB_ACTIONS"])},
		{"gitlab", "env:GITLAB_CI", truthy(env["GITLAB_CI"])},
		{"circleci", "env:CIRCLECI", truthy(env["CIRCLECI"])},
		{"buildkite", "env:BUILDKITE", truthy(env["BUILDKITE"])},
		{"jenkins", "env:JENKINS_URL", env["JENKINS_URL"] != ""},
		{"jenkins", "env:JENKINS_HOME", env["JENKINS_HOME"] != ""},
		{"jenkins", "env:HUDSON_URL", env["HUDSON_URL"] != ""},
		{"travis", "env:TRAVIS", truthy(env["TRAVIS"])},
		{"azure_pipelines", "env:TF_BUILD", truthy(env["TF_BUILD"])},
		{"teamcity", "env:TEAMCITY_VERSION", env["TEAMCITY_VERSION"] != ""},
		{"bitbucket", "env:BITBUCKET_BUILD_NUMBER", env["BITBUCKET_BUILD_NUMBER"] != ""},
		{"bitbucket", "env:BITBUCKET_PIPELINE_UUID", env["BITBUCKET_PIPELINE_UUID"] != ""},
		{"drone", "env:DRONE", truthy(env["DRONE"])},
		{"appveyor", "env:APPVEYOR", truthy(env["APPVEYOR"])},
		{"codebuild", "env:CODEBUILD_BUILD_ID", env["CODEBUILD_BUILD_ID"] != ""},
		{"semaphore", "env:SEMAPHORE", truthy(env["SEMAPHORE"])},
		{"woodpecker", "env:WOODPECKER", truthy(env["WOODPECKER"])},
		{"woodpecker", "env:CI=woodpecker", strings.EqualFold(env["CI"], "woodpecker")},
		{"harness", "env:HARNESS_BUILD_ID", env["HARNESS_BUILD_ID"] != ""},
		{"heroku", "env:HEROKU_TEST_RUN_ID", env["HEROKU_TEST_RUN_ID"] != ""},
		{"buddy", "env:BUDDY", truthy(env["BUDDY"])},
		{"github_codespaces", "env:CODESPACES", truthy(env["CODESPACES"])},
	}
	provider := ""
	var signals []string
	for _, c := range checks {
		if !c.ok {
			continue
		}
		if provider == "" {
			provider = c.provider
		}
		signals = append(signals, c.signal)
	}
	if truthy(env["CI"]) {
		signals = append(signals, "env:CI")
		if provider == "" {
			provider = "generic"
		}
	}
	if provider == "" {
		provider = "none"
	}
	sort.Strings(signals)
	return report.CI{
		InCI:     provider != "none",
		Provider: provider,
		Signals:  signals,
	}
}

func collectMounts(fs FS) []report.Mount {
	b, errStr := readLimited(fs, "/proc/self/mounts", 4<<20)
	if errStr != "" {
		b, errStr = readLimited(fs, "/proc/mounts", 4<<20)
	}
	if errStr != "" || len(b) == 0 {
		return []report.Mount{}
	}
	var out []report.Mount
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitMount(line)
		if len(fields) < 4 {
			continue
		}
		source, target, fstype, opts := fields[0], fields[1], fields[2], fields[3]
		if !notableMount(source, target, fstype) {
			continue
		}
		out = append(out, report.Mount{
			Access: mountAccess(opts),
			Source: source,
			Target: target,
			Type:   fstype,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// MountsTruncated is applied by the caller when the list is capped. collectMounts
// returns the full notable set; Collect caps it.
func capMounts(h *report.Host) {
	if len(h.Mounts) > maxMounts {
		h.Mounts = h.Mounts[:maxMounts]
		h.MountsTruncated = true
	}
}

func splitMount(line string) []string {
	parts := strings.Split(line, " ")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		out = append(out, unescapeOctal(p))
	}
	return out
}

func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			v := (int(s[i+1]-'0') << 6) | (int(s[i+2]-'0') << 3) | int(s[i+3]-'0')
			b.WriteByte(byte(v))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

func mountAccess(opts string) string {
	access := "rw"
	for _, o := range strings.Split(opts, ",") {
		switch o {
		case "ro":
			access = "ro"
		case "rw":
			access = "rw"
		}
	}
	return access
}

func notableMount(source, target, fstype string) bool {
	if target == "/" {
		return true
	}
	switch fstype {
	case "overlay", "aufs", "nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs", "zfs":
		return true
	}
	if strings.HasPrefix(fstype, "fuse") {
		return true
	}
	if target == "/tmp" || target == "/dev/shm" {
		return true
	}
	blob := source + " " + target
	if strings.Contains(blob, "/docker/") || strings.Contains(blob, "/kubelet/") ||
		strings.Contains(blob, "overlay2") || strings.Contains(blob, "/volumes/") {
		return true
	}
	return false
}
