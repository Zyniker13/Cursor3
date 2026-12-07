# Cursor3

`fingerprint` is one command that writes a stable, diffable report of the
environment a test actually ran in. Run it on a laptop, in CI, and inside a
container, then diff the reports.

The project under test does not need to change package managers. Not Nix, not
Devbox, and not a repo-wide toolchain migration. `fingerprint` only inspects
what is already installed and writes a file you can diff.

## Install

Requires Go 1.22 or newer. From this repository:

```bash
go build -o fingerprint ./cmd/fingerprint
```

Or run it without installing:

```bash
go run ./cmd/fingerprint --json --out env.json
```

## Usage

```text
fingerprint [flags]
fingerprint diff [flags] <left.json> <right.json>
```

| Flag | Meaning |
| --- | --- |
| _(default)_ | Line-oriented text report on stdout |
| `--json` | Canonical pretty JSON (sorted keys, trailing newline) |
| `--out <file>` | Write the report or diff to a file instead of stdout |
| `--section <names>` | Comma-separated filter: `toolchain`, `environment`, `locale`, `certificates`, `dns`, `host`, `volatile` |
| `--probe` | Add a live DNS lookup of `example.com` under the volatile block |
| `diff --include-volatile` | Also compare hostname, capture time, and the DNS probe |
| `diff --section volatile` | Compare only the volatile block |

Exit codes: `0` on success, including a diff that found differences. `2` on
usage errors, unreadable files, or JSON that is not a fingerprint report.
A tool that is not installed is not an error.

## Report sections

1. **Toolchain.** `node`, `npm`, `pnpm`, `yarn`, `bun`, `deno`, `python`,
   `python3`, `pip`, `pip3`, `ruby`, `gem`, `bundle`, `go`, `rustc`, `cargo`,
   `java`, `javac`, `gcc`, `g++`, `clang`, `clang++`, `cc`, `make`, `cmake`,
   `ninja`, `pkg-config`, `php`, `perl`, `composer`, `dotnet`, `elixir`,
   `lua`, `zig`, `git`, `docker`, `podman`, `openssl`, `curl`, and `wget`.
   Each installed tool records the command used to read the version, the
   version line, and the absolute path. Missing tools are omitted.
2. **Environment.** Every variable, sorted by name. `PATH` is also stored as
   a list in its original order, including empty entries. It is not sorted.
3. **Locale.** `LANG`, `LC_*`, timezone (`TZ`, then the `/etc/localtime`
   target, then `/etc/timezone`), encoding, and umask.
4. **Certificates.** System trust-store path, count, and SHA-256 fingerprints
   plus subjects of CA certificates. Custom trust settings are recorded for
   `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`,
   `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, and
   `GIT_SSL_CAPATH`. The report never contains a PEM body or a private key.
5. **DNS.** `resolv.conf` nameservers (order preserved), search domains,
   options, the `nsswitch.conf` `hosts` line, and `/etc/hosts` entries
   (comments skipped, entries sorted). The default report does not make live
   lookups.
6. **Host.** OS, kernel, architecture, libc (`glibc` or `musl`), user, uid,
   gid, supplementary groups, working directory, notable mounts (root,
   overlay, network and fuse filesystems, `/tmp`, `/dev/shm`, Docker and
   Kubernetes volumes), and container versus CI detection.

Container signals include `/.dockerenv`, `/run/.containerenv`, cgroup
markers (`docker`, `podman`, `libpod`, `kubepods`, `containerd`, `lxc`), a
non-identity user namespace, and `KUBERNETES_SERVICE_HOST`. A Kubernetes
service-account token is detected by presence only and is never read.
Dev Containers and Codespaces are recognized from their environment
variables.

CI providers: GitHub Actions, GitLab, CircleCI, Buildkite, Jenkins, Travis,
Azure Pipelines, TeamCity, Bitbucket Pipelines, Drone, AppVeyor, CodeBuild,
Semaphore, Woodpecker, Harness, Heroku CI, Buddy, GitHub Codespaces, and a
generic `CI=true`.

### Volatile block

`hostname` and `captured_at` live only here. `--probe` adds
`volatile.dns_probe`. `fingerprint diff` ignores this block unless you pass
`--include-volatile` or `--section volatile`.

The stable fingerprint is `sha256:` of the canonical compact JSON of
`schema_version` plus the stable sections. Two runs in the same environment,
from the same working directory, produce the same fingerprint. The hash
includes the working directory, `PATH`, and the rest of the environment,
because those are real reasons a test passes in one place and fails in
another. It does not include the capture time or the hostname.

## Redaction

Values are replaced before they are stored. A redacted value looks like
`<redacted len=24 sha256:040adb19>`: the original byte length and the first
8 hex characters of SHA-256. The secret itself is never written.

Names are treated as secret when they contain `TOKEN`, `SECRET`, `PASSWORD`,
`CREDENTIAL`, `PRIVATE`, `SESSION`, `COOKIE`, `DATABASE_URL`, connection
strings, or a `KEY` / `PAT` / `PWD` component (`API_KEY` is redacted,
`KEYBOARD` is not). Values are also redacted when they match AWS access key
IDs, GitHub / GitLab / npm tokens, JWTs, PEM blocks, Bearer tokens, or URLs
with embedded passwords. PEM data is never dumped, including certificate
PEMs that show up in an environment variable. Diff output runs the same
checks again so a hand-edited report cannot print a recognized secret.

## Diff a laptop, CI, and a container

```bash
# laptop
fingerprint --json --out laptop.json

# CI job, using the toolchain the job already has
fingerprint --json --out ci.json
# upload ci.json as a build artifact

# the container image the tests already use
docker run --rm -v "$PWD":/work -w /work golang:1.22 \
  go run ./cmd/fingerprint --json --out container.json

fingerprint diff laptop.json ci.json
fingerprint diff laptop.json container.json
```

`fingerprint diff` prints a categorized change list and short likely-cause
hints. Hints cover toolchain version mismatches, a missing tool, `PATH`
order, locale and timezone, the CA store, DNS, user/uid, container versus
host, the CI provider, libc, architecture, working directory, the root
filesystem, and the kernel.

## Example

Text report, trimmed from a fixture run (a developer laptop with a redacted
`GITHUB_TOKEN`):

```text
fingerprint=sha256:a0da0348bc749b285e025c4b02be6d51cac92443428d3026bf3c3dfb5d5e4995
schema_version=1

# toolchain
toolchain.count=3
toolchain.tool[git].command=git --version
toolchain.tool[git].path=/usr/bin/git
toolchain.tool[git].version=git version 2.43.0
toolchain.tool[go].command=go version
toolchain.tool[go].path=/usr/local/go/bin/go
toolchain.tool[go].version=go version go1.22.2 linux/amd64
toolchain.tool[node].command=node --version
toolchain.tool[node].path=/usr/bin/node
toolchain.tool[node].version=v20.11.0

# environment
environment.path.count=3
environment.path[0]=/home/dev/.local/bin
environment.path[1]=/usr/local/go/bin
environment.path[2]=/usr/bin
environment.var[GITHUB_TOKEN]=<redacted len=24 sha256:040adb19>
environment.var[LANG]=en_US.UTF-8
environment.var[TZ]=America/New_York

# locale
locale.encoding=UTF-8
locale.lang=en_US.UTF-8
locale.localtime_target=/usr/share/zoneinfo/America/New_York
locale.timezone=America/New_York
locale.umask=0022

# certificates
certificates.count=1
certificates.kind=bundle
certificates.store_path=/etc/ssl/certs/ca-certificates.crt
certificates.cert[sha256:436275a7c6dfe5e68af96e5b0cf7887f75860ab205d20d24d1d180c3ce866fe1].subject=CN=Laptop Root,O=Fingerprint Test

# dns
dns.nameserver[0]=192.168.1.1
dns.nameserver[1]=192.168.1.2
dns.search[0]=home.arpa
dns.nsswitch_hosts=files mdns4_minimal [NOTFOUND=return] dns
dns.host[127.0.0.1]=localhost

# host
host.arch=amd64
host.kernel=6.8.12
host.libc=glibc
host.user=dev
host.uid=1000
host.gid=1000
host.cwd=/home/dev/project
host.ci.provider=none
host.container.runtime=none
host.mount[0].target=/
host.mount[0].type=ext4

# volatile
volatile.captured_at=2026-01-02T03:04:05Z
volatile.hostname=laptop
```

`--json` emits the same data with object keys sorted at every level. A
section filter changes what is printed. It does not change `fingerprint`.

The same fixture compared with a GitHub Actions Alpine container:

```text
left_fingerprint=sha256:a0da0348bc749b285e025c4b02be6d51cac92443428d3026bf3c3dfb5d5e4995
right_fingerprint=sha256:854ea23b9c11fa0b610c4b37560650b65109fd2f16647a1fdbf9e326c481e8dc
volatile_ignored=true

# toolchain
~ toolchain.tool[go].version: go version go1.22.2 linux/amd64 -> go version go1.21.0 linux/amd64
- toolchain.tool[node]: path=/usr/bin/node version=v20.11.0

# environment
~ environment.path: /home/dev/.local/bin|/usr/local/go/bin|/usr/bin -> /usr/bin|/bin

# locale
~ locale.timezone: America/New_York -> UTC

# host
~ host.container.runtime: none -> docker
~ host.ci.provider: none -> github_actions
~ host.libc: glibc -> musl
~ host.user: dev -> runner

# likely_causes
- missing tool: node is present only on the left (/usr/bin/node). A test that runs node fails in the environment where it is not installed.
- toolchain version mismatch: go changed from "go version go1.22.2 linux/amd64" to "go version go1.21.0 linux/amd64". Tests can pass on one runtime and fail on the other when the compiler, interpreter, or package manager differs.
- PATH differs: /home/dev/.local/bin|/usr/local/go/bin|/usr/bin -> /usr/bin|/bin. The first matching executable wins, so a different PATH order or a missing directory changes which binary runs.
- locale/timezone: timezone "America/New_York" -> "UTC", encoding "UTF-8" -> "UTF-8", lang "en_US.UTF-8" -> "C.UTF-8", umask 0022 -> 0022. Time formatting, collation, and file modes shift when TZ, LC_*, or umask differ between a laptop and CI.
- container vs host: runtime none -> docker. Overlay filesystems, a different user namespace, and a slim /etc are typical reasons a test passes on a laptop and fails in a container.
- CI environment: provider none -> github_actions. CI images set CI=true and often use a minimal locale, a different user, and a smaller CA bundle.
- libc differs: glibc -> musl. Binaries built against glibc fail on musl images such as Alpine, and the reverse fails too.
```

## Development

```bash
make test
make build
```

Tests inject a filesystem root and a fake command runner. They do not read
this machine's environment. Fixtures under `testdata/` cover a laptop, a
Docker-based GitHub Actions image, Podman, and Kubernetes.
