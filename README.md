# NetVex

[![CI](https://github.com/drag-team/netvex-go/actions/workflows/netvex.yml/badge.svg)](https://github.com/drag-team/netvex-go/actions/workflows/netvex.yml)
[![Release](https://img.shields.io/github/v/release/drag-team/netvex-go?sort=semver)](https://github.com/drag-team/netvex-go/releases)
[![Go version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**The proxy toolbox for the terminal.** Validate lists, find out why a proxy fails,
measure it, convert it for other programs, and run a rotating gateway in front of
your pool. One static binary, no dependencies, no telemetry.

```console
$ netvex trace socks5://user:pass@gw.example.net:1080
socks5://***:***@gw.example.net:1080  to https://example.com/
  ✓ proxy lookup       9 ms  ██                        198.51.100.24
  ✓ target lookup     12 ms  ███                       93.184.215.14
  ✓ tcp connect       41 ms  █████████
  ✓ tunnel           118 ms  ████████████████████████  authenticated with username_password
  ✓ target tls        84 ms  ██████████████████        TLS1.3, certificate until 2027-01-04
  ✓ first byte        43 ms  █████████                 HTTP 200
  works in 298 ms over socks5
```

Supports HTTP, HTTPS (TLS to the proxy), SOCKS4, SOCKS4a, and SOCKS5, with Basic,
Digest, and username/password authentication.

## Tools

| Job | Command | What it does |
|---|---|---|
| **Validate** | `check` | Validates lists with complete requests, scoring, assertions, and quality gates |
| | `inspect` | Shows all evidence for one proxy |
| | `watch` | Checks a pool repeatedly; reports changes to the terminal, JSON, Discord, or Slack |
| **Diagnose** | `trace` | Follows one request step by step and explains the failure |
| | `leak` | Finds exposed addresses, added headers, and TLS interception |
| | `udp` | Proves that a SOCKS5 proxy relays UDP, with loss and jitter |
| | `chain` | Tests several proxies in sequence and names the hop that fails |
| | `explain` | Describes any failure code and what to do |
| **Measure** | `speed` | Latency, jitter, download, and upload, compared with a direct connection |
| **Use** | `serve` | Local gateway over a pool: rotation, failover, sticky sessions, hot reload |
| | `exec` | Runs any command through a pool |
| | `mock` | Fake proxy with programmable faults, for testing clients |
| **Lists** | `convert` | Writes curl, Clash, sing-box, proxychains, PAC, CSV, JSON, and more |
| | `set` | Union, intersection, and difference of lists |
| | `import`, `shard` | Normalizes and splits lists |
| **History** | `stats`, `diff`, `history`, `pool`, `results`, `export`, `explore`, `merge`, `runs` | Analyzes saved runs |

`netvex help <command>` shows options and examples.

## Install

Download a binary for Linux, macOS, Windows, or FreeBSD from the
[releases page](https://github.com/drag-team/netvex-go/releases). Every archive has a
SHA-256 file and signed provenance:

```sh
gh attestation verify netvex-*.tar.gz --repo drag-team/netvex-go
```

With Go 1.26 or newer:

```sh
go install github.com/drag-team/netvex-go/cmd/netvex@latest
```

From source, which installs to `~/.local/bin` unless `PREFIX` is set:

```sh
git clone https://github.com/drag-team/netvex-go.git
cd netvex-go
make install
```

Enable completion for your shell:

```sh
netvex completion bash > ~/.local/share/bash-completion/completions/netvex
netvex completion zsh > ~/.local/share/zsh/site-functions/_netvex
netvex completion fish > ~/.config/fish/completions/netvex.fish
```

## Quick start

Keep the proxies that work, then use them:

```sh
netvex check --profile fast --working-output working.txt proxies.txt
netvex serve working.txt
curl -x http://127.0.0.1:8118 https://example.com/
```

The gateway speaks HTTP, SOCKS4, SOCKS4a, and SOCKS5 on one port. Add
`-session-NAME` to the username to stay on one upstream:

```sh
curl -x http://any-session-alice:x@127.0.0.1:8118 https://example.com/
```

Keep the pool healthy without restarting anything. `watch` rewrites the file and
`serve` reloads it:

```sh
netvex watch --interval 5m --working-output live.txt proxies.txt
netvex serve --strategy fastest live.txt
```

Run one program through the pool:

```sh
netvex exec working.txt -- curl https://example.com/
```

Find out what is wrong with a proxy, or how good it is:

```sh
netvex trace 192.0.2.10:8080
netvex leak socks5://192.0.2.10:1080
netvex speed --direct working.txt
```

Convert and combine lists:

```sh
netvex convert --to clash --output clash.yaml working.txt
netvex set subtract all.txt blocked.txt > usable.txt
```

Proxies can be files, `-` for standard input, or arguments. Prefer files or standard
input for credentials, because arguments are visible in the process list. Accepted
forms include `host:port`, `host:port:user:pass`, and
`scheme://user:pass@host:port`, as text, CSV, JSON, or JSONL, optionally compressed.

## Why the results can be trusted

- **Real requests.** A proxy is `ok` only after a valid HTTP response came back
  through it. An open port proves nothing.
- **Correct blame.** Failures of the destination are `inconclusive` and never count
  against the proxy.
- **Verified TLS, always.** There is no option to skip certificate checks.
- **Safe with untrusted lists.** Private, loopback, and metadata addresses are
  refused unless you allow them, and DNS answers are checked before use.
- **Secrets stay secret.** Passwords are redacted from output, logs, history, and
  errors. Files with credentials are private and written atomically.
- **Bounded.** Concurrency, memory, input, retries, and time all have limits.

Local measurements on a 4 vCPU server, without network latency: the gateway moved
10.6 Gbit/s through one tunnel using 10 MB of memory. See
[benchmarks](docs/BENCHMARKS.md) for method and limits.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Completed. In `check`, failed proxies are data and not an error |
| 2 | Invalid command, option, or configuration |
| 3 | Operational failure |
| 4 | No valid input |
| 5 | Nothing passed, a leak was found, or a threshold was not met |
| 130 | Interrupted |

`exec` returns the exit code of the command it runs.

## Documentation

| Guide | Contents |
|---|---|
| [Toolbox](docs/TOOLBOX.md) | Every tool outside list validation, with examples |
| [Validation](docs/VALIDATION.md) | `check`, input formats, performance, scoring, configuration, history |
| [Automation](docs/AUTOMATION.md) | Checkpoints, sharding, quality gates, CI |
| [Scenarios](docs/SCENARIOS.md) and [metadata](docs/METADATA.md) | Multi-target rules and offline geolocation |
| [Schemas](docs/SCHEMAS.md) | Machine-readable output |
| [Security model](docs/SECURITY.md) | Threats, safeguards, and limits |
| [Architecture](docs/ARCHITECTURE.md) and [benchmarks](docs/BENCHMARKS.md) | How it works and how fast it is |
| [Project status](docs/PROJECT_STATUS.md), [roadmap](ROADMAP.md), [changelog](CHANGELOG.md) | What is verified, planned, and new |

## Scope

NetVex works with proxies you are authorized to use. It does not find or scrape
proxies, scan networks, evade detection, or bypass rate limits. `serve` and `mock`
run in the foreground, listen on loopback by default, and stop with Ctrl-C; NetVex
installs no service and needs no root.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Licensed under the [Apache License 2.0](LICENSE).
