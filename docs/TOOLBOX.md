# Toolbox guide

Every tool shares the same rules:

- Proxies come from files, `-` for standard input, or arguments. Arguments are
  visible in the process list, so prefer the other two for credentials.
- `--protocol` sets the protocol of entries without a scheme.
- `--json` writes one JSON object per proxy. Reports go to standard output, and
  diagnostics go to standard error.
- Destinations and proxies on private or reserved addresses are refused. Allow them
  with `--allow-private-targets` and `--allow-private-proxies`.
- TLS is always verified. Add your own authorities with `--ca-bundle` for
  destinations and `--proxy-ca-bundle` for HTTPS proxies.
- `--config` and the `NETVEX_*` variables provide defaults, as they do for `check`.
- Exit code 5 means that nothing passed.

| Diagnose and measure | Use | Lists |
|---|---|---|
| [trace](#trace), [explain](#explain), [leak](#leak), [speed](#speed), [udp](#udp), [chain](#chain) | [serve](#serve), [exec](#exec), [watch](#watch), [mock](#mock) | [convert](#convert), [set](#set) |

## trace

Follows one request through the proxy and times each step. When a step fails it
names the cause, says who is responsible, and suggests what to try.

```sh
netvex trace socks5://192.0.2.10:1080
netvex trace --target https://api.example/health --json proxies.txt
```

Entries without a scheme are detected automatically. If the proxy insists on
receiving hostnames, use `--allow-remote-dns`.

## explain

Describes the failure codes that appear in reports. Without arguments it lists all
of them.

```sh
netvex explain connect_rejected
```

## leak

Checks what a destination learns about you and whether the proxy alters traffic.

| Check | Fails when |
|---|---|
| `real_ip` | The destination sees your address, directly or inside a header |
| `proxy_headers` | Headers such as `Via` or `X-Forwarded-For` reveal a proxy |
| `request_integrity` | The proxy changed or removed request headers |
| `remote_dns` | The proxy cannot resolve names, so clients must do it locally |
| `tls_interception` | The certificate differs in issuer from a direct connection, or is untrusted |

```sh
netvex leak socks5://192.0.2.10:1080
netvex leak --echo-url http://echo.example/ --baseline-ip 198.51.100.7 proxies.txt
```

The defaults contact `httpbin.org` and `example.com`, both through the proxy and
directly. To avoid third parties, host an echo service with
`netvex mock --kind origin` and pass its URL. It must use plain HTTP, because a proxy
cannot modify HTTPS requests.

A clean result describes one request. It does not prove anonymity, and it does not
cover leaks inside a browser, such as WebRTC.

## speed

Measures latency, jitter, download, and upload. `--direct` adds a row without a
proxy, which shows how much the proxy costs.

```sh
netvex speed --direct working.txt
netvex speed --size 50 --streams 4 http://192.0.2.10:8080
netvex speed --download-url 'https://files.example/{bytes}' --no-upload working.txt
```

Latency is the median time to first byte over a warm connection. Jitter is the mean
difference between consecutive samples, as in RFC 3550. Transfers stop at `--size`
megabytes or `--duration`, whichever comes first.

The default target is `speed.cloudflare.com`, and each proxy transfers up to 20 MB, so
mind metered plans. Proxies are measured one at a time, because `--concurrency` makes
them share your bandwidth.

## udp

Sends real DNS queries through a SOCKS5 association and counts the replies. Many
proxies accept the UDP command and then discard everything, which only this reveals.

```sh
netvex udp --count 20 socks5://192.0.2.10:1080
```

| Status | Meaning |
|---|---|
| `relayed` | Replies came back; see loss, round-trip time, and jitter |
| `blocked` | The proxy accepted UDP but nothing returned |
| `failed` | The proxy refused, or could not be reached |

`--resolver` selects the DNS server and defaults to `1.1.1.1:53`.

## chain

Connects through up to eight proxies in order and reports each hop. Every proxy sees
only its neighbors, and different protocols can be mixed.

```sh
netvex chain socks5://192.0.2.10:1080 http://198.51.100.7:8080
```

To send traffic through a chain, use `netvex serve --via`.

## serve

Runs a local proxy in front of a pool. One port accepts HTTP, SOCKS4, SOCKS4a, and
SOCKS5 clients, whatever protocol the upstreams use.

```sh
netvex serve working.txt
curl -x http://127.0.0.1:8118 https://example.com/
curl -x socks5h://127.0.0.1:8118 https://example.com/
```

### Selection and failover

| `--strategy` | Chooses |
|---|---|
| `round-robin` | Each upstream in turn (default) |
| `random` | Any upstream |
| `least-conn` | The one with fewest open connections |
| `fastest` | The one with the lowest measured setup time, adjusted for load |

If an upstream fails while connecting, the next one is tried, up to `--attempts`.
Requests that change data, such as `POST`, are never sent twice. When an HTTP upstream
answers a plain HTTP `GET` with 502, 503, or 504, another one is tried, and the original
answer is delivered if none does better.

A failing upstream pauses for `--cooldown`, which doubles with each consecutive failure
up to five minutes. A destination that refuses connections does not penalize the
upstream.

`--check` validates every upstream in the background, and `--check-interval`
repeats it.

### Sessions

Add `-session-NAME` to the username and every request with that name uses the same
upstream while it works:

```sh
curl -x http://any-session-alice:x@127.0.0.1:8118 https://example.com/
```

With client credentials configured, write your real username before the suffix, as in
`user-session-alice:password`. `--sticky-host` instead ties each destination host to
one upstream.

### Reload

Proxy files are read again when they change. Open connections continue, and an empty or
unreadable file keeps the previous pool. Turn this off with `--reload=false`.

### Access

The gateway listens on `127.0.0.1:8118`. It refuses to listen anywhere else without
credentials, since that would be an open proxy. Provide them in a file or a variable:

```sh
printf 'user:password\n' > auth && chmod 600 auth
netvex serve --listen 0.0.0.0:8118 --auth-file auth working.txt
NETVEX_GATEWAY_AUTH=user:password netvex serve --listen 0.0.0.0:8118 working.txt
```

Clients send these credentials unencrypted, as with any HTTP or SOCKS proxy. Across
networks you do not trust, use a VPN or an SSH tunnel.

Requests to private IP addresses are refused unless `--allow-private-targets` is set.
Hostnames are resolved by the upstream, so nothing reaches your local DNS server.

### Monitoring

`GET /healthz` returns JSON and `GET /metrics` returns Prometheus text on the same
port, with the same credentials. Neither contains addresses.

`--log access` prints one line per request and `--log json` one object. They include
the destination host and the redacted upstream, but never paths, queries, or
credentials.

### Chains

`--via` crosses other proxies before every upstream:

```sh
netvex serve --via socks5://192.0.2.10:1080 working.txt
```

## exec

Runs a command with `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` pointing to a
temporary gateway with random credentials. It ends with the command and returns its
exit code.

```sh
netvex exec working.txt -- curl https://example.com/
netvex exec --sticky-host working.txt -- npm install
```

This works for programs that honor those variables. Others connect directly, so do not
use it as a guarantee that nothing bypasses the proxy. Some programs cannot use proxy
credentials; for them, `--no-auth` lets any local user reach the gateway while the
command runs. All selection options of `serve` apply.

## watch

Validates a pool again and again and reports what changed.

```sh
netvex watch --interval 5m --working-output live.txt proxies.txt
```

`--working-output` always holds the proxies that currently work, in the order of the
input. Together with `netvex serve live.txt` this gives a self-healing gateway.

`--on` chooses the changes to report: `died`, `revived`, `added`, `removed`, `slower`,
and `faster`. When no target answers a direct request, the round is skipped, so an
outage of the target is not reported as a dead pool.

Changes can be sent to a webhook. Discord and Slack addresses are recognized; others
receive the JSON report. The address is usually a secret, so prefer the variable:

```sh
NETVEX_WEBHOOK_URL=https://discord.com/api/webhooks/... netvex watch proxies.txt
```

## mock

Runs a fake proxy for testing clients. It never connects anywhere: a built-in origin
answers every request, so tests are fast and repeatable.

```sh
netvex mock --kind socks5 --auth user:pass --latency 200ms --jitter 50ms
netvex mock --fail-rate 0.2 --seed 7
netvex mock --kind http --reject-status 502
```

| Option | Simulates |
|---|---|
| `--latency`, `--jitter` | A slow or unstable proxy |
| `--fail-rate` | Dropped connections, repeatable with `--seed` |
| `--reject-status` | An HTTP proxy that refuses requests |
| `--hang` | A proxy that accepts and never answers |
| `--drop-after`, `--bandwidth` | Cut or throttled transfers |
| `--transparent` | A proxy that reveals its client |
| `--auth` | Required credentials |

HTTPS destinations work too. Save the temporary authority and trust it in the client:

```sh
netvex mock --ca-output ca.pem --force &
curl --cacert ca.pem -x http://127.0.0.1:8899 https://any.example/ip
netvex check --allow-private-proxies --ca-bundle ca.pem http://127.0.0.1:8899
```

The origin offers `/ip`, `/bytes/N`, `/status/CODE`, `/delay/DURATION`, and `/upload`.
Any other path echoes the request as JSON.

## convert

Translates lists. The output contains credentials, because the list would be useless
without them.

```sh
netvex convert --to clash --output clash.yaml working.txt
netvex convert --to curl --protocol socks5 raw.txt
netvex convert --template '{host},{port},{user},{pass}' working.txt
```

| `--to` | Output |
|---|---|
| `uri` | `protocol://user:pass@host:port` |
| `hostport` | `host:port` |
| `colon` | `host:port:user:pass` |
| `at` | `user:pass@host:port` |
| `csv`, `json`, `jsonl` | Structured data, readable by NetVex |
| `curl` | One curl command per proxy |
| `env` | Shell exports for the first proxy |
| `proxychains` | A proxychains-ng configuration |
| `clash` | A Clash or Mihomo configuration with a `url-test` group |
| `sing-box` | A sing-box configuration with a `urltest` group |
| `pac` | A proxy auto-configuration file |

Proxies that a format cannot express are skipped and counted on standard error, with
the reason.

## set

Combines lists.

```sh
netvex set union a.txt b.txt
netvex set intersect a.txt b.txt
netvex set subtract all.txt blocked.txt
netvex set union --shuffle --limit 100 a.txt b.txt
```

`--by` decides when two entries are equal: `endpoint` compares host and port
(default), `host` only the host, and `exact` also protocol and credentials.
Credentials in the result come from the first list that has the proxy.
