# Repository metadata

The canonical repository is <https://github.com/drag-team/netvex-go>.

Description:

> Proxy toolbox for the terminal: check, trace, leak-test, benchmark, chain, convert, and serve rotating HTTP(S) and SOCKS4/5 proxy pools. Single Go binary, no dependencies.

Topics:

```text
proxy proxy-checker proxy-pool proxy-rotation proxy-server proxy-tester http-proxy https-proxy socks4 socks5
golang cli terminal networking network-tools devops testing-tools clash sing-box concurrency
```

The homepage is <https://drag.team/>.

Maintainers can apply the description with GitHub CLI and set the exact list of topics
through the API:

```sh
gh repo edit drag-team/netvex-go --description "$(sed -n 's/^> //p' docs/REPOSITORY.md)"
sed -n '/^```text/,/^```$/p' docs/REPOSITORY.md | grep -v '```' | tr ' ' '\n' |
  jq -R . | jq -s '{names: .}' | gh api -X PUT repos/drag-team/netvex-go/topics --input -
```
