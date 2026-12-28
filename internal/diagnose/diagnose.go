// Package diagnose explains failure codes in terms an operator can act on.
package diagnose

import (
	"sort"
	"strings"
)

// Origin says where a failure most likely comes from.
type Origin string

const (
	OriginProxy       Origin = "proxy"
	OriginDestination Origin = "destination"
	OriginLocal       Origin = "this host"
	OriginSettings    Origin = "your settings"
	OriginPath        Origin = "network path"
)

type Explanation struct {
	Code   string `json:"code"`
	Origin Origin `json:"origin"`
	// Meaning states what happened. Advice states what to try next.
	Meaning string `json:"meaning"`
	Advice  string `json:"advice"`
}

var catalog = map[string]Explanation{
	// Reaching the proxy.
	"connection_refused":    {Origin: OriginProxy, Meaning: "Nothing accepts connections on the proxy port.", Advice: "Check the port. The proxy is stopped or has moved."},
	"connection_reset":      {Origin: OriginProxy, Meaning: "The connection was cut by the other side.", Advice: "The proxy may not allow your address, may be overloaded, or may speak another protocol. Try --protocol auto."},
	"connection_closed":     {Origin: OriginProxy, Meaning: "The connection closed while it was in use.", Advice: "Retry. If it repeats, the proxy limits concurrent or idle connections."},
	"broken_pipe":           {Origin: OriginProxy, Meaning: "The proxy closed the connection while data was being sent.", Advice: "Retry with less concurrency."},
	"unexpected_eof":        {Origin: OriginProxy, Meaning: "The proxy hung up before answering.", Advice: "Usually the wrong protocol or an address that is not authorized. Try --protocol auto."},
	"proxy_connect":         {Origin: OriginPath, Meaning: "The TCP connection to the proxy failed.", Advice: "Check the address and any firewall between this host and the proxy."},
	"proxy_dns":             {Origin: OriginPath, Meaning: "The proxy hostname could not be resolved.", Advice: "Check the spelling and the DNS server of this host."},
	"network_unreachable":   {Origin: OriginLocal, Meaning: "This host has no route to the proxy network.", Advice: "Often an IPv6 proxy on a host without IPv6."},
	"host_unreachable":      {Origin: OriginPath, Meaning: "No route reaches the proxy host.", Advice: "The host is down or a router rejects the traffic."},
	"network_timeout":       {Origin: OriginPath, Meaning: "A network operation did not finish in time.", Advice: "The proxy is down, filtered, or slow. Compare with a higher --connect-timeout."},
	"deadline_exceeded":     {Origin: OriginPath, Meaning: "The time limit ended before the step finished.", Advice: "Raise --connect-timeout or --request-timeout to tell a slow proxy from a dead one."},
	"attempt_timeout":       {Origin: OriginPath, Meaning: "The complete attempt used up --request-timeout.", Advice: "Raise --request-timeout, or treat the proxy as too slow."},
	"auto_probe_timeout":    {Origin: OriginProxy, Meaning: "The proxy did not answer any protocol probe in time.", Advice: "Name the protocol with --protocol, or raise --auto-probe-timeout."},
	"proxy_gateway_blocked": {Origin: OriginSettings, Meaning: "The proxy address is private or reserved, so it was not contacted.", Advice: "Add --allow-private-proxies if this is your own proxy."},
	"proxy_tls_handshake":   {Origin: OriginProxy, Meaning: "TLS to the proxy itself failed.", Advice: "https:// means the proxy speaks TLS. Most proxies are http:// even for HTTPS sites. For a private CA use --proxy-ca-bundle."},

	// Authentication.
	"proxy_auth_required":           {Origin: OriginSettings, Meaning: "The proxy wants credentials and none were given.", Advice: "Use scheme://user:password@host:port."},
	"proxy_auth_rejected":           {Origin: OriginSettings, Meaning: "The proxy rejected the credentials.", Advice: "Check user and password, percent-encode special characters, and confirm the plan is active."},
	"proxy_auth_unsupported":        {Origin: OriginProxy, Meaning: "The proxy only offers authentication schemes NetVex does not implement.", Advice: "Ask for Basic or Digest, or for authorization by address."},
	"cleartext_credentials_refused": {Origin: OriginSettings, Meaning: "The password would have been sent unencrypted.", Advice: "Use an https:// proxy, or drop --no-cleartext-credentials on a trusted network."},
	"gateway_auth_failed":           {Origin: OriginSettings, Meaning: "A client gave the local gateway wrong credentials.", Advice: "Use the credentials given to netvex serve."},
	"socks5_auth_failed":            {Origin: OriginSettings, Meaning: "The SOCKS5 proxy rejected the credentials.", Advice: "Check user and password and confirm the plan is active."},
	"socks5_auth_required":          {Origin: OriginSettings, Meaning: "The SOCKS5 proxy requires credentials.", Advice: "Use socks5://user:password@host:port."},
	"socks5_no_acceptable_auth":     {Origin: OriginSettings, Meaning: "The SOCKS5 proxy accepts none of the offered login methods.", Advice: "Add credentials, or have your address authorized."},
	"socks5_unsupported_auth":       {Origin: OriginProxy, Meaning: "The SOCKS5 proxy chose a login method that was not offered.", Advice: "The server is broken or is not SOCKS5."},
	"socks5_auth_read":              {Origin: OriginProxy, Meaning: "The proxy hung up during login.", Advice: "Some proxies do this instead of rejecting credentials. Check them first."},
	"socks5_auth_write":             {Origin: OriginProxy, Meaning: "The proxy hung up before login finished.", Advice: "Retry, then check the credentials."},
	"socks4_password_unsupported":   {Origin: OriginSettings, Meaning: "SOCKS4 has a user ID but no password.", Advice: "Remove the password or use SOCKS5."},
	"socks4_ident_mismatch":         {Origin: OriginProxy, Meaning: "The SOCKS4 proxy rejected the user ID.", Advice: "Check the user ID."},
	"socks4_ident_unreachable":      {Origin: OriginProxy, Meaning: "The SOCKS4 proxy could not verify the user through identd.", Advice: "The proxy expects an ident service that is rarely available. Use another proxy."},

	// Opening the tunnel.
	"connect_rejected":           {Origin: OriginProxy, Meaning: "The proxy refused to open a tunnel.", Advice: "It may forbid the port, the destination, or CONNECT. If it needs hostnames, try --allow-remote-dns."},
	"connect_upstream_error":     {Origin: OriginDestination, Meaning: "The proxy works but could not reach the destination.", Advice: "Test another target before discarding the proxy."},
	"connect_write":              {Origin: OriginProxy, Meaning: "The tunnel request could not be sent.", Advice: "Retry with less concurrency."},
	"invalid_connect_response":   {Origin: OriginProxy, Meaning: "The answer to CONNECT was not valid HTTP.", Advice: "This is probably not an HTTP proxy. Try --protocol auto."},
	"socks4_request_rejected":    {Origin: OriginProxy, Meaning: "The SOCKS4 proxy refused the connection or could not make it.", Advice: "SOCKS4 does not say why. Test another target."},
	"socks4_unknown_reply":       {Origin: OriginProxy, Meaning: "The SOCKS4 reply code is not defined.", Advice: "The server is broken or is not SOCKS4."},
	"socks4_bad_version":         {Origin: OriginProxy, Meaning: "The reply is not SOCKS4.", Advice: "Try --protocol auto."},
	"socks4_ipv6_unsupported":    {Origin: OriginSettings, Meaning: "SOCKS4 cannot reach IPv6 destinations.", Advice: "Use SOCKS5 or a target with IPv4."},
	"socks4_read":                {Origin: OriginProxy, Meaning: "The proxy hung up instead of answering.", Advice: "Try --protocol auto."},
	"socks4_write":               {Origin: OriginProxy, Meaning: "The SOCKS4 request could not be sent.", Advice: "Retry with less concurrency."},
	"socks5_general_failure":     {Origin: OriginProxy, Meaning: "The SOCKS5 proxy failed without giving a reason.", Advice: "Test another target. Some proxies need hostnames: try --allow-remote-dns."},
	"socks5_ruleset_denied":      {Origin: OriginProxy, Meaning: "The rules of the proxy forbid this connection.", Advice: "The destination or port is blocked by the provider."},
	"socks5_network_unreachable": {Origin: OriginDestination, Meaning: "The proxy has no route to the destination.", Advice: "Often an IPv6 destination on an IPv4 proxy."},
	"socks5_host_unreachable":    {Origin: OriginDestination, Meaning: "The proxy could not reach the destination host.", Advice: "Test another target."},
	"socks5_connection_refused":  {Origin: OriginDestination, Meaning: "The destination refused the connection from the proxy.", Advice: "Check the target port."},
	"socks5_ttl_expired":         {Origin: OriginDestination, Meaning: "The connection from the proxy expired on the way.", Advice: "Retry. It is a routing problem behind the proxy."},
	"socks5_command_unsupported": {Origin: OriginProxy, Meaning: "The proxy does not implement this SOCKS5 command.", Advice: "For UDP, the proxy only supports TCP."},
	"socks5_address_unsupported": {Origin: OriginProxy, Meaning: "The proxy does not accept this kind of address.", Advice: "Switch between addresses and hostnames with --allow-remote-dns."},
	"socks5_unknown_reply":       {Origin: OriginProxy, Meaning: "The SOCKS5 reply code is not defined.", Advice: "Providers use these for their own errors, such as an expired plan."},
	"socks5_bad_version":         {Origin: OriginProxy, Meaning: "The reply is not SOCKS5.", Advice: "Try --protocol auto."},
	"socks5_bad_reply":           {Origin: OriginProxy, Meaning: "The SOCKS5 reply is malformed.", Advice: "The server is broken. Use another proxy."},
	"socks5_bad_reserved":        {Origin: OriginProxy, Meaning: "The SOCKS5 reply breaks the protocol.", Advice: "The server is broken. Use another proxy."},
	"socks5_bad_address":         {Origin: OriginProxy, Meaning: "The SOCKS5 reply contains an unusable address.", Advice: "The server is broken or misconfigured behind NAT."},
	"socks5_domain_length":       {Origin: OriginSettings, Meaning: "The destination hostname is too long for SOCKS5.", Advice: "Use a shorter hostname."},
	"socks5_greeting_read":       {Origin: OriginProxy, Meaning: "The proxy did not answer the SOCKS5 greeting.", Advice: "Try --protocol auto."},
	"socks5_greeting_write":      {Origin: OriginProxy, Meaning: "The SOCKS5 greeting could not be sent.", Advice: "Retry with less concurrency."},
	"socks5_connect_read":        {Origin: OriginProxy, Meaning: "The proxy hung up while opening the tunnel.", Advice: "Test another target."},
	"socks5_connect_write":       {Origin: OriginProxy, Meaning: "The SOCKS5 request could not be sent.", Advice: "Retry with less concurrency."},
	"socks5_bound_read":          {Origin: OriginProxy, Meaning: "The SOCKS5 reply was cut short.", Advice: "The server is broken. Use another proxy."},
	"socks5_udp_write":           {Origin: OriginProxy, Meaning: "The UDP request could not be sent.", Advice: "Retry."},
	"socks5_udp_dial":            {Origin: OriginLocal, Meaning: "The UDP socket to the relay could not be opened.", Advice: "Check local firewall rules for UDP."},
	"udp_requires_socks5":        {Origin: OriginSettings, Meaning: "Only SOCKS5 can carry UDP.", Advice: "Use a socks5:// proxy."},
	"udp_no_reply":               {Origin: OriginProxy, Meaning: "The proxy accepted UDP but no datagram came back.", Advice: "The relay port is often blocked by a firewall. Try another --resolver to be sure."},
	"unsupported_protocol":       {Origin: OriginSettings, Meaning: "The proxy protocol is not supported here.", Advice: "Name one with --protocol."},
	"remote_dns_disabled":        {Origin: OriginSettings, Meaning: "SOCKS4a always resolves names at the proxy, which is off by default.", Advice: "Add --allow-remote-dns or use socks4://."},

	// Destination and policy.
	"destination_blocked":      {Origin: OriginSettings, Meaning: "The destination is private, reserved, or not in the allowlist.", Advice: "Use --allow-host for a name, or --allow-private-targets in a lab."},
	"destination_dns":          {Origin: OriginLocal, Meaning: "This host could not resolve the destination.", Advice: "Check local DNS, or let the proxy resolve with --allow-remote-dns."},
	"invalid_destination":      {Origin: OriginSettings, Meaning: "The destination is not a valid host and port.", Advice: "Use host:port, and punycode for international names."},
	"tls_handshake":            {Origin: OriginProxy, Meaning: "TLS with the destination failed through the proxy.", Advice: "Run netvex leak: the proxy may be intercepting TLS. For a private CA use --ca-bundle."},
	"certificate_pin_mismatch": {Origin: OriginProxy, Meaning: "The destination certificate is not one of the pinned ones.", Advice: "Either the certificate was renewed or the connection is intercepted."},
	"redirect_blocked":         {Origin: OriginSettings, Meaning: "The target redirected to a host that is not allowed.", Advice: "Add it with --allow-host, or use the final URL as target."},
	"redirect_dns":             {Origin: OriginLocal, Meaning: "The redirect destination could not be resolved.", Advice: "Use the final URL as target."},
	"redirect_downgrade":       {Origin: OriginDestination, Meaning: "The target redirected from HTTPS to HTTP.", Advice: "Use another target, or accept it with --allow-redirect-downgrade."},
	"redirect_limit":           {Origin: OriginDestination, Meaning: "The target redirected too many times.", Advice: "Use the final URL, or raise --max-redirects."},
	"invalid_redirect":         {Origin: OriginDestination, Meaning: "The target sent a redirect without a usable address.", Advice: "Use another target."},
	"target_unhealthy":         {Origin: OriginDestination, Meaning: "The target was down during the check, so the proxy has no verdict.", Advice: "Repeat the check when the target recovers."},
	"resolve":                  {Origin: OriginLocal, Meaning: "The preflight could not resolve or approve the target.", Advice: "Check the target name and --allow-host."},
	"request":                  {Origin: OriginDestination, Meaning: "The direct preflight request failed.", Advice: "The target is down or unreachable from this host."},

	// Reading the response.
	"request_write":            {Origin: OriginProxy, Meaning: "The tunnel broke while the request was sent.", Advice: "Retry. The proxy drops connections."},
	"response_read":            {Origin: OriginProxy, Meaning: "The tunnel opened but no valid response arrived.", Advice: "The proxy accepts connections without relaying them, or is overloaded."},
	"body_read":                {Origin: OriginProxy, Meaning: "The response was cut before it finished.", Advice: "The proxy limits transfers or is unstable. Measure it with netvex speed."},
	"http_status":              {Origin: OriginDestination, Meaning: "The destination answered with an unexpected status.", Advice: "The proxy relays traffic, but this site may block it. Test another target."},
	"response_too_large":       {Origin: OriginSettings, Meaning: "The response exceeded --max-response-bytes.", Advice: "Raise the limit or use a smaller target."},
	"response_too_small":       {Origin: OriginDestination, Meaning: "The response was smaller than --min-response-bytes.", Advice: "The proxy or site may have served a block page."},
	"throughput_below_minimum": {Origin: OriginProxy, Meaning: "The transfer was slower than --min-throughput-kbps.", Advice: "Measure it on its own with netvex speed."},
	"required_content_missing": {Origin: OriginDestination, Meaning: "The response lacks text demanded by --require-text.", Advice: "The proxy or site may have served a block page."},
	"rejected_content_present": {Origin: OriginDestination, Meaning: "The response contains text listed in --reject-text.", Advice: "The site recognizes and limits this exit."},
	"expected_json_invalid":    {Origin: OriginDestination, Meaning: "The response is not JSON.", Advice: "The proxy or site may have served a block page."},
	"json_assertion_failed":    {Origin: OriginDestination, Meaning: "A --expect-json value did not match.", Advice: "Compare with the response of a direct request."},
	"body_integrity_mismatch":  {Origin: OriginProxy, Meaning: "The content differs from --expect-sha256.", Advice: "The content changed or the proxy modifies responses."},
	"country_mismatch":         {Origin: OriginProxy, Meaning: "The exit is outside --expect-country or its country is unknown.", Advice: "Check that --metadata-file covers the exit address."},
	"echo_invalid":             {Origin: OriginDestination, Meaning: "The echo URL did not return the request headers as JSON.", Advice: "Use a compatible service, or host one with netvex mock --kind origin."},

	// Local conditions.
	"local_resource_exhausted": {Origin: OriginLocal, Meaning: "This host ran out of sockets or file descriptors.", Advice: "Lower --concurrency or raise ulimit -n. The proxy has no verdict."},
	"interrupted":              {Origin: OriginLocal, Meaning: "The run was interrupted.", Advice: "Continue it with --resume if a checkpoint was used."},
	"pool_empty":               {Origin: OriginSettings, Meaning: "The gateway has no proxies.", Advice: "Check the file given to netvex serve."},
	"client_closed":            {Origin: OriginLocal, Meaning: "The local client disconnected first.", Advice: "Usually harmless."},
	"upstream_failed":          {Origin: OriginProxy, Meaning: "The upstream proxy failed while forwarding a request.", Advice: "Run netvex trace on that proxy."},
	"request_failed":           {Origin: OriginProxy, Meaning: "The request failed for a reason without its own code.", Advice: "Run netvex trace on that proxy."},
	"operation_failed":         {Origin: OriginProxy, Meaning: "The operation failed for a reason without its own code.", Advice: "Run netvex trace on that proxy."},
	"unknown":                  {Origin: OriginProxy, Meaning: "The failure could not be classified.", Advice: "Please report it with the output of netvex trace."},
}

// Explain returns the entry for code.
func Explain(code string) (Explanation, bool) {
	code = strings.ToLower(strings.TrimSpace(code))
	entry, ok := catalog[code]
	entry.Code = code
	return entry, ok
}

// All returns every entry in alphabetical order.
func All() []Explanation {
	entries := make([]Explanation, 0, len(catalog))
	for code, entry := range catalog {
		entry.Code = code
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Code < entries[j].Code })
	return entries
}
