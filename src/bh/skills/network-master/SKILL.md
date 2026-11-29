---
name: network-master
description: Use first on any host whose answers show infrastructure between you and the application (Via, X-Cache, CF-Cache-Status, Age, a CDN or load-balancer Server banner, HTTP/2 at the front, two different error styles, a WebSocket or gRPC-Web transport). A map - which network skill to open for which signal, in what order, what combines, and what to write in the lineage so the next session starts from it.
---
<!--
This skill is a map over the network skills of this folder; it states no technique of its own. Signals and
their meaning are taken from the sources cited in the skill each row points to. Design constraints come from
PAQUETS-SOCKETS.md (the agent has no route: everything goes through the gate; `bh-sock` and `bh-trace` do not
exist yet). No transcript of the 54 selected videos existed on disk when this was written (2026-11-28): see
LISEZ-MOI.md.
-->
# Network map: signal → skill → order

## When
- At the start of work on a host, and again whenever an answer shows a header or behaviour from the table.
- Before opening any skill that sends raw bytes: the order below puts the safe, clean-request skills first.

## Do
1. Fingerprint with requests you would send anyway: `q -i -n 300 <origin>/`, the same on a path that does
   not exist (`/bhx12345`), and `bh-web net --last 200` for the protocol and transports of the real page. Read:
   `Server`, `Via`, `X-Cache`, `CF-Cache-Status`, `Age`, `Vary`, `X-Varnish`, `Surrogate-Control`, cookies
   (`JSESSIONID`), the HTTP version, and whether the two error pages look alike. With the MCP `request` tool,
   pass `show_headers: true`: without it you see the body only. In a shell loop, put full URLs in the list
   (`for u in https://a.example/ https://b.example/; do q -i "$u"; done`): the lock cannot read a host built
   from a variable.
   Then read the board's `dns <host>` facts: the runner resolves each in-scope host on the host side (the
   sandbox has no DNS). A CDN can add no header at all, and its name still shows in the CNAME:
   | CNAME ends in | in front |
   |---|---|
   | `akamaized.net`, `akamaiedge.net`, `edgekey.net`, `edgesuite.net`, `akamai.net` | Akamai (often no `Via`; try `Pragma: akamai-x-cache-on, akamai-x-get-cache-key` once: it answers `X-Cache`, `X-Cache-Key` when debug is on) |
   | `azurefd.net`, `azureedge.net` | Azure Front Door / Azure CDN (`x-azure-ref`, `x-cache`) |
   | `cloudfront.net` | CloudFront (`x-amz-cf-id`, `x-cache`) |
   | `fastly.net`, `fastlylb.net` | Fastly (`x-served-by: cache-…`, `Via: 1.1 varnish`) |
   | `cdn.cloudflare.net` | Cloudflare (`cf-ray`, `cf-cache-status`) |
   | `trafficmanager.net`, `elb.amazonaws.com`, `cloudapp.azure.com` | a DNS or L4 balancer: no HTTP layer of its own; the headers are the app's |
   A host whose CNAME names a CDN is behind it even when the headers look like the app answered directly.
2. Write the chain before testing anything (Lineage below).
3. Open skills by signal.
   | signal | means | skill | works with |
   |---|---|---|---|
   | `X-Cache`, `CF-Cache-Status`, `Age`, `Via: … varnish` | a cache | agent skill `web-cache`, then `cache-key-poisoning`, `cache-deception-delimiters` | `q` |
   | `Surrogate-Control`, `X-Varnish`, a CDN with ESI, plus an unescaped reflection | ESI engine | `esi-injection` | `q` |
   | nginx front, proxied paths, a redirect that reflects the path | decoded path reaches upstream | `crlf-request-injection` | `q` |
   | nginx page vs Tomcat/Jetty error, `JSESSIONID`; Apache with rewrites or PHP-FPM; `/static` aliases | two path parsers | `proxy-path-confusion` | `q` |
   | an edge block page on one character or keyword | filter before decode | `unicode-normalization`, `waf-parser-differential` | `q` |
   | a fetch-by-URL feature with a filter | two URL parsers | agent skill `ssrf`, then `protocol-smuggling-ssrf` | `q` |
   | POSTs with `application/grpc-web*` | gRPC-Web | `grpc-web` | `q` |
   | status 101, frames in `bh-web frames` | WebSocket | agent skill `websocket-origin`, then `websocket-wire` | `bh-web`; `bh-sock` (à venir) |
   | an allow-list or limit keyed on `X-Forwarded-For` or an identity header | trusted headers | `header-smuggling` | `q` (hop-by-hop); `bh-sock` (mutations) |
   | wildcard certificate, `421`, different banners per Host | routing by Host or connection | `proxy-routing-host` | `bh-sock` (the gate refuses a forged Host through `q`) |
   | a proxy-level 403 and a proxy that forwards `Upgrade` | tunnel past the proxy | `h2c-connect-tunnel` | `bh-sock` |
   | HTTP/2 at the front (ALPN h2) | possible downgrade | `http2-downgrade` | `bh-sock` |
   | two parsers, HTTP/1.1 possible upstream; `Via: 1.1 google`; `Server: awselb/2.0` with an IIS error behind; odd `400 Bad Request` | desync surface | `desync-discrepancy-0cl`, `http1-desync`, with `desync-mutations` | `bh-sock`, lab or written permission |
   | a POST answered on a static file, redirect or error path | length ignored | `client-side-desync` | `bh-sock` |
   | a once-only action whose pair arrived apart | jitter | agent skill `race-condition`, then `single-packet-race` | gate batch (à venir) |
   | two requests with the same answer and a different cost | side channel | `timing-side-channel` | `q` (coarse); gate batch |
   | any raw result to verify, any byte-exact evidence | what left the gate | `packet-trace` | `bh-flows`; `bh-trace` (à venir) |
4. Order on one host, cheapest and safest first:
   a. clean requests through `q` (every row marked `q`), each on a buster or an object that is ours;
   b. single raw requests that leave nothing queued (`header-smuggling` mutations, the four-line table of
      `desync-discrepancy-0cl`, `http2-downgrade` step 7, `h2c-connect-tunnel`, `proxy-routing-host`):
      need `raw_tcp` and `bh-sock`;
   c. probes that hold a back-end worker until a timeout (`http1-desync`, the timing forms of
      `http2-downgrade`, the pause of `client-side-desync`): lab, or written permission, three runs;
   d. lab only: `response-desync`, `l3-l4-forging-lab`, anything that queues a prefix or needs volume.
   After each raw step, `packet-trace`: a request the gate changed is not a test.
5. What combines (each link proved alone before the next; agent skill `chaining` for the record):
   | first | then | gives |
   |---|---|---|
   | parser discrepancy (`desync-discrepancy-0cl`) | `header-smuggling` | a front-end header overridden: provable without a shared connection |
   | `unicode-normalization` (low-byte truncation) | `crlf-request-injection` | CR LF past an edge filter |
   | `crlf-request-injection` | `header-smuggling` effect, or a response header on a busted cacheable URL | header override; stored response header (our key only) |
   | `proxy-path-confusion` delimiter | `cache-deception-delimiters` | the same character opens the proxy rule and the cache rule |
   | `timing-side-channel` (scoped SSRF) | `proxy-routing-host`, then `header-smuggling` | an alternate route to a back end that trusts front-end headers |
   | first-request routing (`proxy-routing-host`) | Host reflection → `cache-key-poisoning` or a reset mail (`bh-mail`) | a Host-header effect on a back end that normally never sees it |
   | `http2-downgrade` primitive (`:scheme`, second `:path`) | `cache-key-poisoning` | an input outside the key |
   | `esi-injection` | a cacheable reflecting URL (our buster) | stored injection |
   | desync (any) | cache | the response of one request stored for another URL: LAB ONLY; on a program write both facts and stop |
6. When a tool is missing: `bh-note blocked other "<skill> on <host>: needs <bh-sock|bh-trace|gate batch>"`. Do
   not approximate raw bytes with `q`: the gate validates and rewrites, and a "miss" would be the gate's.

## Lineage (what the next session must find)
Facts with a fixed prefix, one line each, evidence attached:
- `bh-note fact "net-chain <host>: client <h1|h2> -> <front> -> <cache?> -> <back>" -s "<headers that say so>" -e <raw>`
- `bh-note fact "net-key <host><path>: keyed <…>; not keyed <…>; buster <where it lives>" -e <raw>`
- `bh-note fact "net-parse <host>: origin delimiters <…>; cache normalises <yes|no>; origin normalises <yes|no>" -e <raw>`
- `bh-note fact "net-decode <host> <param>: <7-bit|overlong|low-byte|strict>" -e <raw>`
- `bh-note fact "net-desync <host>: <class>:<mutation id> CANDIDATE, <probe times>" -e <bytes>` (lab or permitted)
- `bh-note fact "net-gate <host>: gate altered <what> in <request shape>" -e <both byte views>`
- misses, so nobody redoes them: `bh-note fact "net <skill> on <host>: <what was tried>, nothing" -k dead-end
  --why technical`
- the next step, when you stop mid-map: `bh-note intent "<skill>: <step n> on <host>" --kind test --basis F<n>
  --recall <R-id or none>`
`bh-note frontier` at the start of a session lists them; start from the last `net-chain`, not from zero.

## Proof
None of its own. Each skill carries its proof; this one guarantees the chain fact exists before a network
finding is written, and that the finding's `--summary` names the hop at fault.

## Never
- Skip to a raw-byte skill because it is more interesting: order a to d.
- Anything shared: a cache key real users request, a prefix on a pooled connection, a volume of requests, a
  held pool of connections, an oversized payload. Each skill's Never repeats its own form of this.
- A host outside the scope reached through an in-scope proxy (internal names, metadata addresses).
- Forged L3/L4 on a program.
- Continue after a foreign response or third-party data: `bh-note blocked third-party-data "<route, no content>"`.

## Watch
- A banner names a product, not a version or a configuration: every "known pair" in the skills is a lead.
- CDNs chain their own tiers; the hop at fault may be inside the provider and not in the program's scope.
- The gate is itself a proxy on your path: when a result could be produced by a proxy consuming or
  rewriting a header, check the gate first (`packet-trace`).
- The 2026 material (CRLF-powered desync, the HTTP Terminator triggers, cache key injection) is the least
  cross-checked: one written source each, no transcript.
