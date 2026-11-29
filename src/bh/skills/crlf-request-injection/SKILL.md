---
name: crlf-request-injection
description: Use when a reverse proxy (nginx signals above all) forwards the decoded path, a cookie or a header value into the upstream request, or reflects the path in a redirect. An encoded CR LF (`%0d%0a`) then adds a header upstream. Detection uses clean requests that `q` can send; splitting and desync are lab only.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[SR26] Tom Stacey and Tobia Righi, "CRLF-Powered Desync Attacks: Beheading HTTP Streams",
       https://portswigger.net/research/crlf-powered-desync-attacks (read through a summary of the page: exact
       payload layouts below are marked where they are ours)
[K21]  James Kettle, "HTTP/2: The Sequel is Always Worse" (white paper),
       https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Kettle-HTTP2-The-Sequel-Is-Always-Worse-wp.pdf
[BN25] Ryan and Isabella Barnett, "Lost in Translation: Exploiting Unicode Normalization" (slides),
       https://i.blackhat.com/BH-USA-25/Presentations/USA-25-Barnett-Lost-In-Translation-Exploiting-Unicode-compressed.pdf
Video this skill was planned from, not read (no transcript):
- CRLF Powered Desync Attacks: Beheading HTTP streams (Stacey, Righi) — https://www.youtube.com/watch?v=PVOmWVF2YFQ
-->
# CRLF injection into the upstream request

## When
- The front end is nginx or built on it (OpenResty, Tengine), or a CDN or API gateway whose internals may be:
  `Server: nginx`, nginx error pages, an `X-Accel-*` header [SR26 names the products, the signals are ours].
- A route is proxied by path (`/api/…` to another service), or a redirect reflects the path
  (`return 302 https://<host>$uri` gives the response-side variant).
- A value you control lands in an upstream header or path: a cookie copied into a routing header, a path segment
  rewritten into another URL.

## Do
1. Root cause to look for [SR26]: nginx `$uri` (or `$document_uri`, or a regex capture that does not exclude
   whitespace) inside `proxy_pass` or `return`. nginx URL-decodes the path before forwarding, so `%0d%0a` becomes
   a real line break in the upstream request.
2. Baseline: `q -i -n 600 '<origin>/<proxied path>/bhx<5 digits>'`. Keep status, size, the `Server` line.
3. One-header probes. Each adds exactly one line upstream and gives a status no normal request gives [SR26]:
   | probe | injected line | expected if the back end parsed it |
   |---|---|---|
   | version | a request line ending in an invalid HTTP version (the article uses `13.37`) | `505` |
   | transfer-encoding | `Transfer-Encoding: <unsupported value>` | `501` |
   | expect | `Expect: <non-standard value>` | `417` with `Connection: close` |
   Layout we would send for the expect probe (ours, to check against the article):
   `q -i -n 600 '<origin>/<proxied path>/bhx12345%20HTTP/1.1%0d%0aExpect:%20bhx%0d%0aX-Bhx:%20'`
   The trailing `X-Bhx:%20` swallows the ` HTTP/1.1` nginx appends, so the upstream request stays well formed.
4. Twin control for each probe: the same URL with `%0d%0a` replaced by `%20%20`. It must give the baseline.
5. The same three probes through the other insertion points found in When (a cookie value, a rewritten header).
6. Response side: `q -i -n 600 '<origin>/<redirecting path>/%0d%0aX-Bhx:%20bhx12345'`. A response header
   `X-Bhx: bhx12345` = response header injection (cookie setting, and with a second CRLF pair a body).
7. WAF in the way (a fast 403 from the edge on `%0d%0a`): one retry with a code point whose low byte is the
   control character, `%E5%98%8D%E5%98%8A` (U+560D, U+560A), which a truncating decoder turns into CR LF. The
   slides of [BN25] show this pair producing a `Set-Cookie` response header where `%0D%0A` got "Access Denied".
   Skill `unicode-normalization` for the mechanism.
8. A hit on step 3 is a finding as it stands (request header injection: any header the front end sets for the
   back end, such as a client IP or an identity header, can be overridden: one more request shows which, with a
   header whose effect you can read back on your own account). Record the lineage note and stop the escalation
   there on a program.

## Proof
proof.json, three clean requests on the same route:
- `attack`: the expect probe, expecting `{"status": [417]}` (or the version probe expecting 505);
- `control`: the same URL with the two spaces instead of the CRLF, expecting the baseline status;
- for response injection: `attack` expecting `"contains": ["X-Bhx: bhx12345"]` in the headers, `control` without
  the CRLF expecting it absent.
`bh-note finding "<title>" --severity <s> --class <class the program uses for header injection> --url <url>
--proof proof.json --summary "encoded CRLF in <path|cookie> adds a header to the upstream request of <front>"
--not-proven "request splitting and desync not attempted: they touch shared connections"
--counter "<the control>" --severity-if "<what a second request showed>" --severity-why "<...>"`.

## Never
- Two consecutive CRLFs in the request path on a program: that ends the injected request and starts a second
  one, the back end answers twice, and the extra answer goes to the next user of the connection (response-queue
  poisoning). [SR26] states the splitting probe can affect other users. Lab only.
- An injected `Transfer-Encoding: chunked` next to the real `Content-Length` with a body (the CL.TE the article
  builds from one CRLF), HEAD and `Range` gadgets, cache poisoning through them: lab only, skill `response-desync`.
- A `Set-Cookie` injected on a URL other people open, or any cached URL without a buster that is ours.

## False positives
- The status of the probe also appears on the control: the edge reacts to the long odd path, not to a new line.
- A generic 400 from the first hop: it rejected the bytes; nothing was injected.
- `417`, `501` or `505` produced by the front end itself for a header you sent in the clear: the probe must
  travel only inside the path.
- The injected header visible in a debug echo of the URL, not as a header.

## Watch
- IP-locked and connection-locked variants exist: a prefix that only reaches users behind the same address or
  the same client connection [SR26]. They explain "works for me, not for the triager".
- With HTTP/2 at the front the same injection needs no encoding: a raw `\r\n` inside a header value survives
  until the downgrade [K21]. Skill `http2-downgrade`.
- [SR26] reports cases inside CDN infrastructure and behind a payment provider's cluster: the vulnerable hop is
  not always the one whose banner you see.
- The authors published scanners and nuclei templates. Not for this harness: three single probes are enough.
