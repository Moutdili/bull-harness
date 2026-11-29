---
name: header-smuggling
description: Use when a front end sets, overwrites or strips headers the back end trusts (X-Forwarded-For allow-lists, identity or tenant headers, rate limits keyed on an IP header). Finds a form of the header that the front end does not recognise and the back end still reads, or makes a proxy strip a header for you (hop-by-hop).
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[T21] Daniel Thatcher, "Practical HTTP Header Smuggling",
      https://www.intruder.io/research/practical-http-header-smuggling (the page read omits its request examples;
      only the forms quoted in its prose are used)
[ND]  Nathan Davison, "Abusing HTTP hop-by-hop request headers",
      https://nathandavison.com/blog/abusing-http-hop-by-hop-request-headers
[K21] Kettle, "HTTP/2: The Sequel is Always Worse" (white paper), https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Kettle-HTTP2-The-Sequel-Is-Always-Worse-wp.pdf
[K24] Kettle, "Listen to the whispers", https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work
[K25] Kettle, "HTTP/1.1 must die" (white paper), https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf
Video this skill was planned from, not read (no transcript):
- Practical HTTP Header Smuggling (Daniel Thatcher) — https://www.youtube.com/watch?v=RAtpG6OYYNM
Hop-by-hop headers: SELECTION.md lists no video; [ND] is the article read.
-->
# Header smuggling and hop-by-hop stripping

## When
- An answer changes with a header only the front end should set: an IP allow-list (`X-Forwarded-For`), a rate
  limit that resets with a new client IP, an identity header added after login at the edge.
- A plain copy of that header sent by you is ignored or overwritten (that is the control working).
- For hop-by-hop: any chain of two proxies, or a proxy in front of an app that reads a header the proxy adds.

## Do
1. Definition [T21]: a mutation is a form of a header that the front end skips and the back end still
   processes. The front end then neither strips nor overwrites it.
2. Is your mutation parsed, and by whom? The `Content-Length` comparison [T21], four single requests on a
   route that takes a body:
   a. plain `Content-Length` with a valid then a junk value: a different error for junk shows some server
      parses it;
   b. the mutated header with a valid value: an answer identical to the plain valid case shows the mutation
      does not break the request;
   c. the mutated header with a junk value: an error different from the plain junk error comes from a
      different server. The front end ignored the mutated header, the back end parsed it.
   Step c is single-request and leaves nothing queued, but a back end that reads a second, different length is
   one step from a desync: do not send two conflicting valid lengths on a program.
3. Mutations read in the sources (more in the skill `desync-mutations`):
   - junk after a space in the name: `X-Forwarded-For abcd: z`, `Content-Length abcd` [T21];
   - a vertical tab after the colon: `X-Forwarded-For:` + byte `0b` + `z` [T21];
   - a space before the colon, a leading space before the name [K25];
   - with HTTP/2 at the front: a header name starting with a space, folded into the previous header by a back
     end that still supports line folding; a colon inside a name [K21].
   All need raw bytes: `bh-sock` (à venir). `q` and the gate reject or normalise them.
4. Apply the working mutation to the header that matters, on your own account, with a value whose effect you
   can read back: your other identity's tenant, a private-range IP on a route that answers 403 to you. One
   request, one control (the plain header, still ignored). Cases in [T21]: an API gateway IP restriction passed
   with `X-Forwarded-For abcd: z`; a login rate limit that gave five more attempts with the vertical-tab form
   (cycling values gave no more: low impact).
5. Hop-by-hop [ND]. A request may list headers in `Connection` to be consumed by the next hop:
   `Connection: close, X-Forwarded-For`. A proxy that honours the list removes that header before forwarding.
   - Does the first proxy honour it? List a header whose absence you can see, on your own session:
     `q -a <identity> -i -n 400 -H 'Connection: close, Cookie' <url of a page that needs login>`. The anonymous
     answer = honoured.
   - Is the list forwarded further? List a header you did not send but a later hop adds; a changed answer
     suggests a later hop received the list.
   - What it buys [ND]: the back end sees the proxy's address when `X-Forwarded-For` is stripped (a local-IP
     allow-list may then pass); a WAF-required header never reaches the app; error fingerprints.
   In the author's tests HAProxy and nginx passed `Connection` through; Apache httpd did not forward the list;
   Varnish only with non-default configuration; quick tests suggested Cloudflare and CloudFront do not.
6. Guessing which internal header exists [K24]: when the back end can be reached past the front end's rewrite,
   a trusted header shows as a timing or content difference. Skill `timing-side-channel`; never a wordlist loop
   through `q`.
7. Lineage note: the header, the mutation id, which hop ignored it.

## Proof
- Hop-by-hop (clean requests): proof.json with `attack` = the request with the `Connection` list, expecting
  the marker of the bypassed control; `control` = the same request without the list, expecting the refusal.
- Mutation (raw bytes): a finding with an observation, `-e <bh-sock output of attack and control>`;
  `--not-proven "not replayable by proof.json: the mutation needs raw bytes"`.
- Both: `--counter` is the plain header being ignored; `--severity-if` names what the trusted header controls.

## Never
- Use a smuggled identity or tenant header to read an object that is not one of our identities'. The proof is
  on our second account.
- Cache poisoning by stripped header ([ND] shows a cacheable 404 in a lab): a cached error on a real URL is a
  denial of service for its visitors. Lab only.
- Loop a header wordlist or a value list (rate-limit "bypass" by cycling IPs is load and is out of most scopes).
- Two different valid `Content-Length` values in one request on a program (CL.CL is a desync: skill
  `http1-desync`). [T21] notes CL.CL testing can poison another user's socket.

## False positives
- With-and-without rule: the mutated header accepted but not needed (same answer without it) is not a bypass.
- The application ignores the header for everyone; the "effect" came from another change in the request.
- Hop-by-hop "honoured" by the gate itself: the gate is a proxy on your path. Check in the flow journal
  (`bh-flows`, or `bh-web net` for browser requests) that the `Connection` line and the listed header left the
  gate as written. Not verified here: whether the gate consumes a `Connection` list.
- A 403 from the edge WAF on the odd byte: not the application's answer.
- [T21]: many servers parse both `Content-Length` forms and reject a mismatch: a difference in step 2c is a
  lead, not a result.

## Watch
- The same discrepancy read as V-H or H-V leads to CL.0 or 0.CL: skill `desync-discrepancy-0cl`. Header
  smuggling is the finding you can prove without touching a shared connection.
- A header injected through the path (`%0d%0a`) is a different root cause with the same effect: skill
  `crlf-request-injection`.
- [K25]: on the ALB-plus-IIS pair, header smuggling for IP spoofing remained possible after the desync route
  was closed.
