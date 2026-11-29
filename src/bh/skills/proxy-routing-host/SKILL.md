---
name: proxy-routing-host
description: Use when one address serves several hosts through a reverse proxy (a wildcard certificate, 421 Misdirected Request, a default vhost page, different Server banners per Host) and you want to know what decides the routing - the Host header, the request line, or only the first request of a connection. Most forms need raw bytes (`bh-sock`, à venir); the gate refuses a forged Host through `q`.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[K17] James Kettle, "Cracking the Lens: Targeting HTTP's Hidden Attack-Surface",
      https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface
[K22] James Kettle, "Browser-Powered Desync Attacks" (white paper, section "Connection state attacks"),
      https://i.blackhat.com/USA-22/Wednesday/us-22-Kettle-Browser-Powered-Desync-Attacks-wp.pdf
[K22b] James Kettle, "HTTP/3 connection contamination", https://portswigger.net/research/http-3-connection-contamination
[K24] James Kettle, "Listen to the whispers: web timing attacks that actually work",
      https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work
[K21] Kettle, "HTTP/2: The Sequel is Always Worse" (white paper), https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Kettle-HTTP2-The-Sequel-Is-Always-Worse-wp.pdf
Videos this skill was planned from, not read (no transcript):
- Cracking the Lens: Targeting HTTP's Hidden Attack-Surface (Kettle) — https://www.youtube.com/watch?v=zP4b3pw94s0
- HTTP/3 Connection Contamination Made Simple (Kettle) — https://www.youtube.com/watch?v=-mHjTEp5SAc
- Attacking Secondary Contexts in Web Applications (Sam Curry) — https://www.youtube.com/watch?v=hWmXEAi9z5w
No primary source was read for "Host header attacks" in general (SELECTION.md lists it as uncovered).
Ours: which Host values may be sent.
-->
# Routing by Host, request line and connection state

## When
- Several in-scope names resolve to one front end, or the certificate is a wildcard.
- A wrong name gets a proxy answer rather than the application's: `421 Misdirected Request`, a connection reset,
  a vendor error page.
- You hold a second in-scope name that is routed differently (an admin or staging vhost you may test).

## Do
1. Values you may put in a Host or request line: in-scope names, and the payload hosts of your scope block.
   Nothing else: an internal name you guessed is not in scope until the scope says so.
2. Baseline with `q -i -n 400` on each in-scope name: status, `Server`, size. This is the routing table as the
   outside sees it.
3. First-request validation [K22], one connection, two requests (`bh-sock` with connection reuse, à venir):
   `GET / HTTP/1.1` + `Host: <allowed name>`, then `GET / HTTP/1.1` + `Host: <second in-scope name the proxy
   refuses when asked directly>`. Refused alone (reset, 421) and served as second request = the allow-list is
   applied to the first request only. Rare, per the paper.
4. First-request routing [K22]: same sequence. The second request reaches the first name's back end while
   carrying the second Host. Not a vulnerability alone; it is the lever for a Host-header effect on a back end
   that otherwise never sees a foreign Host: `POST /pwreset` + `Host: <payload-host>` answered
   `421` alone, `302` after a valid first request.
5. Request-line forms, single requests, raw [K17]. Each with the twin control (the normal request):
   | form | what a vulnerable proxy does |
   |---|---|
   | `GET http://<other in-scope name>/ HTTP/1.1` with `Host: <allowed name>` | routes by the request line, which takes precedence |
   | `GET @<payload-host>/ HTTP/1.1` | builds `http://<internal>@<payload-host>/` and connects to your host |
   | `Host: <allowed name>:80@<payload-host>` | parses the part after `@` as the host |
   | `GET <payload-host>:80/bar HTTP/1.1` | treats the path as a tunnel target (worked on few targets) |
   | `Host: <payload-host>` (plain invalid Host) | forwards to wherever the Host says |
   The proof of a misroute is the request arriving at the payload host (`<payload-host>`: none declared in the
   scope block → `bh-note blocked other "no payload host declared"`), or content of the other in-scope name
   coming back to you.
6. HTTP/2 variants [K21]: `:authority` = allowed name plus a `host` field with the other; a header name that
   contains a colon to produce a second Host line. Skill `http2-downgrade`, step 7.
7. Without a callback, by timing [K24] (skill `timing-side-channel` for the measurement):
   - validation: `Host: bhx12345.<target domain>` answered 404 while `Host: bhx12345.<other domain>` answered
     403 = the proxy forwards for the target's domain only (a scoped SSRF);
   - DNS: the same new name twice; a faster second answer suggests a lookup was cached, so the proxy resolves
     what you send;
   - control: a 63-character first label is rejected by the resolver's client without a lookup and came back
     faster than a 62-character one.
8. Pingback inputs that are not routing [K17]: a hostname in `X-Forwarded-For` or `True-Client-IP` resolved by
   DNS (a sign those headers are trusted, nothing more), a URL in `Referer` fetched by analytics, sometimes
   hours later. Facts for the board, each with the header that caused it.
9. Lineage note: what routes (Host, request line, first request), per front end.

## Proof
- A misroute with a second in-scope name: proof.json cannot send a forged Host (the gate refuses it). Finding
  with an observation and the raw exchange: `--summary "request line <form> on <front> is routed to <name>"`,
  `--counter "the same request with the normal request line"`, `-e <bh-sock output>`.
- A pingback: the callback record of the payload host next to the request that caused it (unique id in the
  name), and the time gap.
- Timing only: a CANDIDATE fact with the sample table (skill `timing-side-channel`).

## Never
- A Host, request line or CONNECT that names an address outside the scope: internal IPs, cloud metadata, other
  organisations' names. [K17] reached internal administration panels this way; here an internal answer is one
  fact (status and title) and a stop.
- Sweep names or ports through a misrouting proxy.
- Poison: a Host-dependent answer on a cacheable URL without your own keyed buster (skill `cache-key-poisoning`),
  or a password reset for an address that is not one of our identities.
- Hold a connection open to keep a routing decision alive.

## False positives
- A DNS lookup of your payload host is not a request routed to it [K17]; lookups also come from security
  products and resolvers hours later.
- Round-robin: only one of several front ends misroutes; the result appears one time in N [K17]. Record the
  ratio, do not hammer.
- A reflected Host in a page (a link, a canonical tag) without routing: that is reflection; whether it matters
  depends on a cache (skill `cache-key-poisoning`) or a mail (`bh-mail`).
- The gate refusing your request: its refusal is not the target's.

## Watch
- HTTP/3 connection contamination [K22b]: with a wildcard certificate, first-request routing and browser
  connection coalescing, a browser may send a request for one name down a connection the proxy pinned to
  another. HTTP/2 coalescing needs the names to share an IP; HTTP/3 proposes dropping that check. The author
  believes exploitation is rare. If step 4 is positive and the certificate is a wildcard, add one line to the
  finding; nothing to test from here.
- [K17] dates from 2017 and its targets are fixed; the request forms are what matters.
- A back end reached by an alternate route may trust headers the normal front end overwrites
  (`X-Forwarded-For` and the like) [K24]: skill `header-smuggling`.
