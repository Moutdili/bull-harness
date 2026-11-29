---
name: protocol-smuggling-ssrf
description: Use with the agent skill `ssrf` when a server-side fetch validates a URL with one parser and requests it with another, or lets CR LF reach the request it builds; and when an in-scope service speaks a text protocol on TCP (SMTP and the like) whose message framing can be tested with raw bytes (`bh-sock`, à venir).
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[O17] Orange Tsai, "A New Era of SSRF - Exploiting URL Parser in Trending Programming Languages!" (slides 9
      to 28 read), https://www.blackhat.com/docs/us-17/thursday/us-17-Tsai-A-New-Era-Of-SSRF-Exploiting-URL-Parser-In-Trending-Programming-Languages.pdf
[SC23] Timo Longin (SEC Consult), "SMTP Smuggling - Spoofing E-Mails Worldwide",
      https://sec-consult.com/blog/detail/smtp-smuggling-spoofing-e-mails-worldwide/
[TH23] Daniel Thatcher, "Split-second DNS rebinding in Chrome and Safari",
      https://www.intruder.io/research/split-second-dns-rebinding-in-chrome-and-safari
Videos this skill was planned from, not read (no transcript):
- A New Era of SSRF: Exploiting URL Parser (Orange Tsai) — https://www.youtube.com/watch?v=voTHFdL9S2k
- SMTP Smuggling – Spoofing E-Mails Worldwide (37C3) — https://www.youtube.com/watch?v=V8KPV96g1To
- SQL Injection Isn't Dead: Smuggling Queries at the Protocol Level (Gerste) — https://www.youtube.com/watch?v=Tfg1B8u1yvE
- When TLS Hacks You (Joshua Maddux) — https://www.youtube.com/watch?v=udpamSmD_vU
- New Techniques for Split-Second DNS Rebinding (Daniel Thatcher) — https://www.youtube.com/watch?v=uVGdZ-i2JeI
- State of DNS Rebinding Attacks & Singularity of Origin — https://www.youtube.com/watch?v=y9-0lICNjOQ
Nothing was read for Gerste's and Maddux's talks: they appear below only as limits.
-->
# Protocol smuggling and low-level SSRF

## When
- A feature fetches a URL you give (webhook, import, preview, PDF or screenshot service) and the skill `ssrf`
  found a filter: a host allow-list, a port check, a scheme check.
- The fetching side builds its own HTTP request from your URL (a script language's HTTP library).
- Or: the scope lists a non-HTTP service (a mail submission host, a custom line protocol) and carries `raw_tcp`.

## Do
1. The principle [O17]: the check and the request are made by two different parsers. Find the URL they read
   differently. Destination for every test: a payload host of the scope block, on two different ports or
   names, so that "which one was contacted" is the whole proof. None declared:
   `bh-note blocked other "no payload host declared"`.
2. Authority confusion [O17], one URL per request:
   - `http://<A> &@<B># @<C>/` (spaces as shown): in 2017, Python's urllib2 and httplib contacted A, requests
     contacted B, urllib contacted C;
   - `http://<host>:<port1>:<port2>/`: PHP `parse_url` and Perl `URI` saw the last port while PHP `readfile` and
     Perl `LWP` connected to the first;
   - general rule from the RFC grammar: `userinfo@host:port`. Put the allowed name where one parser reads the
     host and the payload host where the other does.
   The slides' matrix (2017): port confusion in Perl LWP, PHP's http wrapper, cURL; host confusion in Python
   urllib, Java `net.URL`, PHP's http wrapper, cURL; path confusion in NodeJS `http`. Library versions have moved:
   the forms are probes, not promises.
3. CR LF in the URL [O17]: several HTTP libraries wrote `%0D%0A` from the path or the host into the request
   they sent (2017 matrix: path — Python httplib, Ruby Net::HTTP, NodeJS http; host — Python httplib, urllib,
   urllib2, Ruby Net::HTTP, Java `net.URL`, Wget). Probe: a URL to the payload host with
   `%0D%0AX-Bhx:%20bhx12345` in the path; the request received by the payload host shows `X-Bhx` on its own
   line = injection into the outgoing request. That is a finding (header injection in a server-side request).
4. What the paper does next, and this harness does not on a program: aim the injected lines at a text service
   on the fetcher's localhost (`http://127.0.0.1:25/%0D%0AHELO …`). Plain HTTP fails there (the server reads
   `GET /` first and closes); the `https://` form puts the injected lines in the TLS SNI field, sent in clear
   before any HTTP, so the mail server reads commands. Lab only: see Never.
5. Text protocol on TCP in scope (`bh-sock`, à venir). The SMTP smuggling method is the template [SC23]:
   find the message terminator and ask whether two implementations agree on its variants.
   - standard end of data: `<CR><LF>.<CR><LF>`;
   - variants tested: `<LF>.<LF>`, `<LF>.<CR><LF>`, `<CR>.<CR>`, `<CR><LF>.<CR>`, `<CR>.<LF>`, and forms with a
     null byte (`<CR><LF>\x00.<CR><LF>`);
   - outbound question: does the sending server pass the variant through unchanged (instead of dot-stuffing,
     rewriting or rejecting it)? Inbound question: does the receiving server treat it as end of data?
     Smuggling needs both. A receiver that ignores the variant keeps waiting: a hang or timeout.
   - read in the article: `<LF>.<CR><LF>` passed outbound at two large providers (fixed in 2023); `<CR>.<CR>`
     was accepted inbound by one gateway product in its default setting; Postfix and Sendmail accepted
     bare-LF forms inbound by default at the time. Pipelining support decides whether text after the early
     end of data is run as commands.
   For any line protocol the questions are the same: what ends a line, what ends a message, what does each
   side do with a lone CR, a lone LF, a null byte.
6. One inbound probe is enough to learn a receiver: a message to one of our own mailboxes whose body contains
   one variant followed by a marker line; `bh-mail <identity>` shows whether the mail was cut at the variant.
   The gate refuses other recipients; so do we.
7. Lineage note: the fetcher's library if an error named it, the URL form that split check and request, or
   the terminator variants the service accepts.

## Proof
- URL confusion or CR LF: the payload host's record of the request (source address, port contacted, the raw
  request with the injected line) next to the URL you submitted; `control` = the same URL in its plain form,
  refused by the filter or arriving without the line. proof.json holds the submitting requests.
- Text protocol: the `bh-sock` transcript (bytes and times each way) and the mailbox view. A finding only if
  the split message did something a normal message cannot.

## Never
- Aim a server-side request at an address that is not a payload host or an in-scope host: localhost services,
  internal ranges, metadata endpoints. The paper's chains (a URL to an internal service, then commands to a
  cache or mail server, then code execution) are the reason this rule exists.
- Send mail that claims another sender, or to any mailbox that is not ours. Spoofing proof-of-concepts in
  [SC23] went to real providers: not here.
- Scan mail servers or sweep terminator variants across hosts ([SC23] itself warns of blocklisting).
- Binary-protocol smuggling by length overflow (the Gerste talk): it needs payloads of about 4 GiB per
  SELECTION.md's notes. Giant payloads are forbidden; lab only, and nothing was read to guide it.
- DNS rebinding and TLS-session SSRF against a program: they need an authoritative DNS server, a web or TLS
  server we control, and a victim-side browser or fetcher pointed at it [TH23]. The harness has none of these
  and must not improvise them. If a feature renders attacker pages in a headless browser (screenshots, PDF
  export: the rebinding targets named in [TH23]), write the fact and stop:
  `bh-note fact "<feature> renders remote pages in a headless browser" -s "rebinding not testable from here"`.

## False positives
- The payload host saw a DNS lookup only, or a request from your own client.
- The injected `X-Bhx` appears inside the path of the received request line (URL-encoded), not as a header line.
- The fetcher follows redirects and the "confusion" was your own redirect.
- A mail cut by the client library that submitted it, not by the server under test.

## Watch
- [O17] is from 2017: most of its exact cases are patched. Its lasting content is the method and the list of
  places CR LF can ride (path, host, SNI).
- A fetcher's error message often names the library and version: a fact for the board.
- [TH23] for the report writer: rebinding in seconds works by answering with a public AAAA and a private A
  record (Chrome falls back when the public server resets) or by delaying one answer (Safari); Chrome's
  private-network protection did not cover iframes at the time.
