---
name: waf-parser-differential
description: Use when a payload you have reason to believe would work is refused by an edge filter (a WAF block page, a 403 or 406 with the edge's banner) and the request has a body or a structure the WAF and the application may parse differently - content type, multipart layout, protocol version, encoding. Changes the envelope, never the volume.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[WF]  Akhavani, Jabiyev, Kallus, Topcuoglu, Bratus, Kirda, "WAFFLED: Exploiting Parsing Discrepancies to Bypass
      Web Application Firewalls" (abstract only), https://arxiv.org/abs/2503.10846
[KL]  Amit Klein, "HTTP Request Smuggling in 2020" (white paper, the part on mod_security CRS 3.2.0),
      https://i.blackhat.com/USA-20/Wednesday/us-20-Klein-HTTP-Request-Smuggling-In-2020-New-Variants-New-Defenses-And-New-Challenges-wp.pdf
[BN25] Barnett and Barnett, "Lost in Translation" (slides, overlong encoding against a regex),
      https://i.blackhat.com/BH-USA-25/Presentations/USA-25-Barnett-Lost-In-Translation-Exploiting-Unicode-compressed.pdf
[K25] Kettle, "HTTP/1.1 must die" (white paper), https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf
[PS]  PAQUETS-SOCKETS.md (http-garden as the model for differential tests in the lab).
Videos this skill was planned from, not read (no transcript):
- WAF Bypass Techniques Using HTTP Standard and Web Servers' Behavior (Soroush Dalili) — https://www.youtube.com/watch?v=tSf_IXfuzXk
  (prio 1; its written version could not be fetched: its techniques are listed under Watch as unverified)
- Parser Differentials: When Interpretation Becomes a Vulnerability (joernchen) — https://www.youtube.com/watch?v=Dq_KVLXzxH8
-->
# WAF and application parsing differently

## When
- The block comes from the edge, not the application: the block page or banner is the WAF's, and a harmless
  request to the same route passes (see `false-positive-traps`: an edge 403 is not the application refusing).
- You hold a reason to think the payload matters behind the filter: an error, a reflection, a behaviour seen
  with a milder input. No reason = no bypass work.
- The program does not forbid WAF evasion (some do: read the scope block).

## Do
1. State the pair: what the WAF must parse to see your payload (a form body, a JSON string, a multipart field,
   a header) and what the application parses. The work is to make the first parser miss what the second reads.
2. Content-type switch, one request [WF]: more than 90 % of the sites tested in the paper accepted
   `application/x-www-form-urlencoded` and `multipart/form-data` interchangeably. Resend the same field in the
   other type: `q -a <identity> -X POST -H 'Content-Type: multipart/form-data; boundary=bhx' -d '<multipart
   body>' <url>`. Same application behaviour and no block = the WAF inspects one type less well.
3. Mutate the envelope, not the payload [WF]: the paper's fuzzer changed non-malicious parts (headers and body
   segments of `multipart/form-data`, `application/json`, `application/xml`) until the WAF stopped seeing the
   payload while the application still accepted it: 1,207 confirmed bypasses over AWS, Azure, Cloud Armor,
   Cloudflare and ModSecurity. The abstract does not list the mutations: only step 2 and the rows below are
   usable from what was read. One change per request, each with the control (the unchanged envelope, blocked).
4. Rule-shaped gaps read in [KL] (mod_security CRS 3.2.0, fixed in 3.3.0-rc2; they show how rules reason):
   - a rule that looks for ` HTTP/1.0` or ` HTTP/1.1` in a body misses `HTTP/1.2`, which IIS, Apache, nginx,
     node.js and Abyss serve as 1.1;
   - a rule on newlines in argument names is avoided by moving the CR LF into a parameter value (`xy=…`);
   - `Content-Type: text/plain` on the same body skipped the argument checks at paranoia level 2 and below.
   On a current rule set these exact gaps are closed; the method (find what the rule keys on, move one token)
   is what transfers.
5. Encoding the filter's regex cannot read [BN25]: an overlong UTF-8 space (`%C0%A0`) between keywords is not
   `\s` to a regex engine. Only useful if the back end accepts overlong forms: prove that first with the
   anchor probe of the skill `unicode-normalization`.
6. Raw-level differences need `bh-sock` (à venir): a header form the WAF skips and the server reads (skill
   `header-smuggling`), chunked bodies with extensions (skill `desync-mutations`: single-request use only), an
   HTTP/2 field the WAF does not map. [K25] notes WAFs now block obfuscated `Transfer-Encoding` and request
   lines in bodies by regex, and that "everything looks secure until you make the tiniest change".
7. A bypass is a means. Hand the working envelope to the class skill (`sqli`, `xss`, `ssti`, `path-traversal`),
   which proves the flaw behind with its own limits.
8. Lineage note: the WAF (banner, block page marker), the envelope that passes, the control that is blocked.

## Proof
The class skill's proof.json, with two additions:
- `control`: the same payload in the normal envelope, expecting the WAF's refusal (status and a marker of its
  block page);
- `--summary` says which envelope property made the WAF miss it.
A bypass with nothing proved behind it: `bh-note fact "<host>: WAF does not inspect <envelope>" -e <both raw
exchanges>`, not a finding.

## Never
- Payload lists, encoders in a loop, or "try everything until one passes": each blocked request is logged on
  their side and many programs ban on it. A handful of single, reasoned requests.
- Oversized bodies or padding to exceed the WAF's inspection size: a giant payload is on the forbidden list
  of this harness whatever it achieves.
- Slow or fragmented delivery to outlast the WAF's buffering.
- A destructive payload "because it finally passes": the class skill's limits do not relax behind a bypass.
- Differential fuzzing against a live WAF. That is lab work: the same request through a chain of proxies and
  servers you run, compared hop by hop (the http-garden model [PS]).

## False positives
- The envelope passes because the application no longer parses the field either (the multipart was malformed
  for both): the application must show it read your value.
- The block was rate-based or reputation-based; a second identical request passes or blocks at random.
- A 200 with the WAF's challenge page inside.
- The gate normalised your envelope (it validates headers in HTTP mode [PS]): check the bytes that left.

## Watch
- To verify with the transcripts, not usable yet: Dalili's request-level techniques (per SELECTION.md's reading
  of its chapters: HTTP/0.9, pipelining, body encodings, deviations from the RFCs) and joernchen's general
  method for JSON, JWT and YAML differentials.
- The paper's defence is a normalising proxy that rejects non-compliant requests [WF]: a target that has one
  answers every odd envelope with the same clean 400.
- Vendors acknowledged the findings and some paid [WF]: a reproducible WAF-parsing gap can be reportable to
  the WAF vendor's own program, if that program is in our scope. It usually is not.
