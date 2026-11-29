---
name: cache-key-poisoning
description: Use after the agent skill `web-cache` when a cache is confirmed and the simple header test found nothing, or found a reflection you cannot yet reach. Works out what the cache key really contains (port, query, normalisation, concatenation without separators) and which input is used but not keyed. Every test on a key that is ours alone.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[K18] James Kettle, "Practical Web Cache Poisoning", https://portswigger.net/research/practical-web-cache-poisoning
[K20] James Kettle, "Web Cache Entanglement: Novel Pathways to Poisoning", https://portswigger.net/research/web-cache-entanglement
[B26] Alex Brumens (YesWeHack), "Cache key injection" research, https://www.yeswehack.com/lab/research-cache-key-injection
[K21] Kettle, "HTTP/2: The Sequel is Always Worse" (white paper), https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Kettle-HTTP2-The-Sequel-Is-Always-Worse-wp.pdf
[K26] Kettle, "Meet the HTTP Terminator" (white paper, "Range cache poisoning"), https://portswigger.net/kb/papers/gkaicuremal/http-terminator.pdf
Videos this skill was planned from, not read (no transcript):
- Practical Web Cache Poisoning: Redefining 'Unexploitable' (Kettle) — https://www.youtube.com/watch?v=j2RrmNxJZ5c
- Web Cache Entanglement: Novel Pathways to Poisoning (Kettle) — https://www.youtube.com/watch?v=bDxYWGxuVqE
- Cache Key Injection: Smuggling Poison Through the Door (Brumens) — https://www.youtube.com/watch?v=_KjOdvpgfqg
  (its CPDoS part is out of bounds for this harness and was not looked for)
- How Cache Poisoning Led to Critical Account Takeover in TikTok's Web — https://www.youtube.com/watch?v=IFMOtEqqF1A
- Best Technical Takeaways from PortSwigger Top 10 2025 (Critical Thinking 163) — https://www.youtube.com/watch?v=UFBShXRpZtA
-->
# Cache key: what is keyed, what is not

## When
- `X-Cache`, `CF-Cache-Status`, `Age`, `Via` in answers, and the skill `web-cache` proved your buster is keyed
  on at least one path.
- An input is reflected or changes the answer (a header, a parameter, the port, the scheme).
- Not before that: a cache whose behaviour you have not mapped is not safe to test.

## Do
1. Pick a cache oracle [K20]: a cacheable page that tells hit from miss (a header, `Age`, timing) and, ideally,
   reflects the full URL and one parameter. All probing goes through it.
2. Probe the key, two requests at a time [K20]: send a request, then one that differs in a single component.
   A HIT on the second = that component is not in the key. Components to test, one each:
   - the port: `Host: <host>:1337` then `Host: <host>` (the gate refuses a forged Host through `q`: `bh-sock`,
     à venir; and see Never);
   - the query string as a whole (`?q=bhxA` then `?q=bhxB`);
   - single parameters (`utm_content` and other analytics names are often excluded);
   - encoding: `?q=%22` then `?q="` raw (raw needs `bh-sock`; `q` encodes);
   - the scheme, the `Accept` and `Origin` headers.
3. No query in the key: your buster must live elsewhere [K20]. One of: `Origin: https://bhx12345.<host>`,
   `Accept-Encoding: gzip, deflate, bhx12345`, `Accept: */*, text/bhx12345`, `Cookie: bhx12345=1`; or a path
   form the origin normalises and the cache keys: `//` (Apache), `/%2F` (nginx), `/index.php/xyz` (PHP),
   `/(A(xyz))/` (.NET). Prove the buster is keyed (MISS then HIT on its own) before anything else. None works:
   `bh-note blocked other "cache on <path>: no keyed buster"` and stop.
4. Unkeyed inputs worth one request each, on the buster [K18]: `X-Forwarded-Host`, `X-Host`,
   `X-Forwarded-Server`, `X-Forwarded-Scheme` (with `X-Forwarded-Host` it turned answers into redirects),
   `X-Original-URL` and `X-Rewrite-URL` (path override on some frameworks). Effects seen: a script `src`, an
   Open Graph or canonical URL, a redirect, a `data-` attribute read by scripts.
5. Key transformations [K20], each exploitable only together with a reflection:
   - parameter cloaking: the cache's parser and the app's disagree on where a parameter ends.
     `/?x=1?<excluded param>=<value>` (a second `?`), `/search?q=help?_=payload&!&search=1` (a regex that removes
     `_=…&`), and on Rails `;` as a separator: `/jsonp?callback=legit&utm_content=x;callback=<value>` (the key
     holds `callback=legit`, the app takes the last `callback`);
   - fat GET: a GET with a body `param=<value>`; some frameworks let the body override the query while the key
     holds the query. Named: Varnish without the default body removal, Cloudflare, Rack::Cache with Rails apps;
   - key normalisation: a key built from the decoded URL makes `/?q=%22…` and `/?q="…` one entry, so a
     reflection that only fires on the raw form can be stored for the encoded URL a browser would send.
6. Key injection, concatenation without separators [B26]. nginx builds the key as a plain string, by default
   `$scheme$proxy_host$request_uri`; a custom `proxy_cache_key "$scheme$host$request_uri$http_accept"` loses the
   boundary between path and header: `/admin` + `Accept: */*` and `/ad` + `Accept: min*/*` are the same key.
   Detection [B26], on a harmless pair of your own: request `/<path>bhxAB` with the keyed header `X`, then
   `/<path>bhxA` with the header `BX`. The second is a HIT with the first one's body = concatenated key.
   The older form of the idea is in [K20]: a key with unescaped delimiters (`__`) lets a header value and a
   query value collide.
   - behind a CDN: a request with an `Authorization` header may bypass the CDN's cache and still be stored by
     an nginx origin cache (`CF-Cache-Status: BYPASS` with `X-Cache: MISS` then `HIT`) [B26];
   - scheme confusion needs four things at once: the key starts with `$scheme$host`, arbitrary Host accepted,
     the same app on 80 and 443 without redirect, Host reflected in a script `src` on a cacheable page [B26].
7. HTTP/2 inputs [K21]: `:scheme` with a URL prefix, or a second `:path`, may enter the origin's view and not
   the key. Skill `http2-downgrade`, step 7.
8. Lineage note: the key as you now know it, component by component.

## Proof
proof.json on the buster only (as in `web-cache`): `setup` sends the input, `attack` = the same URL without the
input expecting the reflected value, `control` = another buster expecting it absent. Key collision of step 6:
`setup` = the first request, `attack` = the split request expecting the first body, `control` = the split
request with one byte changed expecting a MISS. In `--not-proven`: the lifetime seen (`Age`, `max-age`), and that
no URL real users request was touched.

## Never
- Store anything under a key a real user can ask for. Cache-buster always, proved keyed first.
- The unkeyed port or a bad Host value as a test on a shared page: [K20] calls it a persistent single-request
  denial of service. Lab only.
- Internal (application-level) caches [K20]: they often have no key at all, so no buster isolates you; the
  paper's author poisoned pages site-wide by accident. Signs: your old and new markers in one answer, a marker
  on a page you never requested. On the first sign stop and write a `blocked` note with the request you sent.
- Cache-poisoned denial of service in any form (oversized headers, bad methods, stripped headers).
- `PURGE` or vendor purge methods; request floods to win a race against expiry ([K18] times the request just
  after expiry instead; here one request, and if it misses, it misses).
- Key collision against a path that holds another user's or an admin's content: collide two paths of your own.

## False positives
- A cached answer hides the input: you tested without a buster and saw somebody's copy [K18].
- Reflected but never stored (the answer sets a cookie, or `Cache-Control: private`): no impact.
- Works from your tool, not from a browser: a keyed difference (`Accept-Encoding`, the buster header) [K18].
- A HIT from a different edge location than the one you poisoned; regional caches do not share entries [K18].
- Reflection that is HTML-encoded, or a redirect to HTTP that browsers block as mixed content [K18].
- `Vary` lists the header: it is keyed after all.

## Watch
- What makes a poisoning critical is the gadget, not the cache: a script import or a redirect that carries a
  token. The triage-side case studies are in a video with no transcript yet (TikTok talk above): to verify.
- Range responses without a 206 status may be stored as full pages ([K26] calls it hypothetical): a fact, no test.
- A desync is the other way into a cache (the response of one request stored for another URL): lab only, skills
  `response-desync` and `http2-downgrade`.
- Delimiter and normalisation differences between cache and origin: skill `cache-deception-delimiters`.
