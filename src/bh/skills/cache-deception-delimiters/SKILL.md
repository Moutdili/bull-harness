---
name: cache-deception-delimiters
description: Use when a cache stores by rule (static extensions, static directories, fixed file names) in front of an origin whose framework cuts paths at characters the cache does not (`;` `.` `%00` `%0a`), or normalises `..%2f` differently. Extends the agent skill `web-cache` with the method to find the origin's delimiters and build the one URL that stores your own private page.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[D24] Martin Doyhenard, "Gotta cache 'em all: bending the rules of web cache exploitation",
      https://portswigger.net/research/gotta-cache-em-all (the article's per-product tables are images and were
      not read: only what its text states is used; URL shapes marked "shape" follow its text)
Videos this skill was planned from, not read (no transcript):
- Gotta Cache 'em all (Doyhenard) — https://www.youtube.com/watch?v=70yyOMFylUA
- Best Technical Takeaways from PortSwigger Top 10 2024 (Critical Thinking 113; wildcard cache deception) — https://www.youtube.com/watch?v=qweWTVkoiGc
Ours: the two-identity proof and the sibling control (from the agent skill `web-cache`).
-->
# Cache deception by delimiter and normalisation

## When
- The skill `web-cache`, deception steps 2 and 3, found no cached copy with the simple suffixes.
- A cache rule is visible: files ending `.css` or `.js` get `HIT`, everything under `/static` or `/assets` does,
  or `/robots.txt` and `/favicon.ico` do.
- The origin is a framework with path parameters or format suffixes (Java/Spring, Rails), or nginx with
  rewrites, or OpenLiteSpeed.

## Do
1. Marker and target as in `web-cache`: a page of user-a that holds a marker only user-a has. All requests
   below are user-a's, on names nobody else will ask for (`bhx` plus five digits in every URL).
2. Origin delimiters [D24]. Take a non-cacheable answer as reference R0 (the page itself, with
   `Cache-Control: no-store` or `private`).
   a. `q -a user-a -n 300 '<origin>/account' ` then `…/accountbhx12345`: the second must differ from R0 (else
      the route ignores suffixes: pick another page).
   b. `…/account<char>bhx12345` for one character at a time: an answer identical to R0 = the origin treats
      `<char>` as a delimiter. Candidates the article names: `;` (Spring matrix variables), `.` (Rails format),
      `%00` (OpenLiteSpeed), `%0a` (nginx with a prefix rewrite), also `$` and `#` encoded; test raw and
      percent-encoded forms. A dozen single requests, not an ASCII sweep.
3. Cache delimiters: caches usually cut at `?` only. On a cacheable file, `…/app.css<char>bhx12345`: a HIT with
   the file's body = the cache also cuts there (then that character is useless for deception).
4. Decoding and dot-segments [D24]:
   - origin: `…/account?bhxA` against `…/bhx/..%2faccount?bhxA`; same body = the origin decodes and resolves;
   - cache: the same pair on a cacheable file, comparing cache headers; same entry = the cache normalises the
     key. From the article's text: CloudFront, Azure and Imperva normalise before applying rules; Cloudflare,
     Google Cloud and Fastly do not; nginx, IIS and OpenLiteSpeed normalise at the origin. Verify, the tables
     were not read.
5. Build one URL from what you found (shapes from [D24]):
   | cache rule | condition | URL shape |
   |---|---|---|
   | static extension | origin delimiter `D` the cache keeps | `/account<D>bhx12345.css` |
   | static directory | cache normalises, origin cuts at `D` | `/account<D>%2f%2e%2e%2fstatic/bhx12345` |
   | static directory | origin normalises, cache does not | `/static/..%2faccount?bhx12345` |
   | static file name | cache normalises, origin cuts at `D` | `/account<D>%2f%2e%2e%2frobots.txt?bhx12345` |
   The dot-segment is encoded so that a browser would not resolve it before sending.
6. Request it as user-a (`q -a user-a -i -n 400 '<url>'`): your page and a cache header saying stored or, on a
   second request, HIT.
7. The test that matters: the same URL with no session (`q -i -n 400 '<url>'`). Your marker in the anonymous
   answer = stored and served to anyone.
8. Twin control: a sibling URL (other digits) never requested while logged in, anonymous: no marker.
9. Poisoning by key normalisation [D24] (the mirror image, no victim interaction): a path the origin answers
   with reflected input (a 404 that echoes the path) stored under the key of another path because the cache
   resolves `..%2f` and the origin does not, or the reverse with a delimiter. On a program the "other path" is
   a buster-suffixed URL of ours, never a real page: if no keyed buster can be part of that key, do not send it.
10. Lineage note: the origin's delimiters, whether cache and origin normalise, the rule that stored the page.

## Proof
As in `web-cache`: proof.json with `setup` as user-a on the URL (expects the marker), `attack` with
`"as": null` on the same URL (expects the marker), `control` with `"as": null` on the sibling URL (marker
absent). `--summary` names the delimiter and the rule; `--not-proven` gives the lifetime seen and states that
only user-a's page was stored.

## Never
- Store a page with more personal data than the marker needs; the copy is public until it expires.
- Use a file name real users request as the stored key without a query buster of ours (`/robots.txt` alone).
- Poison a key that belongs to a real page (step 9 without a buster in the key).
- Send the URL to anyone, or wait for "a victim": deception is proved with our two sessions.
- Sweep characters or extensions in a loop.

## False positives
- Identical generic error pages make any character look like a delimiter: R0 must be the real page, compared
  in full (size and hash), and step 2a must have failed first.
- A HIT on an answer without the marker (the login redirect was stored: no impact).
- `Cache-Control: no-store` honoured: MISS every time. But a static rule can override `no-store` on some
  CDNs [D24]: test, do not assume either way.
- The marker shown because your cookie was still sent on the "anonymous" request.
- The gate or the client rewriting `%2f%2e%2e%2f`: check the path that left in the flow journal.

## Watch
- The same delimiter table opens access rules at the proxy: skill `proxy-path-confusion`.
- IIS treats a backslash as a slash; a cache that does not convert it disagrees with it [D24].
- A cache that treats `#` as a delimiter (the article cites Azure) cuts the key at a fragment the origin still
  receives: the front-end-delimiter form of step 9.
- Defence line for the report: `no-store` and `private` on dynamic pages, the CDN honouring them over static
  rules, and no key normalisation.
