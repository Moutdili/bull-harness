---
name: proxy-path-confusion
description: Use when a reverse proxy applies path rules (a 403 on /admin, auth on some prefixes, static aliases) in front of an app server that parses paths differently - nginx before Tomcat or Jetty, Apache httpd with mod_rewrite or PHP-FPM, any `location` + `alias`. Tests `..;/`, `;params`, off-by-slash and the encoded question mark with plain requests `q` can send.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[O18] Orange Tsai, "Breaking Parser Logic: Take Your Path Normalization Off and Pop 0days Out" (slides, read:
      nginx off-by-slash, Spring cleanPath, the nginx + Tomcat `..;/` cases, the `;` ACL table),
      https://i.blackhat.com/us-18/Wed-August-8/us-18-Orange-Tsai-Breaking-Parser-Logic-Take-Your-Path-Normalization-Off-And-Pop-0days-Out-2.pdf
[O24] Orange Tsai, "Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server",
      https://blog.orange.tw/posts/2024-08-confusion-attacks-en/
Videos this skill was planned from, not read (no transcript):
- Breaking Parser Logic: Take Your Path Normalization Off (Orange Tsai) — https://www.youtube.com/watch?v=28xWcRegncw
- Confusion Attacks: Hidden Semantic Ambiguity in Apache HTTP Server (Orange Tsai) — https://www.youtube.com/watch?v=euO9WbYHm0s
- Attacking Secondary Contexts in Web Applications (Sam Curry) — https://www.youtube.com/watch?v=hWmXEAi9z5w
Ours: the harmless-file proof and the stop rules.
-->
# Path confusion between proxy and back end

## When
- Two banners or two error styles on one host: `Server: nginx` on normal pages and a Tomcat or Jetty error page
  (`HTTP Status 404 – /…`) on odd paths; a `JSESSIONID` cookie behind nginx [O18].
- A prefix is treated specially by the proxy: refused, authenticated, or served from disk (`/static`, `/assets`).
- `Server: Apache` with rewritten URLs, or PHP behind it.
- Compare with the agent skill `path-traversal` (application-level `../`): this one is about two parsers.

## Do
1. Fingerprint by error, one request each: `q -i -n 300 '<origin>/bhx12345'` (the app's 404) and
   `q -i -n 300 '<origin>/..;/bhx12345'`. An answer naming a path such as `/index.cfm/..;/x` or a servlet 404
   shows the proxy forwarded `..;/` untouched and what it prepends [O18].
2. `..;/` between nginx and a Java container [O18]. nginx sees `/..;/` as a directory name; Tomcat drops the
   `;…` path parameter and sees the parent directory. nginx rejects a real `/../` at the root with its own 400.
   - `q -i -n 400 '<origin>/<allowed prefix>/..;/<path the proxy refuses or does not route>'`
   - control: the refused path asked directly.
   The cases in the slides reached a second application's console on the same container; here the target of
   the test is a path you already know exists and the proxy refuses to you.
3. Path parameters against an access list [O18]. If the ACL cuts the path at the first `;` and the container
   strips each `;param` per segment:
   | URL | ACL sees | container serves |
   |---|---|---|
   | `/login;foo` | `/login` | `/login` |
   | `/login;foo/bar;quz` | `/login` | `/login/bar` |
   | `/login;/..;/admin` | `/login` | `/login/../admin` |
   One request with the third shape on a pair (allowed path, refused path) of your own account.
4. nginx alias off-by-slash [O18]: `location /static { alias /home/app/static/; }` (no trailing slash on the
   location) maps `/static../x` to `/home/app/static/../x`. The response pattern that reveals it:
   | status | URL |
   |---|---|
   | 200 | `/assets/app.js` |
   | 403 | `/assets/` |
   | 404 | `/assets/../settings.py` |
   | 403 | `/assets../` |
   | 200 | `/assets../static/app.js` |
   Send the 403 line and the last line: the file you already can read (`app.js`), reached through
   `/<prefix>../<directory name of the prefix on disk>/app.js`, same size and hash. That proves the alias
   escape without opening any other file.
5. Apache httpd confusion [O24], fixed in 2.4.60 (2024-07-01); each is one GET with an encoded `?`:
   - truncation: a `RewriteRule "^/user/(.+)$" "/var/user/$1/profile.yml"` style rule treats its result as a
     URL and cuts it at `?`. `/user/<your name>%2F<other file of yours>%3F` opens that file and drops the suffix.
   - flag misapplied: `RewriteRule ^(.+\.php)$ $1 [H=application/x-httpd-php]` matches before the cut:
     `/upload/<your file>.gif%3fooo.php` is handed to PHP. Do not send this with a file that contains code
     (see Never); the signal is the content type or an error from PHP on a harmless image.
   - ACL bypass: `<Files "admin.php">` with auth, PHP served through `SetHandler "proxy:unix:…fpm.sock|fcgi://…"`.
     `/admin.php%3Fooo.php` does not match the `Files` name, and PHP-FPM strips the `?` part. Signal: the auth
     prompt (401) disappears for the encoded form. Stop at the first page; do not act as admin.
   - DocumentRoot confusion: a server-level `RewriteRule "^/html/(.*)$" "/$1.html"` also tries the bare
     filesystem path: `/html/usr/share/<package>/<file>%3F`. Debian and Ubuntu grant `/usr/share` by default.
     Proof target: a documentation file of a package (a `README`, a `copyright`), never an application file.
   - handler confusion needs control of response headers from a CGI or an SSRF (`Location:` plus
     `Content-Type: server-status`): a chain, not a first probe.
6. Each try: `bh-note cover "GET <route shape>" path-confusion clean|suspect -e <raw path>`.
7. Lineage note: the two parsers, the form that passed, the prefix the proxy prepends.

## Proof
proof.json, clean requests, same identity:
- `attack`: the confused URL, expecting the marker of the content behind the rule (the hash or a string of the
  harmless file; the title of the refused page);
- `control`: the direct URL, expecting the proxy's refusal `{"status": [401, 403, 404]}`.
`bh-note finding "<title>" --severity <s> --class <path-traversal or access-control, as the program files it>
--url <url> --proof proof.json --summary "<proxy> forwards <form>; <back end> resolves it to <path>"
--not-proven "no file other than <harmless file> was read; no action taken on the reached page"
--counter "<...>" --severity-if "<...>" --severity-why "<...>"`.

## Never
- Read configuration, source, keys or user data to "show impact" (`settings.py`, `secret_key.txt`, a PHP source):
  the slides and the article do; the proof here is a harmless file or the status change.
- Upload or request anything that would execute (a GIF with PHP in it, a log-poisoning path). [O18] ends in
  code execution on a third party's console: that is the part not to copy.
- Change a setting or submit a form on a console reached this way.
- Loop a traversal wordlist. A handful of single requests chosen from the fingerprint.

## False positives
- Single-page apps answer 200 with the shell for any path: compare size and hash, not status.
- The client or the gate collapsed `/../` before sending: check the path in the flow journal; `..;/` and
  `/prefix../` are not dot-segments and should pass unchanged.
- The "refused" path was refused by the application, not the proxy: the confused form changes nothing.
- A 200 from a catch-all error page of the back end.
- Apache at 2.4.60 or later, or a distribution build with the fixes backported: a banner alone decides nothing.

## Watch
- The same disagreement decides what a cache stores: skill `cache-deception-delimiters` (delimiters `;`, `.`,
  `%00`, `%0a` per framework).
- Cloud front ends rewrite paths before your proxy sees them; note what the `..;/` probe echoed.
- To verify when the transcripts exist: Sam Curry's secondary-context method (finding the internal API a path
  is forwarded to). No written source for it was read; nothing from it is in this skill.
