---
name: unicode-normalization
description: Use when a filter (WAF, input validation, an allow-list on a name or a path) runs before a later layer decodes, truncates, case-folds or normalises the same bytes. Finds which transformation the back end applies with one reflected probe each, then sends the one encoded character that the filter does not see and the back end turns into the blocked one.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[BN25] Ryan Barnett and Isabella Barnett, "Lost in Translation: Exploiting Unicode Normalization" (Black Hat
       USA 2025 slides; read: slides 6 to 25 and 28 to 47 of the deck, i.e. the agenda, decoding errors, overlong
       encoding and the start of truncation; the rest of the deck was NOT read),
       https://i.blackhat.com/BH-USA-25/Presentations/USA-25-Barnett-Lost-In-Translation-Exploiting-Unicode-compressed.pdf
[BN26] Ryan Barnett, blog post "Lost in Translation: Exploiting Unicode Normalization",
       https://webappdefender.blogspot.com/2026/02/lost-in-translation-exploiting-unicode.html
Videos this skill was planned from, not read (no transcript):
- Lost in Translation: Exploiting Unicode Normalization — https://www.youtube.com/watch?v=ETB2w-f3pM4
- Beyond Normalization: The Expanding Unicode Attack Surface — https://www.youtube.com/watch?v=LrXhNzizQjk
  (no written source found for this 2026 talk: invalid bytes stopping a WAF regex, `?` substitutions, alternate
  encodings and its detection tools are NOT in this skill)
Not read, so absent: the confusables, casing and combining-diacritics parts of [BN25] (code points such as
fullwidth forms, long s, Kelvin sign), best-fit mappings, CVE-2024-4577.
-->
# Unicode decoding, overlong forms and truncation

## When
- A request is refused at the edge for one character (`<`, `'`, `/`, `.`, CR LF, a keyword followed by a space)
  and the application behind is known or suspected to transform input.
- A value is reflected or stored, so you can read what your bytes became.
- The root is an ordering fault: validate first, canonicalise after (CWE-180 in [BN25]). Every layer (CDN or
  WAF, load balancer, framework, database) may decode differently [BN26].

## Do
1. Never start with a payload. Start with a probe that shows the transformation, between two random anchors:
   `bhxA<probe>bhxB`, sent in the parameter, read back in the answer or in the stored value.
2. Is URL decoding multi-byte aware? [BN25] Probe `%CE%91` (U+0391, Greek capital alpha). A decoder that
   treats each byte alone and drops the top bit returns `N` followed by the control byte `0x11` (CE→4E,
   91→11). `bhxAN\x11bhxB` in the answer = 7-bit truncation of percent-decoded bytes. This is the check a
   scanner extension implements in the slides (`detectUrlDecodeError`).
   Related sign: `%E3%80%88script` (U+3008, left angle bracket) shown back as mojibake (`ã€ˆscript`) = bytes
   decoded one by one as Latin-1; shown as `〈script` = multi-byte aware.
3. Does it accept overlong UTF-8? [BN25] Overlong = a character encoded with more bytes than needed, invalid
   by the standard, accepted by some decoders. Two-byte forms: `%C0%AE` = `.`, `%C0%AF` = `/`, `%C1%9C` = `\`,
   `%C1%81` = `A`, `%C0%A0` = space, `%C0%BE` = `>` (0xBE − 0x80 = 0x3E; the slide labels it "<"). Probe:
   `bhxA%C1%81bhxB`. `bhxAAbhxB` back = overlong accepted. A strict decoder returns U+FFFD (the replacement
   character) or an error.
   Why it passes a filter: a regex such as `select\s\S+\sfrom` does not match `SELECT%C0%A0FIELD%C0%A0FROM…`
   because the overlong space is not whitespace to the regex engine (it sees U+FFFD) [BN25].
4. Does it keep only the low byte of a code point? [BN25] Probe a character whose low byte is printable and
   harmless, then read. The shown case: `%E5%98%8D%E5%98%8A` (U+560D, U+560A) became CR LF in a redirect, and
   `Set-Cookie: …` placed after it appeared as a response header, where plain `%0D%0A` got the edge's "Access
   Denied". Detection without injecting a header: `bhxA%E5%98%81bhxB` (U+5601, low byte 0x01) is ours and
   unverified; simpler is the pair of step 2.
   The blog also names `%uXXXX` values collapsing to ASCII [BN26].
5. Other classes the sources name without detail read here: visual confusables and best-fit mappings (a
   Windows code page silently mapping a Unicode character to an ASCII one, sometimes a quote), case folding
   that differs from ASCII rules, combining diacritics [BN25][BN26]. Probe shape is the same: one candidate
   character between anchors, read what comes back. Which characters: to verify with the transcripts.
6. Only now the payload: the single character the filter blocked, in the form step 2, 3 or 4 showed the back
   end converts. Everything else in the request stays plain. One request, plus the control (the plain
   character, still blocked).
7. Then the class skill takes over (`xss`, `sqli`, `path-traversal`, `crlf-request-injection`) with its own
   proof and limits. This skill only gets one character through.
8. Lineage note: per parameter and per layer, "decodes: 7-bit | overlong | low-byte | strict".

## Proof
The proof is the class's. What this skill adds to it:
- `setup` or evidence: the anchor probe and its reflection (`-e <raw answer>`), showing the transformation;
- `control`: the same payload with the plain character, expecting the filter's refusal
  `{"status": [403, 406]}` or its block page marker;
- in `--summary`: "filter sees <encoded form>, <layer> converts it to <character>".

## Never
- Spray an encoding list. One probe per mechanism, then one payload.
- Overlong or truncated path separators against files (`..%C0%AF..`) beyond a harmless target: the limits of
  `path-traversal` apply (the slides recall these exact bytes from the Nimda worm).
- A response header injected into a page other people load, or a `Set-Cookie` on a cacheable URL.
- Report "WAF bypass" alone. A filter evaded with nothing behind it is not a finding for most programs: the
  finding is the flaw reached.

## False positives
- The answer shows your encoded bytes unchanged, or U+FFFD: nothing was converted.
- The conversion happened in your terminal or in the tool that displays the answer (the slides show a decoder
  tool that is itself not multi-byte aware). Read the raw bytes (`q -n` on the body, or a hex view), not a
  rendered page.
- The reflected value was transformed by a client-side script, not the server.
- A 403 that disappears for any odd byte because the WAF fails open on undecodable input: note it, but the
  back end must still convert the byte for it to matter.
- The gate re-encoding the URL: check what left in the flow journal.

## Watch
- Tools named in the talk's abstract for wider fuzzing: Shazzer, recollapse, an ActiveScan++ check. Reading
  aids named in the slides: a UTF-8 visualiser, CyberChef. Not for running loops from this harness.
- "Normalization order matters more than normalization itself" [BN26]: note in the lineage where each layer
  normalises; it is reusable across findings on the same stack.
- Request-level evasions (charset of the body, multipart shapes) are in the skill `waf-parser-differential`.
