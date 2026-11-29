---
name: timing-side-channel
description: Use when two requests that look identical in their answers may differ in what the server did (a hidden header or parameter that is parsed, a proxy that resolves a hostname, an input that reaches a second system) and you need the response time to tell. Paired measurements, small samples, never a load test.
---
<!--
Sources. No transcript of the selected videos existed on disk when this skill was written (2026-11-28). Nothing
below comes from a video. Claims are tagged:
[K24] James Kettle, "Listen to the whispers: web timing attacks that actually work",
      https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work
[K23] James Kettle, "Smashing the state machine", https://portswigger.net/research/smashing-the-state-machine
[PS]  PAQUETS-SOCKETS.md.
Video this skill was planned from, not read (no transcript):
- Listen to the Whispers: Web Timing Attacks that Actually Work (Kettle) — https://www.youtube.com/watch?v=zOPjz-sPyQM
Ours: the sample ceilings and the stop rules.
-->
# Timing as a side channel

## When
- A question has two possible answers that the response body does not separate: "is this header read?", "did
  the proxy look this name up?", "does this character reach a second parser?".
- You can state the control request before measuring: the same request with one inert difference.
- Not for "is the site slow". Not when the difference would have to be found by trying hundreds of values.

## Do
1. Two kinds of noise [K24]: the network's (latency varying between you and the target) and the server's
   (load, other systems it calls, neighbours). The single-packet method removes the first: two HTTP/2 requests
   completed by one TCP packet, and you compare which answer comes back first rather than absolute times.
2. Sticky order [K24]: the server tends to treat the first request of the packet first, whatever it holds,
   which can mask the difference. The paper's fix is a dual-packet send (headers and all but the last byte
   first, a ping, then the final frames). Always swap the order of the pair between samples.
3. In this harness the pair must be released by the gate (the single-packet batch of the skill
   `single-packet-race`, à venir) [PS]. Without it you have `q` times through the gate: usable only for
   differences of tens of milliseconds, with the samples below. Say which method produced the numbers.
4. Sampling [K24]: about 30 samples per variant, compare the bottom quartile of each group, not the mean. For
   a yes/no between two payloads, up to 50 pairs and at least 80 % of them leaning the same way. Ours: stop at
   30 pairs if the sides are equal; pace them (one pair per second at most); never in parallel.
5. What was measurable in the paper [K24], to size your expectations: about 0.2 ms for an invalid JSON escape
   sequence reaching a parser; about 5 ms for a hidden header (`commonconfig`) unless its value was valid JSON;
   310 ms against 22 ms for a parameter that was part of a cache key; `'` against `''` 162 ms and 170 ms on a
   SQL-injectable input; `%23` against `%21` 180 ms and 430 ms on a server-side parameter pollution (the
   direction reversed on other targets).
6. Three uses.
   - Hidden input: the request with the candidate header or parameter against the request with a random name
     of the same length. One candidate at a time, chosen for a reason (a name seen in a script, a doc, another
     host's answers). No wordlists.
   - Scoped SSRF in a proxy [K24]: `Host: bhx12345.<target domain>` answered 404 where
     `Host: bhx12345.<other domain>` answered 403 = it forwards for the target's domain. Then timing: the same
     fresh name twice (the second faster = a DNS answer was cached, so it resolves what you send), and a
     63-character first label against a 62-character one (the over-long label is refused without a lookup
     and came back faster). Continue in the skill `proxy-routing-host`.
   - Second parser behind the first: a syntax character against its escaped twin in a field (`"` against
     `\"`, an invalid escape against a valid one). A consistent lean says something downstream parses the
     field; it does not say what.
7. Make the slow side slower, safely [K24]: random values so that caches do not answer, a longer value in the
   field under test. Not the amplifiers the paper lists for research (regular-expression blow-ups, nested XML
   entities, repeated aliases): see Never.
8. Corroborate before believing [K24]: reproduce at another time of day; a control pair that must show no
   lean (two random names); a visible effect that agrees (a cache header, an error); or a non-blind twin of
   the same bug on another endpoint.
9. Lineage note: the pair, the sample count, the bottom-quartile values, the method (gate batch or `q`).

## Proof
Timing alone is a lead: `bh-note fact "CANDIDATE: timing difference on <route>: <input A> vs <input B>" -s
"<n pairs, bottom quartiles, share leaning A, method, control pair result>" -e <the raw sample table>`.
A finding needs the visible effect the timing pointed to (the hidden header changing an answer, the proxy
fetching the payload host), proved by that effect's own skill.

## Never
- Volume: more than the samples of step 4, parallel samples, or re-running "until it shows".
- Workload amplifiers aimed at the server (ReDoS strings, entity expansion, alias multiplication, huge
  bodies): they are denial-of-service payloads.
- Sleep-based injection payloads as a timing shortcut on a write route or with long delays; the injection
  skills (`sqli`, `ssti`) set their own limits.
- Guess secrets byte by byte (tokens, passwords) by timing: thousands of requests per byte.
- Name an internal host in a `Host` or URL to time it, unless the scope lists it.

## False positives
- Stream-order bias taken for a signal: the lean must survive swapping the order [K24].
- A cache (HTTP or DNS) answering one side: random names, and the invalid-label control.
- A WAF or logging component causing the delay rather than the application [K24]; an exception path that
  skips work makes the "bad" input faster.
- The gate pacing or queueing your requests: its delay is in every sample; the pair comparison survives, the
  absolute numbers do not.
- Static files answered before the request is complete break the synchronisation [K23].
- Server load drifting during the run: interleave A and B, never all A then all B.

## Watch
- "Timing detects something, not always what you are testing" [K24]: write the fact as the observation.
- A back end reached by an alternate route may trust headers the normal front end overwrites: the paper's
  front-end impersonation. The proof is the header's effect (skill `header-smuggling`).
- The paper suggests a defence that also explains odd results: limiting each client to one request per 1 to
  5 ms defeats single-packet pairs.
