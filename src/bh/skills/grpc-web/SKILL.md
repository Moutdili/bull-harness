---
name: grpc-web
description: "Use when the page's API calls are POSTs with a content type `application/grpc-web-text` or `application/grpc-web+proto` (base64 or binary bodies, an `X-Grpc-Web` header, paths like /package.Service/Method). Decodes the framing, lists the methods the JavaScript bundle knows but the interface never calls, and hands each field to the usual access-control skills."
---
<!--
Sources. Only one short video was selected for gRPC and it had no transcript on disk (2026-11-28). The skill is
built from the README of the video author's tool:
[GP] nxenon/grpc-pentest-suite, README, https://github.com/nxenon/grpc-pentest-suite
Video this skill was planned from, not read (no transcript):
- Hacking into gRPC-Web (Amin Nasiri) — https://www.youtube.com/watch?v=VoDyweIjT2U
Thin by nature: SELECTION.md lists gRPC among the subjects without a good source. Native gRPC over HTTP/2
(not the web variant) is not covered.
Ours: the two-identity use of the decoded fields.
-->
# gRPC-Web: decode, list methods, test fields

## When
- `bh-web net --last 200` shows POSTs to `/<package>.<Service>/<Method>` with a gRPC-Web content type.
- Or a script bundle contains such paths. Mapping first: agent skill `api-surface-mapping`.

## Do
1. Recognise the encoding from `Content-Type` [GP]:
   - `application/grpc-web-text` and `application/grpc-web-text+proto`: the body is base64 text;
   - `application/grpc-web+proto` and `application/grpc-web`: binary (cannot be pasted as text: keep it in a
     file);
   - requests carry `X-Grpc-Web: 1`.
2. Framing [GP]: each message is wrapped in a 5-byte header, one flag byte then a length, followed by the
   protobuf message. A response may hold several data frames and ends with a trailer frame that carries
   `grpc-status` and `grpc-message` as text. The byte order of the length and the flag value of a trailer
   frame are not stated in the page read: check them against a known response (your own request's length)
   before trusting a decoder.
3. Decode one of your own calls: `bh-web net --body <i>` for the request and the answer, base64-decode the
   text form, drop the 5-byte header, read the protobuf fields by number. Without the `.proto` file, names and
   types are guesses [GP]: a varint may be an int, an unsigned int or a boolean (a `1` may be `true`); a
   length-delimited field is tried as a nested message, then a string, then raw bytes; packed repeated fields
   cannot be told apart.
4. Method inventory from the bundle [GP]: the shipped JavaScript holds the service paths and message field
   lists, including methods no interface code calls. The tool's own example finds six endpoints, among them
   `DeleteUser` and `ImpersonateUser`, with no caller in the UI. Search the bundle for the `/<package>.` prefix
   you saw in step 1 and list every method; mark those never seen in `bh-web net`.
   `bh-note fact "<host> grpc-web methods: <n> in bundle, <m> never called by the UI" -e <the list>`.
5. Test like any API, one identity against the other:
   - `bh-authz` does not parse these bodies (not verified: check its output); by hand, replay your own call as
     the other identity and anonymous: `q -a <identity> -X POST -H 'Content-Type: application/grpc-web-text'
     -H 'X-Grpc-Web: 1' -d '<base64 body>' <url>`;
   - an id field inside the message: skill `idor` (change the field, re-encode: new protobuf bytes, new
     5-byte header with the new length, base64);
   - an unlisted method that reads: one call as a low-privilege identity of ours, on our own object: skill
     `function-level-authz`;
   - extra fields the server accepts (a role, an owner id): skill `mass-assignment`.
6. Read errors: the HTTP status is usually 200; the result is in `grpc-status` and `grpc-message` of the
   trailer (step 2). A refusal lives there, not in the status line.
7. Lineage note: service prefix, encoding, the method list, the field numbers you named.

## Proof
proof.json works for the text form (the body is a string): `setup` as the owner with the owner's message,
`attack` as the other identity with the same message, `control` with `"as": null`. Expectations must match on
decoded content you can see in base64 form, or on `grpc-status`; say in `--summary` which field number carried
the id. For binary bodies attach the files with `-e` and state "not replayable by proof.json".

## Never
- Call an unlisted method whose name says it writes, deletes or impersonates (`Delete…`, `Impersonate…`,
  `Admin…`) to "see if it works". A read method first, on our own object; a write only on the victim test
  object of our second identity, undone after.
- Enumerate ids inside messages, or loop methods.
- Fuzz protobuf fields with random bytes: malformed messages are a crash test, not an access test.
- Trust a decoded type enough to change a field you could not name: a wrong guess writes garbage into a real
  record.

## False positives
- HTTP 200 with `grpc-status` non-zero: refused. Read the trailer.
- A method present in the bundle and removed on the server (an "unimplemented" status): dead code.
- An "unlisted" method that another page of the UI does call: map more before calling it hidden.
- A field decoded as a string that is really a nested message (or the reverse): the edited request fails for
  your own identity too. Always replay the unedited message first.

## Watch
- The page read describes a proxy-tool extension (a decoded-message tab, type definitions, export of a
  reconstructed `.proto`) and older Python scripts kept on a frozen branch and unmaintained [GP]. Neither is in
  the sandbox; the steps above are the manual equivalent.
- To verify with the transcript: the video's own walk-through of hidden services and payload manipulation.
- A back end reached through gRPC-Web is often an internal gRPC service behind a translating proxy: its
  banners and errors (proxy name, version) are facts for `network-master`.
