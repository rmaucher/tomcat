# Review: org.apache.coyote.http3.Constants

**Role:** HTTP/3 protocol constant registry (RFC 9114 frame types, stream types, SETTINGS
identifiers, error-code names referenced in javadoc) plus RFC 9204 QPACK constants, RFC 9218
PRIORITY_UPDATE constants, and shared size-limit helpers (`fieldSectionWireLimit`,
`maxDecodedFieldSectionSizeForFrameLimit`, `clampToNonNegativeInt`) and frame-classification
predicates. Every constant was checked against RFC 9114/9204/9218/9220 text and the IANA
"HTTP/3 Frame Types / Settings / Stream Types" registries; every predicate and helper was
checked against all consumers in `java/` and `test/`.

**Reviewed:** 394 lines (full file). 2026-12-10.

## Issues

No issues found.

All 21 constants, 4 size-limit helpers and 6 predicates are correct per the standards and are
used correctly by every consumer found (Http3ConnectionManager, Http3Processor,
Http3Settings, AbstractHttp3Protocol, QpackDecoder, plus TestHttp3Section_6_2,
TestHttp3Limits, TestRfc9218, TestQpackCoding, TestHttp3Functional).

## Verified non-issues

Suspicious things chased down and dismissed, with evidence:

1. **Frame type values (lines 34-77)** — H3_DATA=0x00, H3_HEADERS=0x01, H3_CANCEL_PUSH=0x03,
   H3_SETTINGS=0x04, H3_PUSH_PROMISE=0x05, H3_GOAWAY=0x07, H3_MAX_PUSH_ID=0x0d: all match
   RFC 9114 §7.2.1-§7.2.7 and Table 2 (§11.2.1) exactly. Javadoc section citations are
   correct. Trailers-as-second-HEADERS claim matches §4.1.
2. **PRIORITY_UPDATE types 0xF0700/0xF0701 (lines 50, 57)** — match RFC 9218 §7.2 and its
   §16 IANA registration ("Value: 0xF0700-0xF0701"). Javadoc claims verified: sent by clients
   on the client control stream only, "Servers MUST NOT send PRIORITY_UPDATE frames of either
   type" (§7.2), payload = Prioritized Element ID varint + Priority Field Value in ASCII
   Structured Fields ("same representation as the Priority header field value"). Also verified
   neither value aliases the reserved 0x1f\*N+0x21 family ((0xF0700-0x21) mod 0x1f = 6,
   (0xF0701-0x21) mod 0x1f = 7), so `isReservedFrame` and the defined-type checks cannot
   collide.
3. **Stream types (lines 83-98)** — control=0x00 (RFC 9114 §6.2.1, Table 5), push=0x01
   (§6.2.2, Table 5; "if a server receives a client-initiated push stream ... H3_STREAM_CREATION_ERROR"
   matches the javadoc and the dispatch at Http3ConnectionManager.java:364-373), QPACK
   encoder=0x02/decoder=0x03 (RFC 9204 §4.2 and §8.2 IANA registration). No confusion between
   the stream-type and frame-type registries where 0x02/0x03 overlap (different registries).
4. **Settings identifiers (lines 185-215)** — QPACK_MAX_TABLE_CAPACITY=0x01 and
   QPACK_BLOCKED_STREAMS=0x07 (RFC 9204 §5, §8.1), MAX_FIELD_SECTION_SIZE=0x06 (RFC 9114
   §7.2.4.1), ENABLE_CONNECT_PROTOCOL=0x08 (RFC 9220 §3 defines the value "as in HTTP/2",
   §5 registers it in the HTTP/3 Settings registry — the javadoc's two-part citation is
   accurate), EXPERIMENTAL=0x21 = first member of the RFC 9114 §7.2.4.1 reserved family
   (0x1f\*N+0x21, N=0); Http3Settings.encode() always sends it, satisfying the RFC's SHOULD.
5. **H3_SETTINGS_H2_COMPATIBLE_IDENTITY=0x22 (line 208)** — suspected as a collision with the
   reserved experimental family or a standards value; refuted: 0x22 is not of the form
   0x1f\*N+0x21 (family is 0x21, 0x40, 0x5f, ...) and is unassigned in the IANA HTTP/3
   Settings registry. RFC 9114 §7.2.4/§9 require peers to ignore unknown identifiers, and the
   javadoc explicitly discloses it as local/non-interoperable. Verified it is advertised only
   when explicitly enabled: Http3Settings.java:245-248 gated on `h2CompatibleIdentity`, which
   defaults to false (AbstractHttp3Protocol.java:206). The word "experimental" in its javadoc
   is loose but immediately disambiguated ("No specification defines this identifier ... Do
   not present this as a standards-track HTTP/3 setting"), and the true family member
   (0x21) is a separate, correctly documented constant. Not reportable.
6. **isHttp2ReservedFrame (lines 234-237)** — {0x02, 0x06, 0x08, 0x09} is exactly the set of
   "Reserved" entries in RFC 9114 Table 2 (HTTP/2 frame types with no HTTP/3 counterpart:
   PRIORITY, PING, WINDOW_UPDATE, CONTINUATION); §7.2.8/§11.2.1 make receipt an
   H3_FRAME_UNEXPECTED connection error. The javadoc's exclusion list (0x00, 0x01, 0x03, 0x04,
   0x05, 0x07 overlap defined HTTP/3 frames) is correct. Consumer
   Http3ConnectionManager.java:878-898 raises H3_FRAME_UNEXPECTED on the client control
   stream; TestHttp3Section_6_2.java:455-476 covers all four values.
7. **isReservedFrame (lines 258-260)** — `frameType >= 0x21 && (frameType - 0x21) % 0x1f == 0`
   exactly characterizes the family for all non-negative longs; the `>= 0x21` guard correctly
   excludes negative varint-decode results; members above the 62-bit varint range would be
   ignored like unknown values (same behavior required by RFC 9114 §9). Consumers
   (Http3Processor.java:4580, 4667) run it on `long` before any int narrowing. Correct.
8. **isControlStreamOnlyFrame / isForbiddenOnRequestStream /
   isForbiddenOnClientControlStream / isKnownClientControlFrame (lines 286-358)** — each
   membership verified clause-by-clause: SETTINGS/CANCEL_PUSH/GOAWAY/MAX_PUSH_ID off the
   control stream → H3_FRAME_UNEXPECTED (RFC 9114 §7.2.3-§7.2.7, Table 1); PRIORITY_UPDATE off
   the client control stream → H3_FRAME_UNEXPECTED (RFC 9218 §7.2); PUSH_PROMISE from a client
   → H3_FRAME_UNEXPECTED (§7.2.5) and never control-stream (§7.2.5: "If a PUSH_PROMISE frame is
   received on the control stream ... H3_FRAME_UNEXPECTED"); DATA/HEADERS on the control stream
   → H3_FRAME_UNEXPECTED (§7.2.1, §7.2.2). The two coextensive sets are documented as such with
   an explicit "extend both deliberately" note. All four consumers
   (Http3ConnectionManager.java:878/918, Http3Processor.java:3184/4216/4641) apply them in the
   right context; TestHttp3Section_6_2.testControlStreamFrameClassification pins the semantics.
9. **fieldSectionWireLimit / maxDecodedFieldSectionSizeForFrameLimit (lines 137-179)** — the
   15/4 factor is the worst-case QPACK wire expansion: the longest RFC 7541 Appendix B Huffman
   code is 30 bits (verified in HPackHuffman.java:72,318 — `new HuffmanCode(0x3ffffffc, 30)`),
   i.e. 30/8 = 15/4 wire bytes per decoded byte. Per-field-line wire overhead (indicator, index
   iRP ≤ 10 B, string-length iRP ≤ 10 B, ≤ ~23 B total) is dominated by the 32-byte-per-field
   credit of the RFC 9114 §4.2.2 accounting that Qpack.entrySize() (Qpack.java:553-556) and
   QpackDecoder.emit() (QpackDecoder.java:1016-1038) actually enforce; the field-section prefix
   (two iRPs) is ≤ 2 × Qpack.MAX_IRP_ENCODED_LENGTH (=10, correct for a 62-bit RFC 7541-style
   prefixed integer) = 20 B, within the 32 B slack. Overflow guard
   (`decodedLimit > (Long.MAX_VALUE-32)/15`) and negative clamp are sound; the round trip is
   consistent: maxDecodedFieldSectionSizeForFrameLimit() = 4473915 and
   fieldSectionWireLimit(4473915) = 16777213 ≤ MAX_FRAME_LENGTH (16777216). Soundness direction
   verified: decoded ≤ L ⟹ wire ≤ fieldSectionWireLimit(L), so the preflight at
   Http3Processor.java:4225-4232/1959-1966 can never reject a conforming frame, and any frame
   it rejects would fail the post-decode limit anyway.
10. **The advertised-limit clamp (Http3ConnectionManager.java:222-226)** using
    MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT prevents advertising a limit whose worst-case wire
    encoding would exceed the server's own 16 MiB frame cap; TestHttp3Limits.java:577-608 pins
    it. Note (cross-class observation, not a Constants defect): AbstractHttp3Protocol's
    javadoc (lines 442-444) and webapps/docs/config/http3.xml:268-271 say the clamp applies
    "for the local decoder" too, but the decoder limit actually comes from
    getMaxFieldSectionSizeInt() (AbstractHttp3Protocol.java:475-477, 1366), which clamps only
    to the int range, not to MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT. This is functionally safe
    (enforced limit ≥ advertised limit, so no conformant frame is rejected) but the doc wording
    is imprecise; flagged for the AbstractHttp3Protocol/http3.xml reviewer.
11. **DEFAULT_MAX_FIELD_SECTION_SIZE=16384 and MAX_FRAME_LENGTH=16 MiB (lines 114, 127)** —
    RFC 9114's default for the setting is "unlimited", but the setting is advisory (§4.2.2) and
    Tomcat's local default is a documented policy choice advertised to peers (consistent with
    http3.xml:274 and asserted in TestHttp3Section_6_2.java:98-99). HTTP/3 indeed has no
    negotiated frame-size limit (§A.3), so MAX_FRAME_LENGTH is correctly documented as a local
    limit; the RESET_STREAM H3_FRAME_ERROR stream-scope rejection matches
    Http3Processor.java:4306-4333 and http3.xml:538-543, and tests exercise
    MAX_FRAME_LENGTH+1 (TestHttp3Functional.java:6327).
12. **clampToNonNegativeInt (lines 375-377)** — correct for every long input; the varint
    two's-complement rationale in the javadoc is accurate and the method is shared by all
    SETTINGS-encoding and decoder-limit paths as claimed (Http3Settings.java:213/240,
    AbstractHttp3Protocol.java:476, Http3ConnectionManager.java:199/1528,
    Http3Processor.java:767).
13. **QUIC stream-ID comment (lines 100-109)** — the shorthand "(bit 0 = initiator, bit 1 =
    direction)" is loose, but the four-line enumeration that follows is exactly RFC 9000 §2.1
    (00 client bidi, 01 server bidi, 10 client uni, 11 server uni) and is what consumers rely
    on (e.g. `(elementId & 3) != 0` at Http3ConnectionManager.java:1249, `(streamId & 3) != 2`
    at :462). Dismissed as a wording nuance, not a defect.
14. **PROTOCOL_NAME="h3" (line 29)** — correct ALPN token (RFC 9114 §3.1, §11.1
    identification sequence 0x68 0x33); used for ALPN advertisement at
    AbstractHttp3Protocol.java:86/93/1257. (AbstractHttp3Protocol.java:1453 and
    Http3Processor.java:7605 hardcode the literal "h3" elsewhere — same value, consumer-side
    duplication only, noted for those classes' reviewers.)
15. **ATTR_EXTENDED_CONNECT_PROTOCOL (lines 388-389)** — set from the `:protocol`
    pseudo-header (Http3Processor.java:6941-6957) and read for the 501 decision
    (:3208-3213); RFC 9220 §3 citation verified; distinct from `:scheme` as documented.
16. **No dead/unused constants** — every constant and public helper has at least one consumer
    in java/ or test/ (checked by grep across both trees); `maxDecodedFieldSectionSizeForFrameLimit()`
    is public and used to initialize MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT. The class is
    `final` with a private constructor and no mutable state. Error-code names referenced in
    javadoc (H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_STREAM_CREATION_ERROR, H3_ID_ERROR) all
    exist in Http3Error with IANA-correct values (0x106, 0x105, 0x103, 0x108).

## Areas checked

- All 21 constants vs RFC 9114 (§3.1, §6.2, §7.2, §7.2.4.1, §7.2.8, §11.2), RFC 9204 (§4.2,
  §5, §8), RFC 9218 (§7.2, §16), RFC 9220 (§3, §5) and the IANA HTTP/3 registries.
- All 6 predicates and 3 size helpers: arithmetic, overflow/clamp behavior, soundness direction
  of the 15/4 wire bound, and every call site in java/ and test/.
- Consumer correctness: Http3ConnectionManager (control-stream dispatch, stream-type dispatch,
  SETTINGS encode/parse, PRIORITY_UPDATE handling), Http3Processor (request-stream frame
  classification, frame-length preflight, wire-limit preflight, getFrameName), Http3Settings,
  AbstractHttp3Protocol (ALPN, limits), QpackDecoder/Qpack (entrySize, MAX_IRP_ENCODED_LENGTH).
- Tests: TestHttp3Section_6_2, TestHttp3Limits, TestRfc9218, TestQpackCoding,
  TestHttp3Functional usage of the constants.
- Docs: webapps/docs/config/http3.xml (maxFieldSectionSize, frame-limit sections) consistent
  with the constants; architecture/http3 planning docs reference the attribute name only.
