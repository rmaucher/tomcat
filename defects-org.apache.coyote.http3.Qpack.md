# Review: org.apache.coyote.http3.Qpack

**Role:** Package-private shared coding-primitives class for the HTTP/3 QPACK
stack (RFC 9204): the 99-entry static table with 0-based indexing
(RFC 9204 §3.1/Appendix A) behind a bounds-checked accessor, QUIC
variable-length integer encode/decode (RFC 9000 §16), QPACK prefixed integers
iRP (RFC 9204 §4.1.1 = RFC 7541 §5.1) with the mandated 62-bit value domain
and encoded-length limit, QPACK string-literal decoding (RFC 9204 §4.1.2),
dynamic-table/field-section entry-size accounting (32 + name + value; RFC
9204 §3.2.1, RFC 9114 §4.2.2), HTTP/3 frame-header parsing (RFC 9114 §7.1)
and the local `DEFAULT_TABLE_SIZE` (4096). Verified against code: consumed by
`QpackDecoder` (table refs, iRP field indexes, string literals, entry size),
`QpackEncoder` (encodeIrp for all four field-line forms, static-table scan),
`Http3Processor` (frame headers, entry-size accounting, HEADERS/DATA frame
varints), `Http3ConnectionManager` (stream-type/push-id/PRIORITY_UPDATE
varints, decoder-stream iRPs, flush-buffer sizing) and `Http3Settings`
(SETTINGS varint pairs). Note: contrary to the task role hint, this file
contains no instruction type masks and no error identifiers — those live in
`QpackDecoder`/`Http3ConnectionManager` (masks, all verified against RFC
9204 §4.3–§4.5 figures) and `Constants`/`Http3Error` (error codes).

**Reviewed:** 653 lines (file as committed; the task estimate of ~239 LOC
undercounts — the file includes the 99-entry static table initializer and
extensive javadoc). 2026-12-10.

## Issues

**No issues found.**

Every constant and helper was verified against the authoritative RFC texts
(fetched and diffed during this review), and every consumer usage was traced.
Summary of the areas checked:

1. **Static table (lines 52-179) vs RFC 9204 Appendix A** — all 99 entries
   (indices 0-98) match name-for-name and value-for-value, including the
   combined `accept-encoding: gzip, deflate, br` (31), the nine extra
   `:status` entries (63-71), `content-security-policy` (85), `alt-svc:
   clear` (83), `early-data: 1` (86), `purpose: prefetch` (91) and the two
   `x-frame-options` entries (97-98). 0-based indexing is correct: RFC 9204
   §3.1 explicitly notes "the QPACK static table is indexed from 0, whereas
   the HPACK static table is indexed from 1". `null` values correctly model
   RFC-empty values (§3.1: "values can be empty"); the decoder converts them
   to `""` on emit (QpackDecoder.java:962, 997) and the encoder uses them
   only as name-reference matches (QpackEncoder.java:565-591), so an empty
   value is never emitted as an Indexed Field Line, as the field javadoc
   claims. Test `TestHttp3Qpack.testStaticIndexOutOfRange` pins that index 99
   (one past the end) is rejected.
2. **`DEFAULT_TABLE_SIZE` = 4096 (line 41)** — javadoc claims verified:
   RFC 9204 §5 sets the SETTINGS_QPACK_MAX_TABLE_CAPACITY default to zero
   (the javadoc says so), §3.2.2 says the dynamic table starts at capacity
   zero (matches `QpackDecoder()` → `this(0, DEFAULT_TABLE_SIZE)`,
   QpackDecoder.java:168, and `Http3ConnectionManager` construction
   `new QpackDecoder(0, capacity)`, Http3ConnectionManager.java:241), and
   4096 is advertised explicitly on every connection
   (Http3Settings.encode writes the setting unconditionally,
   Http3Settings.java:205-213; default flows from
   AbstractHttp3Protocol.java:136).
3. **`decodeQuicInteger`/`encodeQuicInteger` (lines 252-338) vs RFC 9000
   §16** — all four forms exact: 00→1 byte/6 bits (max 63), 01→2/14 (max
   16383), 10→4/30 (max 1073741823), 11→8/62 (max 4611686018427387903),
   matching RFC 9000 Table 4 and the javadoc's listed maxima byte-for-byte.
   Incomplete input restores the position to the start of the integer
   (lines 268, 275, 285) — relied on by Http3Settings.java:67-71
   (→ H3_FRAME_ERROR), Http3ConnectionManager.java:338-354 (retain +
   buffer-full abort), 1111-1112 and 1213-1231 (exact-payload-length
   checks). The `-1` sentinel is unambiguous (varints are non-negative).
   Accepting non-minimal encodings is conformant (RFC 9000 §16: "Values do
   not need to be encoded on the minimum number of bytes"; RFC 9114 §10.8
   only requires nested-length self-consistency, which the consumers
   enforce, e.g. Http3ConnectionManager.java:1112).
4. **`decodeIrp` (lines 363-434) vs RFC 7541 §5.1 / RFC 9204 §4.1.1** —
   inline test `prefix < maxInline` is strict, matching the RFC pseudocode
   (`if I < 2^N - 1, return I`); continuation decoding (`value` starts at
   `maxInline`, LSB-first 7-bit groups via `(b & 0x7F) << shift`,
   `shift += 7`, loop while `b & 0x80`) is a byte-exact implementation of
   the RFC decode pseudocode. `MAX_IRP_VALUE = 2^62 - 1` implements §4.1.1
   ("MUST be able to decode integers up to and including 62 bits long").
   The overflow guard is evaluated **before** the addition
   (`(long)(b & 0x7F) << shift > MAX_IRP_VALUE - value`, line 396), so the
   running sum can never wrap negative — this was a real historical bug
   class, now regression-tested by
   `TestQpackCoding.testIrpWrapBeforeTerminationRejected` and
   `testIrpValueAboveMaximumRejected`. The `shift >= 63` rejection
   (line 391) implements the encoded-length limit that RFC 7541 §5.1
   mandates ("Integer encodings that exceed implementation limits -- in
   value or octet length -- MUST be treated as decoding errors") and RFC
   9204 §7.4 requires ("a limit for the values it accepts for integers, as
   well as for the encoded length"); it is signalled via the
   `QpackIntegerEncodingLimitException` subclass so request-stream
   consumers scope it as a stream error (Http3Processor.java:1334-1337)
   while encoder/decoder-stream consumers scope it as a connection error
   (Http3ConnectionManager.java:1351-1357) — exactly the §7.4 scoping rule.
   Position is restored to just after the first byte on both `-1` and
   throws; every caller honors the documented contract (QpackDecoder.java:
   238-248, 260-277, 329-331, 344-346, 377-379, 412-414, 763-783, 862-864,
   871-873, 886-888, 906-908, 914-916; Http3ConnectionManager.java:1425-1431).
5. **`encodeIrp` (lines 482-502)** — RFC 7541 §5.1 encode pseudocode exact,
   including the deliberate `value == maxInline` → continuation branch (the
   inline comment correctly warns that collapsing it to `<=` would corrupt
   the stream). Round-trip verified for all n=1..8 and for the maximum
   62-bit value by `TestQpackCoding.testIrpRoundTripAllPrefixes` /
   `testIrpEncodedLengthBound`. Missing range check is documented as the
   caller contract and every caller passes bounded values: QpackEncoder
   static indexes < 99 and int string/name lengths (QpackEncoder.java:341,
   359, 379, 389); Http3ConnectionManager insert delta ≥ 0 and QUIC stream
   IDs < 2^62 (Http3ConnectionManager.java:1746-1754). Wire vectors in
   `TestQpackEncoder` (0xC0|46 for content-type:application/json =
   Appendix A entry 46; 0x37/0x01 for an 8-char literal name) match the
   RFC figures.
6. **`MAX_IRP_ENCODED_LENGTH` = 10 (line 456)** — exactly the worst case:
   1 first byte + 9 continuation groups (ceil(62/7) = 9; verified by
   hand-counting the encode loop for value 2^62-1 at every prefix size, and
   pinned by `testIrpEncodedLengthBound`). Consumer sizing using it
   (Constants.java:165, 178; Http3ConnectionManager.java:1727-1728, whose
   comment explains why a 9-byte bound would overflow) is consistent.
7. **`decodeString` (lines 584-652) vs RFC 9204 §4.1.2 / RFC 7541 §5.2** —
   H bit from bit 7, length as iRP(7) in the low 7 bits, payload of exactly
   `length` bytes; incomplete → `null` with the position restored to the
   start of the literal (line 624); declared length > bound fails before
   payload retention (the documented anti-stall design for the encoder
   stream); length > Integer.MAX_VALUE → `QpackValueTooLargeException`
   (an §7.4 implementation limit, stream-scoped on request streams per
   Http3Processor.java:1204-1226). The 8/5 Huffman expansion claim in the
   javadoc is correct (shortest RFC 7541 Appendix B code is 5 bits) and
   matches the connector documentation (webapps/docs/config/http3.xml,
   `maxFieldSectionSize`, lines 259-301). Empty literals decode to `""`,
   not `null` (line 638: `remaining() < 0`-style confusion impossible);
   UTF-8 octets pass through one-char-per-byte, consistent with
   `entrySize`'s byte accounting and `TestQpackCoding.
   testUtf8StringsCarryRawOctets`.
8. **`entrySize` (lines 553-556)** — 32 + name + value matches RFC 9204
   §3.2.1 ("32 additional bytes", computed without Huffman applied) and RFC
   9114 §4.2.2 ("length of the name and value in bytes plus an overhead of
   32 bytes for each field"); both javadoc citations verified against the
   RFC texts. Returns `long`, so no int overflow for max-size names/values.
   Consumers use it consistently: decoder table accounting and emit limits
   (QpackDecoder.java:427, 469, 1017) and response-side peer-limit
   accounting (Http3Processor.java:1763, 1799).
9. **`decodeFrameHeader` (lines 214-229) vs RFC 9114 §7.1** — two varints
   (type, length); on incompleteness the position is restored to the header
   start and `false` returned. Both callers implement the retain-and-retry
   contract with buffer-full aborts: Http3Processor.java:4288-4290 via the
   documented D1 refill shape (Http3Processor.java:4342-4360) and
   Http3ConnectionManager.java:841-857 (retain, `partialDataTooLarge` when
   the retention window is full). Payload self-consistency (RFC 9114 §10.8)
   is enforced downstream (e.g. readPushId's exact-position check,
   Http3ConnectionManager.java:1112).
10. **`decodeRawLiteral` (lines 520-531)** — ISO-8859-1 widening
    `(char)(byte & 0xFF)` is correct for HTTP field byte strings and keeps
    the one-char-per-byte invariant `entrySize` relies on; negative length
    is defensively rejected and unreachable from all callers (lengths come
    from iRP decodes that are ≥ 0 or already handled).
11. **`staticTableEntry` (lines 66-73)** — bounds-checked accessor over a
    private array (hardened in commit f34404591e after an earlier review
    round). Both call sites pre-check `index < STATIC_TABLE_LENGTH`
    (QpackDecoder.java:356-362, 944-947) and the encoder scan is bounded by
    `STATIC_TABLE_LENGTH` (QpackEncoder.java:569-570), so the unchecked
    `IndexOutOfBoundsException` cannot escape; `HeaderField` is immutable
    (final fields) and the table is shared read-only across connections.
12. **String resources** — all three message keys used by this class exist
    in `org/apache/coyote/http3/LocalStrings.properties` (lines 111, 120,
    121), so no `MissingResourceException` is possible on any error path.
13. **Test coverage** — `TestQpackCoding` (varint boundaries/truncation/
    empty buffer; iRP round-trips for all prefixes, upper-bit carriage,
    known capacity-1024 vector, truncated continuation, overflow,
    pre-addition-guard wrap regression, above-max rejection; string
    literals incl. Huffman via the shared HPackHuffman, truncation, invalid
    Huffman, UTF-8 octets), `TestQpackDecoder` (54 tests: instruction
    forms, static-index bounds incl. beyond-int-range, RIC reconstruction,
    overlong encodings, blocked sections, limits), `TestQpackEncoder`
    (wire vectors, static-match selection), `TestHttp3Qpack` (end-to-end
    error scoping). No gaps relevant to this class were found.

## Verified non-issues

- **0-based vs 1-based static table indexing** — chased because HPACK is
  1-based: RFC 9204 §3.1 explicitly documents QPACK as 0-based; the table,
  the decoder bounds checks and the encoder's emitted indexes all agree,
  and RFC Appendix B example vectors (e.g. "Static Table, Index=0" for
  :authority) confirm.
- **`-1` as the "incomplete" sentinel in `decodeQuicInteger`/`decodeIrp`/
  `decodeFrameHeader`** — no ambiguity: all decoded values are ≥ 0; every
  caller checks for it before use (verified at each of the 8 call sites).
- **Missing range checks in `encodeQuicInteger`/`encodeIrp`** — documented
  caller contract; all callers traced and bounded (GOAWAY identifier is
  clamped to 2^62-4 at Http3ConnectionManager.java:779-782, SETTINGS values
  clamped via `Constants.clampToNonNegativeInt` at Http3Settings.java:212-213
  with regression tests `testSettingsEncodeClampsNegativeTableCapacity` /
  `testSettingsEncodeClampsFieldSectionSizeBeyondVarintRange`, DATA frame
  lengths ≤ buffer capacity - 9 at Http3Processor.java:9410-9433).
- **Rejection of overlong iRP encodings (10+ continuation octets)** —
  RFC 7541 §5.1 and RFC 9204 §7.4 both require implementations to bound the
  encoded length and treat violations as decoding errors; the subclass
  split (`QpackIntegerEncodingLimitException` vs
  `QpackValueTooLargeException`) gives consumers the §7.4 stream-vs-
  connection scoping, and `QpackDecoder.decodeFieldIndex` (lines 260-277)
  correctly re-classifies a representable-but-invalid index as a connection
  error per §3.1/§2.2.3.
- **Unbounded `decodeString(ByteBuffer)` overload on request streams** —
  a client-declared huge string length cannot stall or over-allocate:
  RFC 9114 §4 makes each field section a *single* HEADERS frame, the frame
  length is preflight-checked against `fieldSectionWireLimit()` before any
  buffering (Http3Processor.java:4225-4232), `decodeString` only allocates
  after `remaining() >= length`, and `finishFieldSection` converts any
  leftover bytes into a stream-scoped `H3_QPACK_DECOMPRESSION_FAILED`
  (Http3Processor.java:4788-4804; integration-tested by
  `TestHttp3Qpack.testTruncatedFieldSection`).
- **`qpack.stringTooLong` message wording** ("insert re-assembly limit ...
  connection error") — all current call sites (Qpack.java:634 via
  QpackDecoder.java:348/400, QpackDecoder.java:387) are on the encoder
  stream, where a connection error is the RFC 9204 §6-correct scope; the
  wording is accurate for every present use.
- **Inline comment at line 621 citing "RFC 9204 Section 4.1.1" for the
  string-length iRP** — accurate as far as it goes (§4.1.1 is where
  RFC 7541 §5.1 is adopted "unmodified"); the string-literal definition
  itself is cited correctly (§4.1.2) in the method javadoc. Not a defect.
- **`staticTableEntry` throwing unchecked `IndexOutOfBoundsException`** —
  unreachable: both decoder call sites bounds-check first
  (QpackDecoder.java:356, 944) and the encoder loop is length-bounded;
  `TestQpackDecoder.testStaticIndexOutOfRangeInstructionRejected` /
  `testStaticIndexOutOfRangeFieldLineRejected` cover the out-of-range paths
  through the QpackException contract instead.
- **`DEFAULT_TABLE_SIZE` 4096 vs the RFC default of 0** — not a
  misconfiguration: the javadoc states the RFC default is zero and that
  4096 is a local default always advertised in SETTINGS; the decoder's soft
  capacity still starts at 0 per §3.2.2 and the encoder stream must raise
  it via Set Dynamic Table Capacity.
- **Thread safety / mutable shared state** — `STATIC_TABLE` is private,
  `HeaderField` instances are immutable, all methods are stateless; the
  earlier package-private mutable array was fixed in commit f34404591e.
- **Accepting non-minimal varint/iRP encodings** — permitted by RFC 9000
  §16 and RFC 7541 §5.1 (only implementation-limit exceedances must be
  rejected, and those are); no security impact since semantics are value-
  identical.
- **Role-hint mismatch** (task said the file holds instruction masks and
  error identifiers) — those live in `QpackDecoder`/`Http3ConnectionManager`
  and `Constants`/`Http3Error`; the masks there were additionally verified
  against RFC 9204 §4.3.1-4.3.4, §4.4.1-4.4.3 and §4.5.1-4.5.6 figures
  (001 capacity iRP(5); 1T iRP(6); 01H iRP(5); 000 iRP(5); 1T iRP(6) field
  line; 0001 iRP(4); 01NT iRP(4); 0000N iRP(3); 001NH iRP(3); RIC iRP(8) +
  S/DeltaBase iRP(7); decoder instructions 1 iRP(7) / 01 iRP(6) / 00
  iRP(6)) — all match, so no cross-file constant drift exists.
