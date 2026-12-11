# Review: org.apache.coyote.http3.QpackValueTooLargeException

**Role:** Signals that a value decoded from a QPACK field section or encoder
instruction exceeds an implementation limit (RFC 9204 Section 7.4): literal
values and int-typed lengths (field name/value string lengths, dynamic table
capacity, encoder-instruction indexes via `QpackDecoder.decodeIrpIntRest`
and `Qpack.decodeString`), iRP values beyond the 62-bit domain
(`Qpack.decodeIrp`, Qpack.java:396-402), and the field-section Delta Base
(decoded as a long iRP at QpackDecoder.java:779 without conversion). It extends
`QpackException` (non-fatally): on a request stream `Http3Processor` resets
only that stream with `H3_QPACK_DECOMPRESSION_FAILED` (0x0200) via
`handleFieldSectionError`, while the `Http3ConnectionManager` QPACK stream
handlers turn it into the appropriate connection error (0x0201/0x0202) through
their `QpackException` catch. Its subclass `QpackIntegerEncodingLimitException`
carves out the encoded-length (overlong) case.

**Reviewed:** 69 lines (full file, java/org/apache/coyote/http3/QpackValueTooLargeException.java), plus QpackException.java (89 lines), Qpack.java decodeIrp/decodeString (lines 320-479, 580-653), QpackDecoder.java (lines 190-483, 545-604, 620-1028), Http3Processor.java (lines 70-129, 1160-1359, 3440-3479, 4955-5024, 6660-6699, 8310-8349), Http3ConnectionManager.java (lines 1290-1504), LocalStrings.properties (lines 120-130), Http3Error.java (lines 83-89), TestQpackDecoder.java (lines 830-1042, 1215-1289), TestQpackCoding.java (lines 255-314), TestHttp3Functional.java (lines 1795-1870), TestHttp3Limits.java (grep), TestHttp3Qpack*.java (grep — no references), and the fetched texts of RFC 9204 (Sections 2.2.1, 2.2.3, 3.1, 4.1.1, 4.5.1, 4.5.1.1, 4.5.1.2, 6, 7.4) and RFC 7541 (Section 5.1). 2026-12-10.

## Issues

No issues found.

## Verified non-issues

Suspicious points chased down and dismissed:

- **Asymmetry: field-section table indexes and the Encoded Insert Count beyond
  the 62-bit iRP domain are converted to fatal `QpackException`s (connection
  error) instead of staying stream-scoped.** Grounded in the RFC, not an
  oversight: RFC 9204 Section 4.5.1.1 (fetched) — "If the decoder encounters a
  value of EncodedInsertCount that could not have been produced by a conformant
  encoder, it MUST treat this as a connection error of type
  QPACK_DECOMPRESSION_FAILED"; Section 3.1 — invalid static table index is a
  connection error; Section 2.2.3 — invalid dynamic reference is a connection
  error. A conformant encoder produces EncInsertCount = (ReqInsertCount mod
  (2*MaxEntries)) + 1, far below 2^62, and no table can hold 2^62 entries, so
  those values are necessarily invalid references/impossible counts.
  Conversions at QpackDecoder.java:271-276 and 757-762; pinned by tests
  TestQpackDecoder.java:830-990 (which assert `!(e instanceof
  QpackValueTooLargeException)` for each case).

- **Delta Base beyond the 62-bit domain stays stream-scoped (QpackDecoder.java:779
  is not wrapped).** Consistent with RFC 9204 Section 7.4, which mandates the
  stream error for any value the implementation cannot decode on a request
  stream; Section 4.5.1.2 contains no "could not have been produced" rule for
  Delta Base (its only MUST-invalid rule, Sign=1 with RIC <= Delta Base, is
  implemented separately at QpackDecoder.java:805-811 as a connection error).
  The javadoc (lines 26-37) documents exactly this split, and
  TestQpackDecoder.java:993-1036 pins both the accepted (no dynamic references)
  and rejected (invalid reference) large-Delta-Base cases.

- **Long-integer wraparound bypass.** The 62-bit guard at Qpack.java:396 is
  evaluated *before* the shift-add (`(long)(b & 0x7F) << shift > MAX_IRP_VALUE
  - value`), so a group whose contribution would wrap the running sum negative
  (which callers read as "incomplete") cannot slip through; the comment at
  Qpack.java:379-390 and TestQpackCoding.java:262-285
  (testIrpWrapBeforeTerminationRejected) cover it. Well-formed encodings above
  the maximum are rejected for every prefix size by
  TestQpackCoding.java:288-308.

- **Memory-exhaustion bypass via huge declared lengths.** `decodeString`
  throws before allocating when the declared length exceeds `Integer.MAX_VALUE`
  (Qpack.java:627-631) or the per-call budget (Qpack.java:633-636), and only
  reads/allocates after `source.remaining() >= length` (Qpack.java:638-641);
  request-stream literal name lengths are checked against `buffer.remaining()`
  before `new StringBuilder(nameLen)` (QpackDecoder.java:886-890); encoder-stream
  name lengths are budget-checked before allocation (QpackDecoder.java:381-393).
  No path retains attacker-chosen memory for an oversize declaration.

- **Javadoc safety claim "an oversize value is rejected before it can mutate any
  decoder state" (lines 56-58).** Verified: `Qpack.decodeIrp` restores the buffer
  position on both throw paths (Qpack.java:392, 397); field-section decoding
  mutates no dynamic-table state; the only per-section state (`currentBase`/
  `currentRic`, QpackDecoder.java:828-829) is reset in a `finally`
  (QpackDecoder.java:846-849); `processInstruction` throws before `maxTableSize`
  or table mutations on every limit path (QpackDecoder.java:328-338, 343-348,
  376-407, 411-421). On the encoder/decoder streams the exception becomes a
  connection error anyway, so stream safety there is moot.

- **Error-code mapping (decompression failure vs excessive load).** All four
  request-stream decode paths funnel through the shared classifier
  `handleFieldSectionError` (Http3Processor.java:1225, 3466, 6686, 8335), which
  maps `QpackValueTooLargeException` to a stream reset with
  `H3_QPACK_DECOMPRESSION_FAILED` = 0x0200 (Http3Processor.java:1334-1337,
  Http3Error.java:85) — the code RFC 9204 Section 6/7.4 prescribes;
  `H3_EXCESSIVE_LOAD` is reserved for the decoder-instruction backlog
  (Http3Processor.java:6660). `Http3Processor.service` orders the
  `QpackValueTooLargeException` catch (line 1204) before `QpackException`
  (line 1227) and access-logs the malformed request (lines 1208-1216). The
  functional mapping is asserted by TestHttp3Functional.java:1818-1869
  (stream reset 0x0200, no connection failure; plain `QpackException` fails the
  connection with 0x0200).

- **QPACK-stream handling.** `Http3ConnectionManager.processQpackInstructions`
  catches `QpackException` (Http3ConnectionManager.java:1351) — which includes
  this exception — and raises `H3_QPACK_ENCODER_STREAM_ERROR` (0x0201) for the
  encoder stream / `H3_QPACK_DECODER_STREAM_ERROR` (0x0202) for the decoder
  stream (Http3ConnectionManager.java:1310-1333), the "appropriate type" of
  RFC 9204 Section 7.4. The decoder-stream instruction handler
  (`processDecoderInstruction`, Http3ConnectionManager.java:1416-1463) decodes
  via `Qpack.decodeIrp` (line 1425), so oversize/overlong decoder-instruction
  values are covered by the same path.

- **Hierarchy, constructors, serialization.** Extends `QpackException` directly
  (line 60) as the javadoc and `QpackException`'s own contract (lines 26-27,
  52-57) require; `serialVersionUID` with `@Serial` present (lines 62-63);
  message-only constructor suffices — no consumer needs a cause variant (the
  wrapping sites at QpackDecoder.java:274-275, 760-761 use the parent's
  `(msg, cause)` constructor); the class is public and constructible from tests
  (TestHttp3Functional.java:1825).

- **String-key coverage.** Both message keys used by the throw sites exist:
  `qpack.integerOverflow` (LocalStrings.properties:121) and
  `qpack.integerTooLarge` (line 120); no NPE-from-missing-key path.

Main areas checked: exception hierarchy and every catch site/consumer in java/
and test/; all three throw sites and the two conversion sites in QpackDecoder;
completeness of limit coverage across every iRP/string decode path (no bypass);
wraparound and allocation-order robustness; stream-vs-connection scoping and
error codes on request, encoder-stream and decoder-stream contexts; javadoc
claims verified line-by-line against the fetched RFC 9204/7541 texts; test
coverage (TestQpackDecoder, TestQpackCoding, TestHttp3Functional,
TestHttp3Limits).
