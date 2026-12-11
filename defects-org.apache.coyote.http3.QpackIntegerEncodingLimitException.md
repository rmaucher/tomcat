# Review: org.apache.coyote.http3.QpackIntegerEncodingLimitException

**Role:** Signals that a QPACK prefixed integer (iRP, RFC 9204 Section 4.1.1) was
encoded with more continuation octets than this implementation accepts — an
encoded-length implementation limit (RFC 9204 Section 7.4), not a value-domain
overflow and not an invalid reference. Thrown solely by `Qpack.decodeIrp`
(Qpack.java:391-395, guard `shift >= 63`, i.e. a 10th continuation group) before
the running sum is updated, with the buffer position restored. It extends
`QpackValueTooLargeException` so the shared stream-scoped classifier in
`Http3Processor.handleFieldSectionError` treats it as a stream error of type
`H3_QPACK_DECOMPRESSION_FAILED` (0x0200) on request streams, while
`Http3ConnectionManager.processQpackInstructions` (catch at Http3ConnectionManager.java:1351)
turns it into the appropriate connection error (0x0201/0x0202) on the QPACK
encoder/decoder streams.

**Reviewed:** 44 lines (full file, java/org/apache/coyote/http3/QpackIntegerEncodingLimitException.java), plus QpackException.java (89 lines), Qpack.java decodeIrp region (lines 320-479, 580-653), QpackDecoder.java throw/catch sites (lines 190-483, 620-1028), Http3Processor.java (lines 70-129, 1160-1359, 3440-3479, 4955-5024, 6660-6699, 8310-8349), Http3ConnectionManager.java (lines 1290-1504), LocalStrings.properties, Http3Error.java (lines 83-89), TestQpackDecoder.java (lines 830-1042, 1215-1289), TestQpackCoding.java (lines 255-314), TestHttp3Functional.java (lines 1795-1870), TestHttp3Limits.java (grep), and the fetched texts of RFC 9204 (Sections 2.2.3, 3.1, 4.1.1, 4.5.1, 4.5.1.1, 4.5.1.2, 6, 7.4) and RFC 7541 (Section 5.1). 2026-12-10.

## Issues

No issues found.

## Verified non-issues

Suspicious points chased down and dismissed:

- **Hierarchy: subclass of `QpackValueTooLargeException` rather than a direct
  subclass of `QpackException`.** Deliberate and load-bearing: the only
  request-stream classifier, `Http3Processor.handleFieldSectionError`
  (Http3Processor.java:1334), tests `instanceof QpackValueTooLargeException`
  to choose stream scope; as a sibling the encoding-limit exception would fall
  into the fatal `QpackException` branch (Http3Processor.java:1339-1342) and
  wrongly fail the whole connection for a request-stream input, contradicting
  RFC 9204 Section 7.4. It still transitively extends `QpackException`, so the
  QPACK-stream handlers keep working. Both intermediate catch sites order the
  subclass first (QpackDecoder.java:264-270, 751-756), so the parent-conversion
  branches never see it. Confirmed by tests TestQpackDecoder.java:1226-1276
  (overlong static index and overlong Encoded Insert Count both surface as
  `QpackIntegerEncodingLimitException`, not a plain `QpackException`).

- **RFC citation "RFC 9204 Section 7.4" for the encoded-length limit and its
  stream/connection scoping.** Verified against the fetched RFC text: Section
  7.4 ("Implementation Limits") explicitly covers "long encoding for integers"
  and "the encoded length", and mandates "a stream error of type
  QPACK_DECOMPRESSION_FAILED if on a request stream or a connection error of
  the appropriate type if on the encoder or decoder stream". RFC 7541 Section
  5.1 (incorporated by RFC 9204 Section 4.1.1) adds: "Integer encodings that
  exceed implementation limits -- in value or octet length -- MUST be treated
  as decoding errors." The javadoc's claim is accurate.

- **Upstream error-code mapping (decompression failure vs excessive load).**
  Request stream: `Http3Processor.service` catch at Http3Processor.java:1204
  precedes the `QpackException` catch (1227), access-logs the malformed request,
  and calls `handleFieldSectionError` -> `handleStreamError(H3_QPACK_DECOMPRESSION_FAILED)`
  (Http3Processor.java:1334-1337); `Http3Error.H3_QPACK_DECOMPRESSION_FAILED`
  is 0x0200 (Http3Error.java:85), matching RFC 9204 Section 6. `H3_EXCESSIVE_LOAD`
  is used only for the unrelated decoder-instruction backlog (Http3Processor.java:6660).
  QPACK encoder/decoder streams: `Http3ConnectionManager.processQpackInstructions`
  catches `QpackException` (which includes this subclass) and raises
  `H3_QPACK_ENCODER_STREAM_ERROR` (0x0201) / `H3_QPACK_DECODER_STREAM_ERROR`
  (0x0202) (Http3ConnectionManager.java:1310-1357) — exactly what the javadoc
  claims. All four request-stream decode paths route through the same shared
  classifier (Http3Processor.java:1225, 3466, 6686, 8335), so no path maps it
  inconsistently.

- **Throw-site placement inside `Qpack.decodeIrp` (Qpack.java:391-395).** The
  `shift >= 63` guard fires before the value addition, so an overlong encoding
  of a perfectly valid value (e.g. 0xFF + ten 0x80 octets, representing 255)
  is rejected on length without the decoder "learning" a value — which is why
  `QpackDecoder.decodeFieldIndex`/`decodeHeaderBlockInternal` correctly rethrow
  it instead of converting it to an invalid-reference `QpackException`
  (QpackDecoder.java:264-270, 751-756). Position is restored to just after the
  first byte on throw (Qpack.java:392), asserted by TestQpackCoding.java:283-284.
  The 9-continuation-group limit is the minimum RFC 9204 Section 4.1.1 permits
  ("MUST be able to decode integers up to and including 62 bits long": 9 x 7 =
  63 bits cover the 62-bit domain), so the limit does not reject conformant input.

- **Missing `(String, Throwable)` constructor.** `QpackException` provides one
  (QpackException.java:86-88) and every construction site of this subclass uses
  the message-only form (Qpack.java:393-394); wrapping sites construct the
  parent with the cause instead (QpackDecoder.java:274-275, 760-761). No
  consumer needs the extra constructor; not a defect.

- **Serialization / robustness.** `serialVersionUID` present with `@Serial`
  (lines 37-38), matching the family's convention; the class is immutable,
  checked, and always caught by at least one of the verified handlers, so no
  escape path crashes a connection with an unexpected type.

Main areas checked: exception hierarchy and catch ordering at every consumer
(QpackDecoder, Http3Processor, Http3ConnectionManager); throw-site correctness
and buffer-position restoration in `Qpack.decodeIrp`; error-code mapping on
request vs QPACK streams (0x0200 stream reset vs 0x0201/0x0202 connection
failure); RFC 9204 Sections 4.1.1/6/7.4 and RFC 7541 Section 5.1 grounding of
the javadoc claims (fetched and quoted); javadoc accuracy; constructor/
serialization completeness; test coverage (TestQpackDecoder, TestQpackCoding,
TestHttp3Functional).
