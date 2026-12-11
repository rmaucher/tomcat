# Review: org.apache.coyote.http3.QpackDecoder

**Role:** Connection-shared QPACK (RFC 9204) decoder for HTTP/3. It consumes the
peer's encoder-stream instructions (Set Dynamic Table Capacity, Insert with Name
Reference, Insert with Literal Name, Duplicate) on the QUIC poll thread and
decodes encoded field sections (request headers and trailers) on per-stream
worker threads, maintaining the dynamic table in an absolute-index ring array
and emitting decoded field lines to a `HeaderEmitter` (in production
`Http3Processor`, which performs all HTTP-message-layer validation). It does
not write decoder-stream instructions itself; `Http3ConnectionManager` derives
Section Acknowledgments, Stream Cancellations and Insert Count Increments from
`note*` calls and `getTotalInserts()`.
**Reviewed:** 1188 lines (the task brief estimated ~499; the file has grown —
every line was read). 2026-12-10.

Verification basis: full read of `QpackDecoder.java`, `Qpack.java`,
`QpackHuffman.java`, all four exception classes, `QpackEncoder.java` (server
side never inserts, so the decoder's dynamic table is fed only by peers),
`Http3Processor.java` (decode call sites, `emitHeader`, error classifier,
blocked-stream wait), `Http3ConnectionManager.java` (instruction handler,
capacity clamp, decoder-stream flush, `close()`), `AbstractHttp3Protocol`
(limit configuration), `Constants.java`, `LocalStrings.properties`,
`HttpParser` (character tables), tests `TestQpackDecoder`, `TestQpackCoding`,
`TestHttp3QpackBlockedStreams`, `TestHttp3QpackDynamicTable`, and the RFC 9204
text (figures 5–8, 12–17, §§2.1–2.2, 3.1–3.2, 4.1–4.5, 7.4, Appendix A),
fetched and compared against the code.

## Issues

## Verified non-issues

Suspicious things chased down and dismissed, with the reason:

- **Instruction/field-line bit layouts vs RFC figures:** all verified correct —
  capacity `001`+iRP(5) (Fig 5), insert-name-ref `1 T`+iRP(6) (Fig 6),
  insert-literal-name `01 H`+iRP(5) (Fig 7), duplicate `000`+iRP(5) (Fig 8),
  field-section prefix iRP(8) + `S`+iRP(7) (Fig 12), indexed `1 T`+iRP(6)
  (Fig 13), post-base indexed `0001`+iRP(4) (Fig 14), name-ref `01 N T`+iRP(4)
  with T=0x10/N=0x20 (Fig 15), post-base name-ref `0000 N`+iRP(3) (Fig 16),
  literal-name `001 N H`+iRP(3) with H=0x08/N=0x10 (Fig 17). The four encoder
  and five field-line branch masks each cover all 256 first-byte values, so no
  input falls through unhandled.
- **Static table contents:** `Qpack.STATIC_TABLE` (Qpack.java:74-179) matches
  RFC 9204 Appendix A entry-for-entry (indices 0–98, including `:method
  CONNECT`=15, `:method GET`=17, `:status 100`=63, `x-frame-options
  sameorigin`=98); out-of-range indexes are rejected before
  `staticTableEntry()` (QpackDecoder.java:356, 944), so no
  IndexOutOfBoundsException leak.
- **Ring-buffer slot collisions / stale entries:** the live range
  `[totalInserts-count, totalInserts)` is contiguous and `ensureCapacity`
  guarantees length ≥ count+1 before each insert (lines 443, 487-500), so the
  new slot `totalInserts % len` can never collide with a live entry;
  `evictOldest` nulls freed slots; the growth path re-homes every live entry.
  `slot()` casts are safe (non-negative modulo of a positive length). Entry
  count is bounded by maxTableSizeHard/32, so the doubling loop cannot
  overflow int.
- **Integer overflow in index/Base arithmetic:** S=0 Base addition is
  overflow-checked (line 820); S=1 Base is ≥ 0 by the `RIC <= DeltaBase`
  rejection (line 808, per RFC §4.5.1.2); post-base sum is
  overflow-checked (line 987); `currentTableSize + entrySize`, `headerSize`
  and `totalInserts ± index` are long arithmetic with operands bounded well
  below 2^63.
- **iRP decoding limits:** `Qpack.decodeIrp` rejects groups at shift ≥ 63
  (encoding-limit exception) and guards the running sum *before* the add
  (value-domain exception), so no wrapped-negative value can be mistaken for
  "incomplete" (-1); 62-bit domain per RFC §4.1.1/§7.4; covered by
  TestQpackCoding (overflow, wrap-before-termination, above-maximum vectors).
- **Overlong-encoding exception scoping:** `QpackIntegerEncodingLimitException`
  (subclass of `QpackValueTooLargeException`) is caught before the base class
  in `decodeFieldIndex`/`decodeHeaderBlockInternal` and stays stream-scoped on
  request streams (RFC §7.4), while beyond-domain values become plain
  `QpackException` (connection error per §§2.2.3/3.1/4.5.1.1) — matches the
  processor classifier (`handleFieldSectionError`, Http3Processor.java:1329-1350)
  and the manager's encoder-stream mapping (H3_QPACK_ENCODER_STREAM_ERROR).
- **RIC guard vs blocked branch ordering in `getDynamicEntryByAbsolute`:**
  during field-section decoding `currentRic ≤ totalInserts` (prefix check at
  line 800, monitor held), so a reference ≥ totalInserts always trips the
  `absolute >= currentRic` connection error first — the `QpackBlockedException`
  branch (line 575) is unreachable mid-section, exactly as the javadoc claims;
  in encoder instructions `absolute ≤ totalInserts - 1` makes it unreachable
  there too. Consequently no header can be emitted before a block signal, and
  the blocked-section re-decode in `Http3Processor` cannot double-emit.
- **State leakage after errors:** `currentBase`/`currentRic` are reset in a
  `finally` (lines 846-849); the block throw at line 800 occurs before their
  assignment; incomplete instructions rewind and mutate nothing (all
  mutations happen in `addToDynamicTable` after the full parse);
  `QpackHuffman.decode` restores the buffer position on Huffman failure
  (QpackHuffman.java:73-84).
- **Header injection via decoded names/values:** `Http3Processor.emitHeader`
  (lines 6694-6820) rejects uppercase, non-token names (IS_TOKEN is ASCII
  tchar only — CR/LF/control/non-ASCII excluded) and validates values
  positionally with `HttpParser.isFieldVChar`/`isFieldContent` (CR/LF
  excluded); `toLowerCase(Locale.US)` cannot turn any char ≤ U+00FF (the
  maximum producible from QPACK's byte→ISO-8859-1 mapping) into an ASCII
  letter, so no Unicode-lowercase name-smuggling path exists; empty names fail
  `isToken`; connection-specific headers, TE, pseudo-header ordering/trailer
  rules are enforced there. `QpackDecoder.emit` enforces count/size limits
  *before* invoking the emitter (lines 1016-1045).
- **Cookie accounting:** count-once matches HTTP/2's `HpackDecoder`
  (HpackDecoder.java:438-446) as the comment claims; per-fragment size
  accounting against max_field_section_size is the conservative reading and is
  documented; `countedCookie` resets per section (line 738).
- **Unbounded allocation via declared lengths:** string/name allocations occur
  only after `buffer.remaining() >= length` checks (Qpack.java:638,
  QpackDecoder.java:390, 886); production payloads are complete frame bodies
  preflighted against `Constants.fieldSectionWireLimit` (≤ 16 MiB frames);
  Huffman expansion is ≤ 8/5 of encoded length. Encoder-stream literal budgets
  (`encodedLiteralBudget`, 15/4 × (hard capacity − 32) + 2) are a sound
  superset of every legal entry's wire size and are kept below the read-buffer
  retention window by the manager's capacity clamp
  (Http3ConnectionManager.java:198-220), with a buffer-full backstop
  (`partialDataTooLarge`, lines 1358-1376) and a per-connection instruction
  budget (`noteQpackInstruction`, lines 1378-1391).
- **Dynamic table memory/exhaustion:** current size ≤ soft capacity ≤ hard
  capacity (advertised SETTINGS value, clamped); entry-larger-than-capacity is
  a connection error (RFC §3.2.2, lines 428-434); eviction is oldest-first
  amortized O(1); churn is bounded by the instruction budget; blocked-stream
  waits are bounded by slots + monotonic-clock timeout and wake on
  `close()` (called from `Http3ConnectionManager.connectionClose:286`).
- **Zero hard capacity:** any encoder instruction (including a zero-capacity
  Set) is rejected per RFC §3.2.3 (lines 308-316); `maxEntries == 0` makes any
  non-zero Encoded Insert Count an error (lines 1153-1155), correct since no
  entry can ever be inserted.
- **Thread safety:** all mutable state is under the decoder monitor
  (`processInstruction`/`decodeHeaderBlock` synchronized; the four-arg limit
  override saves/restores under the monitor, lines 720-732); `totalInserts`
  and `closed` are volatile for the manager's unsynchronized reads;
  `wait/notifyAll` pairing is correct (insert → notifyAll under monitor;
  close → notifyAll under monitor); no lock-order inversion found between the
  decoder monitor and connection state (the blocked-stream wait acquires the
  slot before entering the monitor and releases it in `finally`).
- **Missing message keys:** every `sm.getString` key used by the decoder
  (qpackdecoder.*, qpack.*) exists in
  java/org/apache/coyote/http3/LocalStrings.properties (lines 110-134, 172),
  so no MissingResourceException can mask a QPACK error as a wrong type.
- **Fallback decoder with unclamped hard capacity**
  (Http3Processor.createFallbackDecoder): the fallback never sees encoder
  instructions (only the manager's shared decoder does), and field-section
  decoding does not use `encodedLiteralBudget`, so its larger budget is inert.
- **`maxFieldSectionSize` negative → clamped to 0:** deliberate and documented
  (AbstractHttp3Protocol.getMaxFieldSectionSizeInt javadoc, http3.xml:259-274);
  the decoder's negative "unlimited" sentinel remains reachable for trailers
  (`getMaxTrailerSize`, with a matching unlimited wire preflight).
- **`QpackBlockedException(absolute + 1L)` overflow at absolute =
  Long.MAX_VALUE:** unreachable — the branch is dead for the reasons above,
  and no caller path can produce absolute = Long.MAX_VALUE without tripping an
  earlier guard.
- **Encoder/decoder symmetry:** the server's own `QpackEncoder` emits only
  RIC=0/Base=0 static+literal sections (QpackEncoder.java:171-179) and uses
  the same T/N/H bit positions as the decoder reads, so no cross-contamination
  of assumptions exists within the connector.
