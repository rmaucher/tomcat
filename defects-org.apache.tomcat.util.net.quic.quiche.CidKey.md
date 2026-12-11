# Review: org.apache.tomcat.util.net.quic.quiche.CidKey

**Role:** Package-private immutable value key holding a defensive copy of a QUIC connection ID (0..20 bytes), used as the key of the quiche endpoint's `cidMap` demux map (`ConcurrentHashMap<CidKey, QuicheConnectionWrapper>`, QuicheEndpoint.java:434) and of each connection's owned-CID set (`QuicheConnectionWrapper.cids`, line 86). Built from `quiche_header_info` outputs (`hdrDcid`/`mintedScid` reused native buffers, copied at construction), from retired-SCID iterators, and from freshly minted `SecureRandom` SCIDs; correctness of equals/hashCode directly determines datagram routing between connections.

**Reviewed:** 81 lines (entire file, lines 1-81; ~47 code lines). 2026-12-10.

## Issues

No issues found.

## Areas checked

- **Equality/hashCode contract (SECURITY-critical):** `equals` (lines 57-65) uses `Arrays.equals` (length-checked, content-based); `hashCode` (lines 68-70) uses `Arrays.hashCode`. Consistent pair; reflexive/symmetric/transitive; class is `final` and package-private so no subclass or cross-package key confusion is possible. Different-length CIDs can never compare equal, so no prefix/length-related key confusion that could misroute a datagram to the wrong connection.
- **Immutability (ROBUSTNESS):** `cid` is `private final`, assigned only in constructors; the `byte[]` constructor clones the input (line 43), the `MemorySegment` constructor allocates a fresh array and copies (lines 51-53). No getter exposes the array; the key cannot be mutated after construction, matching the javadoc claim (lines 23-28).
- **Defensive copy vs. reused native buffer:** verified against the primary caller QuicheEndpoint.deliverDatagram:3587, which builds a key from the once-allocated reused `hdrDcid` arena buffer (allocated at QuicheEndpoint.java:1333) on every datagram; the copy-at-construction makes existing map keys independent of subsequent buffer reuse. Javadoc claim accurate.
- **Bounds enforcement:** both constructors reject lengths outside 0..20 (lines 34, 47) and reject `null` in the `byte[]` constructor (no NPE path). The 20-byte bound matches `QuicheBindings.QUICHE_MAX_CONN_ID_LEN = 20` (QuicheBindings.java:162) and RFC 9000 §17.2 (verified against the RFC: in QUIC v1 the DCID/SCID length "MUST NOT exceed 20 bytes"), so the comment at lines 35-38 is accurate.
- **All construction sites audited (java/ grep, plus test/ grep — no test references):**
  - QuicheEndpoint.java:3587 `new CidKey(hdrDcid, (int) dcidLen)` — `dcidLen` comes from `quiche_header_info` with the output capacity seeded to `QUICHE_MAX_CONN_ID_LEN` (lines 3557-3558); `rc < 0` returns before construction (line 3564), and on success the length is within the 20-byte capacity. `(int)` cast of a value ≤ 20 is safe; even a hypothetically corrupted huge/negative value would trip the constructor bound check, and every `deliverDatagram` call site is wrapped in `catch (Throwable)` (lines 3398-3406, 3515-3523), so no exception can kill the poll thread.
  - QuicheEndpoint.java:3813 `new CidKey(mintedScid, SERVER_CID_LEN)` — fixed 16 bytes, buffer is 20 bytes (line 1343).
  - QuicheEndpoint.java:3814 `new CidKey(hdrDcid, (int) dcidLen)` — `dcidLen` re-read at line 3789 is unchanged since the line-3586 read and was enforced ≥ 8 at line 3604 before `createConnection()` is reached.
  - QuicheEndpoint.java:4257 `new CidKey(cid)` — length validated `> 0 && <= QUICHE_MAX_CONN_ID_LEN` at lines 4254-4255.
  - QuicheEndpoint.java:4290 `new CidKey(scid)` — `scid = new byte[SERVER_CID_LEN]` (16 bytes, line 4286).
- **Empty-CID edge case:** length 0 is accepted by both constructors, but an empty key can never be registered in `cidMap`: connection creation requires `dcidLen >= 8` (QuicheEndpoint.java:3604-3611) and minted/issued SCIDs are always 16 bytes, so no empty key exists in the map; a lookup with an empty key (short-header packet with zero-length DCID) simply misses and is dropped at lines 3590-3597. No false-match risk.
- **toString (lines 72-80):** hex encoding is correct for negative bytes (`(b >> 4) & 0xF` — arithmetic shift then mask yields the correct high nibble; e.g. 0x80 → "80", 0xFF → "ff"). Used only in debug logs (QuicheEndpoint.java:3821, 3837, 4305) and as the connection's display ID (QuicheConnectionWrapper.java:349); logs its own connection's CID, debug-gated — no secret exposure.
- **Consistency with ngtcp2/CidKey:** full `diff` shows the two files are byte-identical except the package declaration and comment wording (quiche's comments are shorter but accurate; ngtcp2's mention `NGTCP2_MAX_CONN_ID_LEN`, quiche's the RFC bound). No behavioral divergence.
- **Thread-safety:** keys are immutable and used as `ConcurrentHashMap` keys/elements; stable `hashCode` requires the immutability above, which holds.

## Verified non-issues

- **Hash-flooding of `cidMap` via adversarial CIDs with crafted colliding `Arrays.hashCode` values:** dismissed — attacker-chosen keys are never bulk-inserted into the map; only accepted connections' registered CIDs enter it (bounded by `pendingLimit()`/`maxConnections`, QuicheEndpoint.java:3612-3636), and `cidMap.get` chains stay bounded by legitimate entries. Generic-DoS-adjacent at worst and non-linear consumption is not achievable through this key.
- **Client reusing a known SCID as the DCID of a fresh Initial to steer another connection's demux (CID-only map key, no address/version disambiguation):** this is an endpoint demux design property shared with the ngtcp2 endpoint, not a CidKey defect — CidKey implements exactly the content-addressed key contract it documents. Targeting a specific connection additionally requires its random 16-byte SCID, which is `SecureRandom`-minted (QuicheEndpoint.java:590, 3874). Out of scope for this file; noted for the endpoint reviewers.
- **`MemorySegment` constructor with `length == 0` or a NULL/short buffer:** unreachable from current callers (all three call sites pass length ≥ 8 with 20-byte arena buffers); `MemorySegment.copy` of 0 bytes is legal, and an undersized buffer would raise a bounds exception caught by the endpoint's `catch (Throwable)` delivery wrapper.
- **Null `MemorySegment` reference passed to the segment constructor:** a Java `null` reference (vs. `MemorySegment.NULL`) is a programming error no current caller commits; `MemorySegment.copy` would NPE inside the library — no defect in this class.
- **Awkward null-case message "CID length null outside 0..20" (line 40):** wording nit, identical to the ngtcp2 twin; not reported per no-style-nitpicks rule.
- **Missing unit tests:** `grep -r CidKey test/` finds no test coverage for either backend's CidKey. A coverage gap, not a defect in this file; the class is trivial and verified correct by inspection above.
