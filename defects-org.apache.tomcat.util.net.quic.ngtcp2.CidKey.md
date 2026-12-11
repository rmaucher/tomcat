# Review: org.apache.tomcat.util.net.quic.ngtcp2.CidKey

**Role:** Package-private immutable value class used as the key of the ngtcp2 endpoint's
`ConcurrentHashMap<CidKey, Ngtcp2ConnectionWrapper> cidMap` (Ngtcp2Endpoint.java:422) and of each
connection's `Set<CidKey> cids` (Ngtcp2ConnectionWrapper.java:85). It wraps an exact-content copy of
a QUIC connection ID (defensively cloned from a `byte[]`, or copied out of a reused native scratch
`MemorySegment`), and provides content-based `equals`/`hashCode` so incoming datagrams are routed to
the connection owning the destination CID.

**Reviewed:** 85 lines total (47 actual LOC excluding the 16-line license header); read in full. 2026-12-10.

## Issues

No issues found.

Areas checked (all clean):
- **Equality/hash collision surface (SECURITY):** `equals` (line 68) and `hashCode` (line 73) both use
  `Arrays.equals`/`Arrays.hashCode` over the *entire* byte array — length-sensitive, no truncation,
  prefix, or length-fold that an adversarial CID could exploit. Two distinct CID byte strings can never
  compare equal, so no cross-connection datagram misrouting is possible via the key itself.
- **Immutability (ROBUSTNESS):** field is `final`; the `byte[]` constructor clones (line 42) and the
  `MemorySegment` constructor allocates a fresh array (lines 55-57), so keys are independent of the
  reused `hdrDcid`/`mintedScid` scratch buffers exactly as the javadoc claims; no accessor exposes the
  array. Safe publication through `ConcurrentHashMap`/`ConcurrentHashMap.newKeySet()`.
- **Length validation (FUNCTIONAL/SECURITY):** both constructors reject `null`/negative/`>20`
  (lines 34-41, 46-54). The 20-byte bound was verified against RFC 9000 §17.2 ("In QUIC version 1, this
  value MUST NOT exceed 20 bytes" — fetched and confirmed in the RFC text), against
  `Ngtcp2Bindings.NGTCP2_MAX_CONN_ID_LEN = 20` (Ngtcp2Bindings.java:95), and against the actual buffer
  sizes: `hdrScid`/`hdrDcid`/`mintedScid` are each allocated `NGTCP2_MAX_CONN_ID_LEN` bytes
  (Ngtcp2Endpoint.java:1268-1272), so `MemorySegment.copy` can never read out of bounds.
- **`(int) dcidLen` casts at the call sites** (Ngtcp2Endpoint.java:3688, 3966): safe — `ngtcp2_header_info`
  returns -1 when the parsed CID exceeds the seeded 20-byte capacity (Ngtcp2Bindings.java:1286-1290), and
  `deliverDatagram` only proceeds on `rc == 0`; CidKey re-validates the bound regardless.
- **Empty CID edge case:** length 0 is constructible but can never be stored in `cidMap`:
  `registerCid`/`removeCid` guard `cid.length > 0` (Ngtcp2Endpoint.java:3898, 3910), the minted SCID key is
  `SERVER_CID_LEN` = 16 bytes (line 3965), and the ODCID key requires `dcidLen >= 8` (line 3726). A
  zero-length-DCID long-header packet produces an empty key whose `cidMap.get` always misses and is then
  dropped by the `dcidLen < 8` check. No key-confusion path.
- **`toString()` (lines 77-84):** hex nibble extraction `(b >> 4) & 0xF` / `b & 0xF` is correct for
  negative bytes (e.g. 0x80 -> "80"); output is printable hex only, so attacker-controlled CIDs cannot
  inject control characters into the `connectionId` log field (Ngtcp2ConnectionWrapper.java:1426).
- **NPE paths:** `byte[]` constructor explicitly handles `null` (line 34, 39); all `MemorySegment`
  callers pass segments allocated in `init()`.
- **`compareTo`:** not implemented and not required — CidKey is only used as a map/set key, never sorted.
  No equals/hashCode/compareTo contract issue.
- **Consistency with quiche/CidKey (read in full, 81 lines):** behaviorally identical — same bounds, same
  clone/copy semantics, same `equals`/`hashCode`/`toString`; only comment wording differs. No divergence.
  The OpenSSL backend has no equivalent mechanism to compare against: the OpenSSL QUIC API does not
  expose the wire connection ID and libssl demuxes internally (QuicConnectionWrapper.java:64, 633).
- **Javadoc/comment accuracy:** the "RFC 9000 limits connection IDs to 20 bytes" comments (lines 35-37,
  47-48) are accurate for QUIC v1/v2 as verified above; the recent comment correction in commit d87069f9f0
  (endpoint buffers sized NGTCP2_MAX_CONN_ID_LEN) matches Ngtcp2Endpoint.java:1268-1272. No stale or
  misleading documentation found.
- **Callers audited for misuse:** all 7 construction sites in Ngtcp2Endpoint.java (3688, 3899, 3911,
  3965, 3966) plus the native-callback producers `getNewConnectionId`/`removeConnectionId`
  (Ngtcp2Bindings.java:2767-2805, both validating `0 < cidlen <= NGTCP2_MAX_CONN_ID_LEN` before handing
  arrays to `registerCid`/`removeCid`) are consistent with the class contract. No test files reference
  CidKey directly (package-private; exercised indirectly by the ngtcp2 endpoint suite).

## Verified non-issues

- **CID collision via adversarial ODCID reuse (chased, dismissed):** an attacker can reuse an ODCID, but
  `cidMap.putIfAbsent` (Ngtcp2Endpoint.java:3969) prevents a second connection from overwriting the first
  registration, and the Initial-collision guard at lines 3691-3711 uses `CidKey.equals` (correct content
  semantics) plus peer-address comparison to drop cross-peer ODCID collisions. CidKey itself contributes
  no weakness here.
- **`cidMap.put(scidKey, conn)` overwrite risk (line 3967, dismissed):** a plain `put` could in theory
  clobber an existing mapping, but minted SCIDs are 16 cryptographically random bytes
  (`cidRandom.nextBytes`, Ngtcp2Endpoint.java:4020-4022) that an attacker cannot predict or force; and
  teardown uses two-arg `cidMap.remove(key, conn)` (lines 4354, 6585) so a stale connection can never
  delete a newer connection's mapping. Endpoint-level concern at ~2^-128 probability, not a CidKey defect.
- **Stale scratch-buffer bytes leaking into keys (dismissed):** `ngtcp2_header_info` copies only
  `dcidLen` fresh bytes into `hdrDcid` and resets `dcidLenInOut` even when `dcidLen == 0`
  (Ngtcp2Bindings.java:1288-1298); CidKey copies exactly `length` bytes, and `Arrays.equals` includes
  length, so no stale byte or cross-length confusion is possible.
- **Empty-CID map entry confusion (dismissed):** see empty-CID edge case above — length-0 keys can be
  constructed transiently but are never inserted into `cidMap` or any connection's `cids` set.
- **Missing `compareTo` (dismissed):** never needed; CidKey is used only in hash-based collections.
- **quiche/ngtcp2 divergence (dismissed):** the two CidKey classes are behaviorally identical; only
  comments differ (verified by full read of both files).
