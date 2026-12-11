# Review: org.apache.tomcat.util.net.quic.openssl.QuicPollItem

**Role:** Per-item state wrapper for one entry of the OpenSSL backend's `SSL_poll()` set (`QuicPollSet`): it represents one listener, connection or stream, holds the want/revents bookkeeping (`wantEvents`, `revents`), the membership slot, the poll-subset flag (`pollActive`), the bounded linger counter (`pollLinger`), the lifecycle marker (`disposed`), the `SSL*` pointer and the application data. Its `writeTo()` materialises the `SSL_POLL_ITEM` struct (descriptor type `BIO_POLL_DESCRIPTOR_TYPE_SSL`, SSL pointer, events, zeroed revents) into the poll set's shared native array at a given byte offset; the item owns no native memory of its own (verified: QuicPollItem.java:34-182, QuicPollSet.java:544-564).

**Reviewed:** 423 lines (entire file). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

- **`BIO_POLL_DESCRIPTOR_TYPE_SSL = 2` written by `writeTo()` (line 177):** verified
  correct against OpenSSL master `include/openssl/bio.h` (`TYPE_NONE 0`,
  `TYPE_SOCK_FD 1`, `TYPE_SSL 2`, `CUSTOM_START 8192`) and the
  `SSL_as_poll_descriptor()` inline it replaces (`ssl.h.in`: type + `value.ssl`).
- **Struct layout math in `writeTo()` (lines 175-182):** type@0 (int), value@8
  (address), events@16 (long), revents@24 (long, zeroed) matches the C
  `SSL_POLL_ITEM` (32 bytes, stride 32) asserted in
  QuicLinuxPlatformSupport.java:104-125, 217-220 and consumed via
  QuicPoll.java:287-292. The 4 padding bytes at offset 4 are never written,
  but every array generation is allocated zeroed (QuicPollSet.java:199,
  resize() at 708-738 allocates fresh zeroed memory), so padding stays 0 and
  OpenSSL ignores it anyway.
- **`hasError()` mask excludes ECD (lines 347-359):** matches OpenSSL's
  `SSL_POLL_EVENT_E` macro exactly (`EL|EC|ER|EW`; ECD is separate), verified
  against `ssl.h.in`. ECD is handled via `hasConnectionClose()` (lines
  412-419, EC|ECD) and the endpoint's CONNECTION_CLOSE bucket; `hasError()` is
  used only for trace formatting (QuicOpenSSLEndpoint.java:6183), as its
  javadoc states.
- **`hasPollFailure()` javadoc claim "returned 0 and zeroed the revents of every
  item after it" (lines 332-344):** verified against OpenSSL
  `ssl/rio/poll_immediate.c` (`FAIL_ITEM` sets F, bumps result_count, then
  `FAIL_FROM(idx+1)` zeroes all subsequent revents and returns 0) and the
  SSL_poll(3) RETURN VALUES section ("always initialise the revents fields of
  all items ... even if it returns failure"). The endpoint's F handling
  (evict streams/connections, retain listener, no-progress backoff) is
  consistent with this contract (QuicOpenSSLEndpoint.java:5893-5898,
  6489-6636).
- **Concurrency model ("`disposed` volatile, other fields poll-thread
  confined", lines 41-53, 78-85):** verified. Every `wantEvents`/`revents`/
  `pollActive`/`pollLinger`/`slot` read/write runs on the poll thread; the only
  worker path (`QuicOpenSSLSocketWrapper.resumeInterest()`,
  QuicOpenSSLSocketWrapper.java:1478-1492) hops through `submitPollTask`.
  `dispose()`/`isDisposed()` run off-poll-thread only after
  `pollThread.join()` succeeded (QuicOpenSSLEndpoint.java:3332-3354 returns
  early — leaking state rather than racing — then `pollSet.clear()` at 3666),
  or on a worker only when `!pollThread.isAlive()` (line 11908). No data race;
  the volatile is correct and conservative.
- **Lost wakeup via `setWantEvents()` no-op-when-unchanged (lines 185-202):**
  if the mask is unchanged the native array already carries it (every selected
  slot is rewritten each pass by `writePollItems()`), and membership changes
  set `QuicPollSet.changed`, which also forces a pass. Every real change fires
  the one-shot `pollInterestWakePending` flag consumed at the top of the loop
  (QuicOpenSSLEndpoint.java:5628-5633), so a change made mid-dispatch survives
  to the next iteration. The uni-stream R re-arm
  (`finishOrRearmUniStreamRead`, line 10761) always changes the mask because
  `dispatchStreamEvent` strips R just before (line 11320), so its notifier
  always fires too.
- **Stale `revents` for items not selected in the last pass:** `resetRevents()`
  runs for every selected item in `writePollItems()` (QuicPollSet.java:547) and
  `syncPollRevents()` only reads back the current subset (lines 557-564); all
  `getRevents()` readers (event scan line 5879, linger aging line 5480,
  handlers reached via the scan) operate on current-subset items only. No
  stale-event delivery.
- **Disposed/removed item still referenced by the current poll subset:**
  mid-pass eviction (`forceRemovePollItem` → `pollSet.remove` → `dispose`)
  leaves the item in the `pollItems` array, but the scan skips non-members
  (QuicOpenSSLEndpoint.java:5876), `addPollItem()` rejects disposed items
  (QuicPollSet.java:486), and `beginPoll()` clears `pollActive` and drops the
  references on the next pass (QuicPollSet.java:467-476). No event is ever
  delivered to a freed/closed resource through this class.
- **Native-array bounds for `writeTo()`:** `pollCount <= count <= capacity <=
  pollItems.length`, and the native array always has `max(capacity, pollCount)`
  slots (QuicPollSet.java:714-716), so `i * STRIDE` is always in bounds; the
  `addPollItem()` growth guard (lines 496-507) is correctly documented as
  unreachable-defensive.
- **Zero `wantEvents` items (SSL_poll ignores zero-event entries per
  SSL_poll(3)/quic-polling design doc):** cannot occur here — streams always
  retain `ER|EW` (all strip operations remove only `R|W`), the listener uses
  `EL|IC`, connections use `EC|ECD|ER|EW|ISB|ISU|OSU` (or `ECD|ER|EW` while
  closing).
- **NULL `SSL*` at construction:** all five construction sites null-check the
  SSL first (listener QuicOpenSSLEndpoint.java:2868, connection 7448, accepted
  streams 9830, new uni streams 8455-8472).
- **Notifier re-entrancy:** the only notifier is `markPollInterestChanged`
  (an `AtomicBoolean.set`, QuicOpenSSLEndpoint.java:4435-4437); cheap and
  re-entrancy-safe when called from `setWantEvents()` during dispatch.
- **Out-of-scope observation (not counted as an issue here):** the same
  incomplete cleanup in commit `a5b5aa0403` left QuicPollSet.java:91-92
  referencing a "no-arg constructor" that no longer exists — relevant to the
  QuicPollSet review (T35), noted only as a cross-reference. Also noted by the
  commit itself: no `TestQuicPollSet`/`QuicPollItem` unit tests exist in
  `test/` (grep found zero references).
