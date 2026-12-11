# Review: org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Wakeup

**Role:** The ngtcp2 endpoint's poll-loop wait primitive: one `poll(2)` over
{UDP socket fd, kick eventfd} with the earliest-timer expiry as the timeout
(`await()`), an eventfd `write(2)` kick callable from any thread (`kick()`,
installed as the `QuicNativeMailbox` waker), a per-iteration eventfd drain
(`consumeWake()`), and retryable release of the eventfd + shared arena
(`close()`). The only in-tree user is `Ngtcp2Endpoint` (poll loop lines
2927-2928; mailbox waker line 1008; stop/failure/protocol-data kicks at
1507, 1832, 2569, 3251). Stream I/O waiters in `Ngtcp2SocketWrapper` are a
separate sequence-based mechanism and depend on this primitive only
indirectly (hop tasks are executed by the loop this wakes).
**Reviewed:** ~232 actual lines (448 total). 2026-12-10.

## Issues

No issues found (all reported issues fixed).

## Verified non-issues

- **Lost wakeup across kick/consume/drain interleavings** — traced all
  orderings of `submitPollTask` (queue-add under `submitLock`, then kick
  outside the lock, QuicNativeMailbox.java:220-248) against the loop's
  `await()` → `consumeWake()` → drain order (Ngtcp2Endpoint.java:2927-2946):
  a kick landing before the drain is seen by the queue's volatile-head
  publication; a kick landing after `consumeWake()`'s read leaves the kernel
  counter set so the next `await()` returns `EVENT_WAKE` immediately (one
  bounded spurious iteration). A write(2) failure is swallowed but the task
  is already queued and `computeWait()` bounds every wait to
  [0, WAIT_CAP_MS=1000] (Ngtcp2Endpoint.java:3410-3441, 181), so a lost kick
  delays work ≤1 s, never loses it. Matches the mailbox's documented
  tolerance (QuicNativeMailbox.java:195-216).
- **`consumeWake()` called unconditionally each iteration on an
  `EFD_NONBLOCK` eventfd** — with an empty kernel counter `read()` returns
  -1/EAGAIN; the return value is ignored and the counter segment is restored
  to 1 (Ngtcp2Wakeup.java:351-372), so no exception and no state corruption.
  A non-blocking read cannot block or return EINTR.
- **Shared `counter` scratch (kick write-source == consumeWake read-target)**
  — a kick between `consumeWake()`'s read and its restore writes the
  observed count into the kernel counter; the observed count is always ≥ 1
  (read succeeds only when the kernel counter is > 0 and returns it), so the
  wake invariant holds and the effect is bounded, self-healing counter
  inflation (drained in full by the next `consumeWake()`), exactly as
  documented at lines 100-110. The openssl twin avoids the window with a
  separate `scratch` segment (QuicLinuxPlatformSupport.java:597-604,
  776-790); the twins' restore-to-1 approach is equally correct.
- **`close()` racing `kick()` / fd-number reuse** — `close()` sets
  `closed=true`, closes the fd and closes the arena all under the instance
  monitor (379-418); `kick()` re-checks `closed` under the same monitor
  (204-228), so no write(2) can issue after the fd is released. A worker
  that cached the mailbox waker reference before `setWaker(null)`
  (Ngtcp2Endpoint.java:902) hits the no-op path. Matches the contract the
  mailbox documents (QuicNativeMailbox.java:204-209).
- **`close()` while the poll loop is live (arena use-after-free)** — excluded
  by construction: `unbind()` throws if the poll thread is alive
  (Ngtcp2Endpoint.java:2087-2092), `bind()`/`startInternal()` refuse over a
  live old poll thread (738-742, 1342-1346), and the bind-failure close
  (1049) runs before the loop starts. The twins' lack of a `closed` guard in
  `await()`/`consumeWake()` (the openssl outer class has one,
  openssl/QuicWakeup.java:130-151) is safe under this contract.
- **`close()` retryability / double-close** — `fdReleased` makes a failed
  `close(2)` retryable (added in d87069f9f0, mirroring quiche). A second
  `close()` on the same instance is unreachable today (both call sites null
  `quicWakeup` before closing), and even if reached, the repeated
  `arena.close()` is inside `catch (Throwable)`; `close(2)` on a valid
  eventfd realistically cannot fail on Linux.
- **Constructor resource cleanup** — eventfd failure closes the arena
  (145-155); post-eventfd allocation failure closes both the fd and the
  arena before rethrowing (167-188). No leak path found.
- **`await()` timeout arithmetic** — saturating `multiplyExact`/`addExact`
  to `Long.MAX_VALUE` → `Integer.MAX_VALUE` ms clamp; ceil-to-ms; negative
  remaining on first iteration forced to 0 so a timeout-0 wait still runs one
  `poll(2)` and cannot miss already-pending events (283-295); EINTR retries
  re-check the deadline (304-312). The documented "negative timeout
  unexercised" claim is accurate: the sole caller clamps to [0, 1000]
  (computeWait, 3410-3441).
- **POLLNVAL handling** — surfaced as `-1` only when no descriptor is ready
  (326-339); the caller then `Thread.sleep(1)`s (Ngtcp2Endpoint.java:2947-2955),
  so an invalid fd cannot cause a full-rate phantom-wake spin. POLLNVAL on
  either fd mid-loop is itself unreachable given the lifecycle guards above.
- **POLLERR/POLLHUP treated as readable** — documented intentional divergence
  from the openssl twin (openssl/QuicWakeup.java:117-128); the loop's
  `recvmsg`/`read` surfaces the condition. A persistently latched POLLERR on
  this *unconnected* UDP socket (which would spin the loop) is not a
  reachable kernel state for unconnected UDP without IP_RECVERR; identical
  in the quiche twin. Dismissed as speculative.
- **Remote-triggerable wakeup storm / busy-spin (SECURITY)** — `kick()` is
  invoked once per mailbox submission (worker hops, QPACK flush transitions),
  linear in workload; the kernel counter is drained once per loop iteration,
  so no amplification and no saturation (uint64 counter). Datagram arrivals
  wake the loop once per arrival batch; the only zero-wait path
  (`recvBudgetExhausted`, Ngtcp2Endpoint.java:2926/3411-3413) is the
  endpoint's budgeted socket-drain design, not this class. No non-linear
  consumption found.
- **Memory visibility** — `closed` volatile + monitor double-check;
  `wakeFd`/`pollfds`/`counter` final, published via `Thread.start()`
  (happens-before) and via the volatile mailbox waker field; the transient
  cross-thread window on `counter` is the documented bounded case above.
- **`consumeWake()` AssertionError classification** — the endpoint's
  `findFatalBindingFailure` walks the cause chain and accepts AssertionErrors
  with `Ngtcp2Bindings` stack frames (Ngtcp2Endpoint.java:3149-3157,
  3174-3187), so the wrapped binding failure from `consumeWake()`
  (365) is correctly classified as fatal instead of being retried at poll
  rate — the javadoc claim at 354-358 verified.
- **Message bundle** — all six keys used
  (`wakeupCreateError`, `wakeupPollError`, `wakeupPollFdInvalid`,
  `wakeupCloseError`, `wakeupFdCloseError`, `wakeupKickFailed`) exist in
  ngtcp2/LocalStrings.properties:46-51 with matching placeholder counts;
  StringManager bound to `Ngtcp2Endpoint.class` (same bundle), consistent
  with the quiche twin.
- **`errno()` read after failed downcalls** — the
  `errno_location().reinterpret(4)` pattern (Ngtcp2Bindings.java:3355-3357)
  is used identically after `poll`/`close`/`bind`/`getsockname` failures
  throughout the codebase; consistent, not class-specific.
- **Return mask unused by the caller** — the poll loop consumes only the
  sign of `await()`'s result; `EVENT_WAKE`/`EVENT_SOCK` are still built and
  returned per the documented contract. The quiche twin documents this
  explicitly (quiche/QuicWakeup.java:259-261); the ngtcp2 javadoc is merely
  less explicit, not inaccurate. Not reported.
- **No direct unit tests** — no test references `Ngtcp2Wakeup` (grep over
  `test/`); coverage is via the endpoint-level HTTP/3 suites (commit
  d87069f9f0 reports 672 passing tests on the ngtcp2 endpoint). Noted for
  context, not a defect of this class.
