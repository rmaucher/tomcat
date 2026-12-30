/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.quic.openssl;

import java.io.IOException;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.reflect.InvocationTargetException;
import java.net.InetAddress;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.res.StringManager;


/**
 * Operating-system abstraction for the OpenSSL QUIC endpoint.
 * <p>
 * All native socket, wake-up, address-family, error and ABI details are owned
 * by an implementation of this class. The endpoint and the other QUIC classes
 * use the semantic operations exposed here to keep native details encapsulated.
 * Adding a new operating-system implementation may also require updating the
 * endpoint's platform-specific binding-failure classification.
 * <p>
 * The OpenSSL QUIC endpoint is currently implemented only for Linux LP64 on
 * the architectures whose UAPI flag values match the asm-generic definitions
 * (amd64, aarch64, riscv64, ppc64le, ppc64; see the allowlist and its rationale
 * in {@link QuicLinuxPlatformSupport}). The selector returns a
 * {@link QuicPlatformUnavailable} implementation for every other OS,
 * architecture or ABI (including architectures that happen to share those
 * asm-generic values, such as s390x, which are excluded conservatively until
 * tested); the endpoint then reports why it is unavailable instead of binding
 * with a mismatched native ABI. An explicit operator override that is not recognized (or an override
 * class that cannot be loaded) also selects an unavailable implementation:
 * the selector fails closed instead of silently falling back to automatic
 * selection.
 * <p>
 * This class is package-private and is not a supported public API. The
 * production instance is selected once and cached in {@link #get()}; the
 * {@code platformClass} override exists for testing and diagnostics.
 */
abstract class QuicPlatformSupport {

    private static final Log log = LogFactory.getLog(QuicPlatformSupport.class);
    private static final StringManager sm =
            StringManager.getManager(QuicOpenSSLEndpoint.class);

    /*
     * Optional platform-selection properties, in priority order:
     *
     * org.apache.tomcat.util.net.quic.openssl.platform
     *      "linux" requires the Linux implementation; on a host where the Linux
     *      platform support is unavailable the selection fails closed (QUIC
     *      unavailable) instead of forcing it; "none" disables QUIC;
     *      "macos"/"bsd"/"windows" force the named unavailable placeholder;
     *      "auto" or blank falls through to the class property/automatic
     *      selection. Any other value fails closed (QUIC unavailable).
     *
     * org.apache.tomcat.util.net.quic.openssl.platformClass
     *      The fully-qualified name of a QuicPlatformSupport subclass to
     *      instantiate instead of automatic selection. Load or construction
     *      failures also fail closed.
     */
    private static final String PLATFORM_PROPERTY =
            "org.apache.tomcat.util.net.quic.openssl.platform";
    private static final String PLATFORM_CLASS_PROPERTY =
            "org.apache.tomcat.util.net.quic.openssl.platformClass";

    private static final QuicPlatformSupport INSTANCE = select();


    /**
     * Returns the selected platform implementation. Never returns null.
     *
     * @return The selected platform implementation
     */
    static QuicPlatformSupport get() {
        return INSTANCE;
    }


    private static QuicPlatformSupport select() {
        String override = System.getProperty(PLATFORM_PROPERTY);
        if (override != null) {
            String trimmed = override.trim();
            if (!trimmed.isEmpty() && !"auto".equalsIgnoreCase(trimmed)) {
                return selectExplicit(trimmed);
            }
        }

        String className = System.getProperty(PLATFORM_CLASS_PROPERTY);
        if (className != null) {
            String trimmed = className.trim();
            if (!trimmed.isEmpty()) {
                return selectClass(trimmed);
            }
        }

        return selectAuto();
    }


    private static QuicPlatformSupport selectExplicit(String value) {
        if ("none".equalsIgnoreCase(value)) {
            // Label the instance with the operator's disable request rather
            // than the host OS/arch: the cause is a deliberate disable, not an
            // unsupported platform.
            return new QuicPlatformUnavailable("disabled",
                    System.getProperty("os.arch", ""),
                    sm.getString("quicPlatform.disabled"));
        }
        if ("linux".equalsIgnoreCase(value)) {
            // The explicit override cannot override the operating system: the
            // Linux implementation owns Linux ABI layouts and libc symbols.
            // Fail closed on another OS instead of selecting an implementation
            // whose native calls could corrupt memory even if the symbol probe
            // happened to succeed.
            if (!isLinux()) {
                String osName = System.getProperty("os.name", "")
                        .toLowerCase(Locale.ENGLISH);
                return new QuicPlatformUnavailable(osName,
                        System.getProperty("os.arch", ""),
                        sm.getString("quicPlatform.overrideUnsupportedOs",
                                value, osName));
            }
            return selectLinux();
        }
        // macOS/BSD/Windows implementations are future work. Keep the names
        // recognized so tests and diagnostics can force the unavailable path.
        if ("macos".equalsIgnoreCase(value) || "bsd".equalsIgnoreCase(value) ||
                "windows".equalsIgnoreCase(value)) {
            return new QuicPlatformUnavailable(value.toLowerCase(Locale.ENGLISH),
                    System.getProperty("os.arch", ""),
                    sm.getString("quicPlatform.overrideNotImplemented",
                            value));
        }
        // An invalid explicit override is a configuration error. Falling back
        // to automatic selection could silently enable QUIC when the operator
        // intended to disable or test it, so fail closed instead.
        String reason = sm.getString("quicPlatform.overrideInvalid",
                value);
        log.warn(reason);
        return new QuicPlatformUnavailable(value,
                System.getProperty("os.arch", ""), reason);
    }


    private static QuicPlatformSupport selectAuto() {
        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ENGLISH);
        if (isLinux()) {
            return selectLinux();
        }
        return new QuicPlatformUnavailable(osName, System.getProperty("os.arch", ""),
                sm.getString("quicPlatform.unsupportedOs", osName));
    }


    private static boolean isLinux() {
        return System.getProperty("os.name", "")
                .toLowerCase(Locale.ENGLISH).startsWith("linux");
    }


    private static QuicPlatformSupport selectLinux() {
        try {
            return initialize(new QuicLinuxPlatformSupport());
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(unwrapForFatalCheck(t));
            return new QuicPlatformUnavailable("linux",
                    System.getProperty("os.arch", ""), describeFailure(t));
        }
    }


    private static QuicPlatformSupport selectClass(String className) {
        try {
            Class<?> clazz = Class.forName(className);
            if (!QuicPlatformSupport.class.isAssignableFrom(clazz)) {
                return new QuicPlatformUnavailable("", "", sm.getString(
                        "quicPlatform.overrideClassInvalid", className,
                        sm.getString("quicPlatform.overrideClassNotSubclass",
                                className)));
            }
            QuicPlatformSupport candidate = (QuicPlatformSupport)
                    clazz.getDeclaredConstructor().newInstance();
            return initialize(candidate);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(unwrapForFatalCheck(t));
            return new QuicPlatformUnavailable("", "", sm.getString(
                    "quicPlatform.overrideClassInvalid", className,
                    describeFailure(t)));
        }
    }


    private static QuicPlatformSupport initialize(QuicPlatformSupport candidate) {
        try {
            // The abi() contract promises a non-null value even for an
            // unavailable platform. Validate it unconditionally: a null value
            // from a custom platform class would otherwise surface later as an
            // NPE inside QuicBindings' static initialiser with a misleading
            // "is libssl loadable?" attribution.
            Abi candidateAbi = candidate.abi();
            if (candidateAbi == null) {
                throw new IllegalStateException(sm.getString(
                        "quicPlatform.abiNull", candidate.name()));
            }
            boolean available = candidate.isAvailable();
            if (available && !candidateAbi.isSupported()) {
                // Do not select an available implementation whose ABI cannot
                // be used. The catch below converts this to an unavailable
                // implementation with a useful diagnostic.
                throw new IllegalStateException(
                        "Unsupported ABI: " + candidateAbi.description());
            }
            if (available) {
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicPlatform.selected",
                            candidate.name(), candidateAbi.description()));
                }
                // Keep the validated ABI in a selected-platform view. Other
                // classes call abi() again while initialising their own static
                // state; delegating that call to a stateful custom implementation
                // could then validate one ABI and use a different one.
                return new ValidatedPlatformSupport(candidate, candidateAbi);
            }
            return new QuicPlatformUnavailable(candidate.id().name(),
                    System.getProperty("os.arch", ""),
                    candidate.unavailableReason());
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(unwrapForFatalCheck(t));
            // A custom class may return a null id(); never let that mask the
            // original failure with an NPE.
            String platformId;
            try {
                PlatformId id = candidate.id();
                platformId = id == null ? "unknown" : id.name();
            } catch (Throwable idFailure) {
                ExceptionUtils.handleThrowable(unwrapForFatalCheck(idFailure));
                platformId = "unknown";
            }
            return new QuicPlatformUnavailable(platformId,
                    System.getProperty("os.arch", ""), describeFailure(t));
        }
    }


    /**
     * Selected-platform view that pins the ABI validated during selection.
     * All other operations delegate to the selected implementation. In
     * particular, repeated abi() calls by the endpoint and binding classes do
     * not re-enter a custom implementation whose method may be stateful.
     */
    private static final class ValidatedPlatformSupport extends QuicPlatformSupport {

        private final QuicPlatformSupport delegate;
        private final Abi abi;

        ValidatedPlatformSupport(QuicPlatformSupport delegate, Abi abi) {
            this.delegate = delegate;
            this.abi = abi;
        }

        @Override
        PlatformId id() {
            return delegate.id();
        }

        @Override
        String name() {
            return delegate.name();
        }

        @Override
        boolean isAvailable() {
            return true;
        }

        @Override
        String unavailableReason() {
            return null;
        }

        @Override
        Abi abi() {
            return abi;
        }

        @Override
        BoundUdpSocket bindUdpSocket(InetAddress address, int port,
                UdpSocketOptions options) throws QuicPlatformException {
            return delegate.bindUdpSocket(address, port, options);
        }

        @Override
        void close(SocketHandle socket) {
            delegate.close(socket);
        }

        @Override
        int openSslFd(SocketHandle socket) throws QuicPlatformException {
            return delegate.openSslFd(socket);
        }

        @Override
        String describe(SocketHandle socket) {
            return delegate.describe(socket);
        }

        @Override
        boolean isIPv4Family(int nativeFamily) {
            return delegate.isIPv4Family(nativeFamily);
        }

        @Override
        boolean isIPv6Family(int nativeFamily) {
            return delegate.isIPv6Family(nativeFamily);
        }

        @Override
        int decodePeerPort(int rawPort) {
            return delegate.decodePeerPort(rawPort);
        }

        @Override
        Wakeup createWakeup(SocketHandle socket) throws QuicPlatformException {
            return delegate.createWakeup(socket);
        }
    }


    /**
     * Unwraps reflective wrappers before the fatal-VM-error check: a
     * {@code VirtualMachineError} thrown by a reflectively invoked constructor
     * arrives as {@link InvocationTargetException}, which
     * {@link ExceptionUtils#handleThrowable(Throwable)} does not recognize as
     * fatal.
     *
     * @param t The failure to unwrap
     * @return The unwrapped fatal cause when present, otherwise {@code t}
     */
    private static Throwable unwrapForFatalCheck(Throwable t) {
        Throwable cause = t;
        int depth = 0;
        while ((cause instanceof InvocationTargetException ||
                cause instanceof ExceptionInInitializerError) &&
                cause.getCause() != null && depth++ < 10) {
            cause = cause.getCause();
        }
        return cause;
    }


    /**
     * Renders a failure for operator-facing diagnostics, unwrapping the
     * reflective wrappers whose {@code toString()} omits the real cause
     * ({@code InvocationTargetException},
     * {@code ExceptionInInitializerError}). Without this a misconfigured
     * {@code platformClass} would report only
     * "java.lang.reflect.InvocationTargetException" and lose the constructor's
     * message.
     *
     * @param t The failure
     *
     * @return A description including the root cause
     */
    private static String describeFailure(Throwable t) {
        Throwable cause = t;
        // Bound the unwrap: a custom Throwable whose getCause() returns itself
        // (or a cycle) must not hang platform-selection diagnostics.
        int depth = 0;
        while ((cause instanceof InvocationTargetException ||
                cause instanceof ExceptionInInitializerError) &&
                cause.getCause() != null && depth++ < 10) {
            cause = cause.getCause();
        }
        if (cause == t) {
            return t.toString();
        }
        return t.getClass().getName() + " (cause: " + cause + ")";
    }


    /**
     * Returns the platform id.
     *
     * @return The platform id
     */
    abstract PlatformId id();


    /**
     * Returns a descriptive name for diagnostics.
     *
     * @return The platform name
     */
    abstract String name();


    /**
     * Returns whether this platform implementation can be used.
     *
     * @return {@code true} when the implementation is available
     */
    abstract boolean isAvailable();


    /**
     * Returns the reason the platform is unavailable, or {@code null} when it
     * is available.
     *
     * @return The unavailable reason
     */
    abstract String unavailableReason();


    /**
     * Returns the ABI description used by the OpenSSL binding layer.
     * Implementations that are unavailable still return a non-null placeholder
     * so that class initialisation can complete. The endpoint and binding paths
     * reject unsupported ABIs before native access. Implementations must return
     * a non-null immutable {@code Abi}. The selector validates the first value
     * and exposes that value through a selected-platform view, so repeated
     * calls by other classes cannot observe a different ABI from a stateful
     * custom implementation.
     *
     * @return The ABI description
     */
    abstract Abi abi();


    /**
     * Creates and binds a UDP socket.
     *
     * @param address The address to bind
     * @param port    The port to bind; zero requests an ephemeral port
     * @param options The socket options
     * @return The bound socket and its actual port
     * @throws QuicPlatformException If the socket cannot be created or bound
     */
    abstract BoundUdpSocket bindUdpSocket(InetAddress address, int port,
            UdpSocketOptions options) throws QuicPlatformException;


    /**
     * Closes a socket handle. Must be idempotent.
     *
     * @param socket The socket handle
     */
    abstract void close(SocketHandle socket);


    /**
     * Returns the native file descriptor used by {@code SSL_set_fd()}.
     *
     * @param socket The socket handle
     * @return The native descriptor as a Java int
     * @throws QuicPlatformException If the handle cannot be represented
     */
    abstract int openSslFd(SocketHandle socket) throws QuicPlatformException;


    /**
     * Returns a safe diagnostic description of a socket handle.
     *
     * @param socket The socket handle
     * @return The description
     */
    abstract String describe(SocketHandle socket);


    /**
     * Returns whether an OpenSSL address-family value is IPv4.
     *
     * @param nativeFamily The native family value
     * @return {@code true} for IPv4
     */
    abstract boolean isIPv4Family(int nativeFamily);


    /**
     * Returns whether an OpenSSL address-family value is IPv6.
     *
     * @param nativeFamily The native family value
     * @return {@code true} for IPv6
     */
    abstract boolean isIPv6Family(int nativeFamily);


    /**
     * Decodes the raw port returned by {@code BIO_ADDR_rawport()}.
     * <p>
     * Implementations receive the value exactly as
     * {@code QuicBindings.BIO_ADDR_rawport()} delivers it: the low 16 bits of
     * the C {@code unsigned short} result, masked into {@code 0..65535}
     * (network byte order in memory on little-endian hosts, host order on
     * big-endian hosts). The input is never sign-extended; implementations
     * must treat it as an unsigned 16-bit value.
     *
     * @param rawPort The raw port value, in {@code 0..65535}
     * @return The host-order port
     */
    abstract int decodePeerPort(int rawPort);


    /**
     * Creates the poll-loop wake-up object.
     *
     * @param socket The UDP socket handle
     * @return The wake-up object
     * @throws QuicPlatformException If the wake-up object cannot be created
     */
    abstract Wakeup createWakeup(SocketHandle socket) throws QuicPlatformException;


    /**
     * Platform identifiers.
     */
    enum PlatformId {
        LINUX,
        UNKNOWN
    }


    /**
     * Opaque native socket handle.
     */
    static final class SocketHandle {

        private final long value;
        private final boolean valid;
        private final AtomicBoolean closed = new AtomicBoolean();

        SocketHandle(long value) {
            this.value = value;
            this.valid = value >= 0;
        }

        long value() {
            return value;
        }

        boolean isValid() {
            return valid;
        }

        boolean markClosed() {
            return closed.compareAndSet(false, true);
        }
    }


    /**
     * Options applied while binding the UDP socket.
     *
     * @param receiveBufferSize The requested receive buffer size, or zero
     * @param sendBufferSize    The requested send buffer size, or zero
     * @param dualStack         Whether an IPv6 wildcard should accept IPv4
     */
    record UdpSocketOptions(int receiveBufferSize, int sendBufferSize,
            boolean dualStack) {

        UdpSocketOptions {
            if (receiveBufferSize < 0 || sendBufferSize < 0) {
                // Negative sizes would be skipped by the platform
                // implementation (which only applies positive sizes), hiding a
                // configuration error; reject them at construction instead.
                throw new IllegalArgumentException(
                        "socket buffer sizes must be >= 0");
            }
        }
    }


    /**
     * A bound UDP socket and the port actually assigned by the OS.
     *
     * @param socket    The socket handle
     * @param boundPort The assigned port
     */
    record BoundUdpSocket(SocketHandle socket, int boundPort) {
    }


    /**
     * A classified platform failure. The numeric native code is retained only
     * in the diagnostic message; programmatic classification is exposed only
     * through the boolean predicates. A {@code nativeCode} of 0 means no native
     * call was attempted (for example a platform-unavailable failure); the
     * rendered {@code (error=[0])} suffix is then not an errno.
     */
    static class QuicPlatformException extends IOException {

        private static final long serialVersionUID = 1L;

        private final boolean addressFamilyUnavailable;
        private final boolean addressNotAvailable;
        private final boolean permissionDenied;

        QuicPlatformException(String operation, int nativeCode,
                String nativeMessage, boolean addressFamilyUnavailable,
                boolean addressNotAvailable, boolean permissionDenied) {
            super(operation + " failed: " + nativeMessage +
                    " (error=[" + nativeCode + "])");
            this.addressFamilyUnavailable = addressFamilyUnavailable;
            this.addressNotAvailable = addressNotAvailable;
            this.permissionDenied = permissionDenied;
        }

        boolean isAddressFamilyUnavailable() {
            return addressFamilyUnavailable;
        }

        boolean isAddressNotAvailable() {
            return addressNotAvailable;
        }

        boolean isPermissionDenied() {
            return permissionDenied;
        }
    }


    /**
     * The ABI values and native layouts used by the QUIC socket, poll and
     * OpenSSL binding layers.
     *
     * @param sizeT                The C {@code size_t} layout
     * @param cLong                The C {@code long} layout
     * @param timeval              The {@code struct timeval} layout
     * @param tvSec                The {@code tv_sec} field layout
     * @param tvUsec               The {@code tv_usec} field layout
     * @param tvSecOffset          The {@code tv_sec} byte offset
     * @param tvUsecOffset         The {@code tv_usec} byte offset
     * @param sslPollItemStride    The {@code SSL_POLL_ITEM} array stride
     * @param descTypeOffset       The descriptor type byte offset
     * @param descValueOffset      The descriptor value byte offset
     * @param eventsOffset         The {@code events} byte offset
     * @param reventsOffset        The {@code revents} byte offset
     * @param supported            Whether this ABI can be used by the endpoint
     * @param description          A human-readable ABI description
     */
    record Abi(ValueLayout.OfLong sizeT, ValueLayout.OfLong cLong,
            MemoryLayout timeval, ValueLayout.OfLong tvSec,
            ValueLayout.OfLong tvUsec, long tvSecOffset, long tvUsecOffset,
            long sslPollItemStride,
            long descTypeOffset, long descValueOffset, long eventsOffset,
            long reventsOffset, boolean supported, String description) {

        boolean isSupported() {
            return supported;
        }

        void setSizeT(MemorySegment segment, long offset, long value) {
            segment.set(sizeT, offset, value);
        }

        long getSizeT(MemorySegment segment, long offset) {
            return segment.get(sizeT, offset);
        }

        void writeTimeval(MemorySegment segment, long seconds, long microseconds) {
            segment.set(tvSec, tvSecOffset, seconds);
            segment.set(tvUsec, tvUsecOffset, microseconds);
        }

        long readTimevalSeconds(MemorySegment segment) {
            return segment.get(tvSec, tvSecOffset);
        }

        long readTimevalMicroseconds(MemorySegment segment) {
            return segment.get(tvUsec, tvUsecOffset);
        }

        /**
         * Layout used when no platform implementation is available. The
         * hard-coded offsets are only meaningful on LP64; the ABI is marked
         * unsupported. Endpoint and binding paths reject unsupported ABIs
         * before native access. Callers using {@code QuicPoll} or
         * {@code QuicPollSet} directly must check {@link #isSupported()} before
         * using these layouts for native access. Shared instance so the static
         * ABI caches of the endpoint/bindings do not hold distinct placeholder
         * instances (matching the Linux implementation's shared constant).
         */
        private static final Abi PLACEHOLDER = createPlaceholder();

        static Abi placeholder() {
            return PLACEHOLDER;
        }

        private static Abi createPlaceholder() {
            MemoryLayout tv = MemoryLayout.structLayout(
                    ValueLayout.JAVA_LONG.withName("tv_sec"),
                    ValueLayout.JAVA_LONG.withName("tv_usec"));
            return new Abi(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, tv,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, 0, 8,
                    32, 0, 8, 16, 24,
                    false, "unavailable placeholder ABI");
        }
    }


    /**
     * The poll-loop's wake primitive.
     */
    interface Wakeup extends AutoCloseable {

        int EVENT_WAKE = 1;
        int EVENT_SOCK = 2;

        /**
         * Wakes the poll loop. Thread-safe: called by any thread that queues
         * work. Must be a no-op after {@link #close()} and must not touch a
         * released file descriptor (implementations double-check their own
         * closed flag under the monitor {@link #close()} holds).
         */
        void kick();

        /**
         * Waits for the UDP socket, a {@link #kick()} or the timeout.
         *
         * @param timeoutMs Maximum wait in milliseconds ({@code 0} returns
         *                  immediately, negative waits without a deadline)
         * @return A bitmask of {@link #EVENT_WAKE}/{@link #EVENT_SOCK};
         *         {@code 0} on timeout, negative on poll failure
         */
        int await(long timeoutMs);

        /**
         * Drains the wake counter. Called by the poll loop at the top of
         * every iteration before the mailbox drain so a kick queued while the
         * drain runs still leaves the wake set for the next wait.
         */
        void consume();

        /**
         * Releases the wake primitive and its native scratch memory. Must be
         * called once the poll loop has stopped; idempotence is recommended
         * but the contract only requires the caller not to use the object
         * afterwards.
         */
        @Override
        void close();
    }


}
