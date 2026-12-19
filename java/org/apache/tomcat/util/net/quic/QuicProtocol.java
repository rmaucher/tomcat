/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net.quic;

/**
 * The view the QUIC endpoint has of the application protocol it carries
 * (HTTP/3 in practice).
 * <p>
 * The QUIC transport must not depend on the protocol package it serves. The
 * protocol implements this interface and the endpoint consumes it through
 * here, so the dependency direction stays protocol-to-QUIC (e.g.
 * {@code org.apache.coyote.http3} depends on the interfaces in this
 * package, not the other way around).
 */
public interface QuicProtocol {

    /**
     * Returns the idle timeout to request for accepted connections
     * (RFC 9000 Section 10.1).
     * <p>
     * {@code 0} or less delegates to the transport's default; implementations
     * may define their own default. For the bundled transports, OpenSSL and
     * ngtcp2 default to 30,000 ms, while quiche leaves its default of no idle
     * timeout in place.
     *
     * @return The idle timeout in milliseconds; {@code 0} or less delegates to
     *         the transport default
     */
    long getIdleTimeoutMs();


    /**
     * Returns the maximum number of concurrent application protocol streams
     * (for HTTP/3: concurrent client-initiated request streams) the endpoint
     * should allow per connection, as configured by the administrator.
     * <p>
     * Note: the QUIC transport advertises its own concurrency limit to the
     * peer in the {@code initial_max_streams_bidi} transport parameter. With
     * the OpenSSL QUIC implementation (OpenSSL 4.x) that parameter is
     * fixed and cannot be configured via the public API, so the endpoint
     * cannot advertise a value below the transport default. The endpoint
     * therefore enforces the smaller of the configured value and the limit the
     * peer observes (the transport limit when the configured value exceeds it)
     * and warns when the configured value differs from the advertised transport
     * limit. With the quiche
     * implementation ({@code org.apache.tomcat.util.net.quic.quiche}) the
     * parameter is configurable, so the configured value is what the peer
     * observes; quiche's own default is zero, which allows no bidirectional
     * streams at all, so on that transport the "transport default" resolves
     * to the smallest HTTP/3-usable value (one stream). With the ngtcp2
     * implementation the parameter is likewise configurable (through the
     * accept-time custom callback) and ngtcp2's own default is zero
     * bidirectional streams, so the same one-stream floor applies as with
     * quiche. With ngtcp2, runtime configuration changes apply only to
     * connections accepted after the change (existing connections retain the
     * limit captured when they were accepted). For new connections the
     * advertised limit is the maximum of the bind-time value and the current
     * configuration, so a runtime decrease is enforced by the endpoint on new
     * connections (streams past the limit are rejected with its stream-reject
     * error) but is not re-advertised to the peer.
     *
     * @return The configured maximum number of concurrent streams.
     *         Implementations may interpret {@code 0} or less as "use the
     *         transport default"; the HTTP/3 connector instead requires and
     *         enforces a positive value.
     */
    long getMaxConcurrentStreams();


    /**
     * Returns the maximum number of sent packets the transport may track for
     * loss detection before it closes the connection. This is an optional,
     * transport-specific limit: implementations that do not support it return
     * {@code -1} and ignore the setting.
     * <p>
     * Currently only the quiche endpoint consumes this value. A value of
     * {@code -1} leaves the transport default in place (for quiche, 22,000
     * packets); {@code 0} disables the limit; a positive value sets the
     * limit. It should be larger than the expected maximum congestion window,
     * in packets, otherwise connections that make progress can be closed.
     *
     * @return The configured limit, {@code 0} to disable it, or {@code -1} to
     *         use the transport default
     */
    default long getMaxOutstandingSentPackets() {
        return -1;
    }


    /**
     * Creates the connection manager that tracks the application protocol
     * state of a new QUIC connection. Called by the endpoint once per
     * accepted connection.
     *
     * @return A new connection manager instance for the protocol
     */
    QuicConnectionManager createQuicConnectionManager();


    /**
     * Returns the ALPN protocol identifiers this endpoint negotiates. The
     * first entry is the canonical identifier; later entries are additional
     * identifiers the application protocol can actually serve (for HTTP/3:
     * just the registered {@code "h3"} identifier — the draft alias
     * {@code "h3-29"} is not served by RFC 9114 implementations and must not
     * be advertised unless the draft wire format is supported).
     * <p>
     * ALPN identifiers are wire byte strings (RFC 7301 Section 3.1).
     * Implementations must return a non-null array with non-null entries; each
     * identifier must be non-empty (1 to 255 bytes), ASCII-only, one byte per
     * character. quiche rejects a non-conforming identifier when the native
     * configuration is built, so the connector fails to start. OpenSSL (and
     * ngtcp2, which shares the OpenSSL certificate manager) validates per
     * handshake in the ALPN select callback: a non-conforming identifier is
     * skipped with a warning and the handshake is rejected only if no
     * remaining identifier matches. Return only contract-conforming
     * identifiers.
     * <p>
     * This method may be called on the per-connection/stream hot path (the
     * endpoint's ALPN gate runs on every poll event and every handshake), so
     * implementations should return a shared array that callers must treat as
     * immutable rather than allocating a fresh one per call. Callers must not
     * modify the returned array; it is owned by the implementor.
     *
     * @return The accepted ALPN protocol identifiers, in preference order
     */
    String[] getAlpnIdentifiers();


    /**
     * Returns whether the given ALPN-negotiated protocol identifier (the
     * result of the TLS ALPN negotiation, RFC 9001 Section 8.1) is one the
     * application protocol can serve. A connection that negotiated no
     * protocol, or one the application protocol does not serve, must not
     * have protocol data dispatched to the connection; the transport tears
     * the connection down instead.
     *
     * @param negotiated The negotiated protocol name; may be {@code null}
     *                   when no protocol was negotiated
     *
     * @return {@code true} if the name is a supported
     *         {@link #getAlpnIdentifiers() identifier}
     */
    default boolean isServedIdentifier(String negotiated) {
        if (negotiated == null) {
            return false;
        }
        // Defensive: a future implementor must not be able to turn a missing
        // or partially initialised identifier list into an NPE on the accept
        // path.
        String[] identifiers = getAlpnIdentifiers();
        if (identifiers == null) {
            return false;
        }
        for (String identifier : identifiers) {
            if (identifier != null && identifier.equals(negotiated)) {
                return true;
            }
        }
        return false;
    }


    /**
     * Returns the application protocol error code the endpoint uses when it
     * resets a stream on its own (for HTTP/3:
     * {@code H3_INTERNAL_ERROR}, RFC 9114 Section 8.1).
     *
     * @return The default stream error code for the application protocol
     */
    long getDefaultStreamErrorCode();


    /**
     * Returns the application protocol error code the transport carries in
     * the {@code CONNECTION_CLOSE} (RFC 9000 Section 19.19) when it fails an
     * established connection on its own initiative (for HTTP/3:
     * {@code H3_EXCESSIVE_LOAD}, RFC 9114 Section 8.1). Transports that can
     * only send a transport-level {@code CONNECTION_CLOSE} before handshake
     * establishment (quiche and ngtcp2) instead signal
     * {@code CONNECTION_REFUSED} when rejecting a pending connection at
     * connection capacity, so the application code is not carried on that
     * path.
     *
     * @return The connection rejection error code for the application
     *         protocol
     */
    long getConnectionRejectErrorCode();


    /**
     * Returns the application protocol error code the transport carries in
     * the {@code RESET_STREAM} frame (RFC 9000 Section 19.4) when it refuses
     * a new client-initiated stream on its own initiative, most commonly
     * because the server is at its concurrent-stream limit (for HTTP/3:
     * {@code H3_REQUEST_REJECTED}, RFC 9114 Section 8.1 - the request was
     * rejected before processing began, the retryable analogue of HTTP/2's
     * REFUSED_STREAM).
     *
     * @return The stream rejection error code for the application protocol
     */
    long getStreamRejectErrorCode();


    /**
     * Returns the application protocol error code the transport carries in
     * the {@code CONNECTION_CLOSE} (RFC 9000 Section 19.19) it sends to live
     * connections when the endpoint shuts down normally, so the peer learns
     * about the shutdown immediately instead of waiting for the QUIC idle
     * timeout (for HTTP/3: {@code H3_NO_ERROR}, RFC 9114 Sections 5.2 and 8,
     * typically preceded by a GOAWAY frame).
     *
     * @return The graceful shutdown error code for the application protocol,
     *         which is always carried in the {@code CONNECTION_CLOSE}
     *         application error code field. {@code 0} is an ordinary
     *         application error code, not a request to omit the code or frame;
     *         a protocol wanting a neutral shutdown code should return its
     *         defined no-error code (for HTTP/3, {@code H3_NO_ERROR})
     */
    default long getGracefulShutdownErrorCode() {
        return 0;
    }
}