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

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;

import org.apache.tomcat.util.net.AbstractEndpoint;

/**
 * A QUIC endpoint: an endpoint that binds to a datagram socket and serves
 * QUIC connections for a single application protocol.
 * <p>
 * The QUIC transport must not depend on the application protocol package it
 * serves. The application protocol (HTTP/3 in practice) creates an endpoint
 * implementation and registers itself as the {@link QuicProtocol} of the
 * endpoint; the endpoint then consumes the protocol only through that
 * interface, keeping the dependency direction protocol-to-QUIC.
 * <p>
 * Concrete implementations provide the transport binding (the OpenSSL QUIC
 * implementation in {@code org.apache.tomcat.util.net.quic.openssl}, the
 * Cloudflare quiche implementation in
 * {@code org.apache.tomcat.util.net.quic.quiche} and the ngtcp2
 * implementation in {@code org.apache.tomcat.util.net.quic.ngtcp2}) while
 * everything the application protocol layer needs is defined by this class
 * and the QUIC interfaces of this package.
 *
 * @param <U> Unused placeholder for the underlying-socket type parameter of
 *            AbstractEndpoint. QUIC has no per-connection accept loop, so
 *            every transport instantiates this as {@code Long} and leaves
 *            {@code serverSocketAccept()} and {@code setSocketOptions(U)}/
 *            {@code destroySocket(U)} as throwing/no-op stubs.
 *            {@code doCloseServerSocket()} must never close the multiplexed
 *            listener socket: every transport leaves that socket open. When
 *            graceful shutdown reaches {@code doCloseServerSocket()} (the
 *            {@code bindOnInit=false} path), each transport sets the
 *            endpoint's {@code paused} flag. With the default
 *            {@code bindOnInit=true}, the endpoint is paused later through
 *            {@code connector.pause()}. The base
 *            {@code getHandler().pause()} notification is aimed at
 *            HTTP/2-style protocol handlers and is not the QUIC gate;
 *            {@code Http3Processor.service()} and the endpoint demux paths
 *            then refuse new connections and streams while existing
 *            connections drain.
 */
public abstract class QuicEndpoint<U> extends AbstractEndpoint<QuicStream, U> {

    /**
     * The view the application protocol exposes to this endpoint. Configured
     * by the protocol during initialization; the implementations support a
     * late configuration, either by rebuilding their native configuration
     * from {@link #protocolConfigurationChanged()} (quiche) or by re-reading
     * the protocol on every handshake/accept (OpenSSL, ngtcp2), so it is not
     * required before the endpoint is started.
     */
    private volatile QuicProtocol quicProtocol;


    /**
     * Creates a new QUIC endpoint.
     */
    public QuicEndpoint() {
        super();
    }


    /**
     * Sets the application protocol this endpoint serves. Called by the
     * protocol (e.g. AbstractHttp3Protocol) during initialization.
     *
     * @param protocol The protocol instance that owns this endpoint
     */
    public void setQuicProtocol(QuicProtocol protocol) {
        this.quicProtocol = protocol;
        // Transports that bake protocol parameters into a native configuration
        // generation (quiche) must rebuild it; before bind the quiche hook is
        // a no-op and bind builds from the new protocol, while the OpenSSL and
        // ngtcp2 transports read the protocol live and keep the default no-op.
        protocolConfigurationChanged();
    }


    /**
     * Returns the effective maximum per-stream client-unidirectional retention
     * and re-assembly window in bytes. The application protocol layer uses
     * this value as the bound for partially re-assembled QPACK instructions
     * and frames, so it must include any transport allocation floor rather
     * than only the configured property. Transports that start with a smaller
     * initial buffer may grow it up to this window; the value is snapshotted
     * for HTTP/3 connection settings and lowering it at runtime is fail-closed
     * for established connections.
     *
     * @return The effective read buffer size in bytes
     */
    public abstract int getReadBufferSize();


    /**
     * Returns the application protocol this endpoint serves.
     *
     * @return The configured protocol, or {@code null} if none is configured
     *         yet
     */
    public QuicProtocol getQuicProtocol() {
        return quicProtocol;
    }


    /**
     * Called by the application protocol when a transport parameter exposed
     * by {@link QuicProtocol} changes at runtime. It is also invoked by
     * {@link #setQuicProtocol(QuicProtocol)} during protocol registration,
     * potentially while the protocol object is still under construction.
     * Transports that bake such parameters into a native configuration
     * generation (per connection, or a shared per-endpoint config as quiche
     * does) can rebuild it here (new connections use the new generation;
     * existing connections keep the configuration they were created with).
     * Implementations that apply parameters dynamically may keep the default
     * no-op.
     * <p>
     * Implementations that rebuild native state must be safe to call from a
     * management thread concurrently with connection accepts and with
     * {@code bind()}/{@code unbind()}; they must not free or replace a native
     * object the poll thread may be using. The call may arrive before the
     * endpoint is bound, including during protocol construction, so overrides
     * must tolerate a not-yet-fully-initialized protocol and an unbound
     * endpoint.
     */
    public void protocolConfigurationChanged() {
        // NO-OP by default
    }


    /**
     * Converts an IPv4-mapped IPv6 address ({@code ::ffff/96}, RFC 4291
     * Section 2.5.5.2) to the plain IPv4 address it
     * carries. The native QUIC transports deliver IPv4 datagrams on a
     * dual-stack socket with v4-mapped sockaddr values; java.net-backed display
     * paths (getRemoteAddr()/getLocalAddr(), access logs, valves) expect the
     * dotted-IPv4 form java.net itself would report, so they convert the
     * native value through this helper. Java's
     * {@link InetAddress#getByAddress(byte[])} usually unmaps v4-mapped
     * addresses on the common scope-0 path, but scoped address parsing and
     * future callers can hand this helper an {@link Inet6Address} directly, so
     * the conversion is retained as a display-path normaliser. Native sockaddr
     * consumers must keep
     * the original value: the family has to match the bound socket for
     * sendmsg/recvmsg purposes.
     *
     * @param a The address to unmap, may be {@code null}
     *
     * @return the IPv4 address a v4-mapped IPv6 address carries, otherwise
     *         {@code a} unchanged
     */
    public static InetSocketAddress unmapIpv4Mapped(InetSocketAddress a) {
        if (a == null) {
            return null;
        }
        InetAddress addr = a.getAddress();
        if (!(addr instanceof Inet6Address)) {
            return a;
        }
        byte[] b = addr.getAddress();
        if (b.length != 16) {
            return a;
        }
        // v4-mapped: ten leading zero bytes, then 0xffff, then the address.
        // (:: itself and ::1 fail the 0xffff test and stay untouched.)
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) {
                return a;
            }
        }
        if ((b[10] & 0xFF) != 0xFF || (b[11] & 0xFF) != 0xFF) {
            return a;
        }
        try {
            return new InetSocketAddress(
                    InetAddress.getByAddress(new byte[] { b[12], b[13], b[14], b[15] }),
                    a.getPort());
        } catch (UnknownHostException e) {
            // A four-byte address is always valid for InetAddress.getByAddress().
            return a;
        }
    }
}