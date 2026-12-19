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

import java.net.InetAddress;
import java.nio.ByteOrder;


/**
 * Fail-closed platform implementation used when no platform implementation is
 * available. The endpoint never binds with this instance; the reason is
 * reported to the operator instead.
 */
final class QuicPlatformUnavailable extends QuicPlatformSupport {

    /**
     * A diagnostic label for the unavailable platform: an OS/platform name, a
     * selector request or status literal ({@code "disabled"},
     * {@code "linux"}, {@code "unknown"}), a {@code PlatformId} name, or an
     * empty string when the {@code platformClass} override could not be
     * loaded, instantiated, or validated as a {@code QuicPlatformSupport}
     * subclass (diagnostics only).
     */
    private final String platformLabel;
    private final String arch;
    private final String reason;

    QuicPlatformUnavailable(String platformLabel, String arch, String reason) {
        // The selector always passes non-null label/arch values (OS name,
        // override text, literal or enum name); only reason is optional. A
        // hypothetical null label/arch would render as "null" in name()
        // without throwing, so no guard is needed here.
        this.platformLabel = platformLabel;
        this.arch = arch;
        // A custom platform class may report itself unavailable without a
        // reason. Do not turn that into a bare "NullPointerException: reason"
        // in the operator-facing diagnostic; substitute a clear message.
        this.reason = reason == null ?
                "no reason supplied by the unavailable platform" : reason;
    }

    @Override
    PlatformId id() {
        return PlatformId.UNKNOWN;
    }

    @Override
    String name() {
        return "unavailable:" + platformLabel + "/" + arch;
    }

    @Override
    boolean isAvailable() {
        return false;
    }

    @Override
    String unavailableReason() {
        return reason;
    }

    @Override
    Abi abi() {
        return Abi.placeholder();
    }

    @Override
    BoundUdpSocket bindUdpSocket(InetAddress address, int port,
            UdpSocketOptions options) throws QuicPlatformException {
        throw new QuicPlatformException("bindUdpSocket", 0, reason, false,
                false, false);
    }

    @Override
    void close(SocketHandle socket) {
        // No native state exists.
    }

    @Override
    int openSslFd(SocketHandle socket) throws QuicPlatformException {
        throw new QuicPlatformException("openSslFd", 0, reason, false,
                false, false);
    }

    @Override
    String describe(SocketHandle socket) {
        // Inert fallback: bindUdpSocket() always throws before a socket can
        // exist, so these non-throwing stubs are unreachable.
        return "unavailable";
    }

    @Override
    boolean isIPv4Family(int nativeFamily) {
        return false;
    }

    @Override
    boolean isIPv6Family(int nativeFamily) {
        return false;
    }

    @Override
    int decodePeerPort(int rawPort) {
        // Match the Linux implementation's network-to-host byte-order decode;
        // the placeholder has no native state but the contract is still valid.
        return ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN ?
                ((rawPort & 0xFF) << 8) | (rawPort >>> 8) : rawPort;
    }

    @Override
    Wakeup createWakeup(SocketHandle socket) throws QuicPlatformException {
        throw new QuicPlatformException("createWakeup", 0, reason, false,
                false, false);
    }
}
