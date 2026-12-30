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
package org.apache.coyote.http3;

import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.res.StringManager;


/**
 * HTTP/3 SETTINGS frame handling per RFC 9114 Section 7.2.4.
 */
final class Http3Settings {

    private static final Log log = LogFactory.getLog(Http3Settings.class);
    private static final StringManager sm = StringManager.getManager(Http3Settings.class);

    /**
     * SETTINGS identifiers reserved by RFC 9114 Table 3 (0x00 and the
     * HTTP/2-derived identifiers with no HTTP/3 counterpart). Section
     * 7.2.4.1 makes receipt of the HTTP/2-derived identifiers (0x02-0x05) a
     * connection error of type H3_SETTINGS_ERROR; identifier 0x00 is
     * reserved by the table without an explicit receipt rule, and this
     * implementation rejects it conservatively with the same error.
     */
    private static final long[] RESERVED_SETTING_IDENTIFIERS = {0x00L, 0x02L, 0x03L, 0x04L, 0x05L};

    /**
     * Maximum number of setting identifiers accepted in one SETTINGS frame.
     * Unknown settings must be ignored (RFC 9114 Section 7.2.4), so they do
     * not need to be retained; this bound prevents a SETTINGS payload from
     * creating unbounded map entries before the unknown entries are
     * discarded.
     */
    static final int MAX_SETTINGS = 4096;

    private final long maxFieldSectionSize;


    Http3Settings(ByteBuffer payload) throws Http3Exception {
        Map<Long, Long> settings = new HashMap<>();
        int settingCount = 0;
        while (payload.hasRemaining()) {
            long identifier;
            long value;
            // The frame is known to be complete (the caller only parses
            // fully received frames), so a truncated varint (-1) is
            // malformed; decodeQuicInteger has no failure mode beyond that.
            identifier = Qpack.decodeQuicInteger(payload);
            value = Qpack.decodeQuicInteger(payload);
            if (identifier == -1 || value == -1) {
                throw error(Http3Error.H3_FRAME_ERROR, "http3Settings.incomplete");
            }
            settingCount++;
            // Per RFC 9114 Section 7.2.4.1, setting identifiers that were
            // defined in HTTP/2 where there is no corresponding HTTP/3
            // setting are reserved; their receipt MUST be treated as a
            // connection error of type H3_SETTINGS_ERROR. Checked before the
            // count limit so the mandated error wins even when the reserved
            // identifier is the one that exceeds MAX_SETTINGS. Checked before
            // the duplicate check too, so a repeated reserved identifier is
            // reported with the required reserved-identifier diagnostic.
            if (isReservedSettingIdentifier(identifier)) {
                throw error(Http3Error.H3_SETTINGS_ERROR, "http3Settings.reservedIdentifier",
                        Long.valueOf(identifier));
            }
            if (settingCount > MAX_SETTINGS) {
                // Resource limit: unknown settings are ignored anyway, so a
                // frame with an excessive number of identifiers is rejected
                // instead of being retained in the map.
                throw error(Http3Error.H3_EXCESSIVE_LOAD, "http3Settings.tooMany",
                        Integer.valueOf(MAX_SETTINGS));
            }
            // Per RFC 9114 Section 7.2.4: a receiver MAY treat a duplicate
            // setting identifier as a connection error of type H3_SETTINGS_ERROR
            if (settings.containsKey(identifier)) {
                throw error(Http3Error.H3_SETTINGS_ERROR, "http3Settings.duplicateIdentifier",
                        Long.valueOf(identifier));
            }
            // RFC 9220 Section 3 inherits RFC 8441 Section 3: the value of
            // SETTINGS_ENABLE_CONNECT_PROTOCOL MUST be 0 or 1. The RFCs do not
            // mandate a receiver error for other values; Tomcat rejects them
            // as H3_SETTINGS_ERROR as a conservative implementation choice.
            if (identifier == Constants.H3_SETTINGS_ENABLE_CONNECT_PROTOCOL &&
                    value > 1) {
                throw error(Http3Error.H3_SETTINGS_ERROR,
                        "http3Settings.invalidValue",
                        Long.valueOf(identifier), Long.valueOf(value));
            }
            settings.put(identifier, value);
            if (log.isTraceEnabled()) {
                log.trace(sm.getString("http3Settings.debug", Long.valueOf(identifier), Long.valueOf(value)));
            }
        }

        // Only SETTINGS_MAX_FIELD_SECTION_SIZE is consumed (the response
        // field section limit in Http3Processor). RFC 9204 Section 5
        // defaults the QPACK settings to 0 and this implementation's QPACK
        // encoder never inserts into the dynamic table, so the peer's
        // QPACK_MAX_TABLE_CAPACITY and QPACK_BLOCKED_STREAMS values, the
        // peer's ENABLE_CONNECT_PROTOCOL, and the unregistered 0x22
        // identifier (which has no defined semantics anywhere), are
        // deliberately not retained.
        Long maxFieldSection = settings.remove(Constants.H3_SETTINGS_MAX_FIELD_SECTION_SIZE);
        // -1 distinguishes "setting absent" (RFC 9114 Section 7.2.4.1 default
        // of unlimited) from an explicit value of 0 (a zero-byte limit).
        maxFieldSectionSize = maxFieldSection != null ?
                maxFieldSection.longValue() : -1;
    }


    /*
     * Returns whether the identifier is reserved by RFC 9114 Table 3
     * (HTTP/2-derived 0x02-0x05, whose receipt Section 7.2.4.1 requires to be
     * H3_SETTINGS_ERROR, plus 0x00, which this implementation rejects
     * conservatively with the same error). Genuinely unknown identifiers are
     * not reserved and MUST be ignored (RFC 9114 Section 7.2.4).
     */
    private static boolean isReservedSettingIdentifier(long identifier) {
        for (long reserved : RESERVED_SETTING_IDENTIFIERS) {
            if (identifier == reserved) {
                return true;
            }
        }
        return false;
    }


    /*
     * Resolves the message for key from the string bundle and wraps it in the
     * connection error the SETTINGS violation requires (RFC 9114
     * Section 7.2.4) - the Http3Settings analogue of
     * Http3Processor.messageError(), so the bundle lookup and the exception
     * assembly live in one place.
     */
    private static Http3Exception error(Http3Error error, String key, Object... args) {
        return new Http3Exception(sm.getString(key, args), error);
    }


    /**
     * The peer's SETTINGS_MAX_FIELD_SECTION_SIZE value (RFC 9114
     * Section 4.2.2). A negative value means the peer did not declare a
     * limit (the RFC default is unlimited); zero is an explicit zero-byte
     * limit and must not be treated as absent.
     */
    long getMaxFieldSectionSize() {
        return maxFieldSectionSize;
    }


    /**
     * Encodes server SETTINGS into a buffer.
     * <p>
     * The settings this server can advertise:
     * <ul>
     * <li>QPACK_MAX_TABLE_CAPACITY (0x01, RFC 9204 Section 5)</li>
     * <li>QPACK_BLOCKED_STREAMS (0x07, RFC 9204 Section 5)</li>
     * <li>MAX_FIELD_SECTION_SIZE (0x06, RFC 9114 Section 7.2.4.1)</li>
     * <li>ENABLE_CONNECT_PROTOCOL (0x08, RFC 9220 Section 5)</li>
     * <li>0x22, an unregistered, non-interoperable local extension identifier
     * (named H2_COMPATIBLE_IDENTITY here; no specification defines it or its
     * semantics)</li>
     * <li>reserved experimental identifier (0x21, RFC 9114 Section 7.2.4.1;
     * always sent)</li>
     * </ul>
     *
     * @param buffer The buffer to write to
     * @param qpackMaxTableCapacity QPACK max table capacity
     * @param qpackBlockedStreams Maximum number of streams the local QPACK
     *        decoder may block; advertised only when positive (omitted for 0
     *        and negative values; the RFC 9204 Section 5 default is 0)
     * @param maxFieldSectionSize The maximum field section size to advertise;
     *        the value is clamped to [0, Integer.MAX_VALUE] for QUIC-varint
     *        safety so that zero and negative values advertise the zero-byte
     *        limit the decoder actually enforces. The additional
     *        Constants.MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT clamp is applied
     *        by Http3ConnectionManager when it snapshots the setting and by
     *        AbstractHttp3Protocol.getMaxFieldSectionSizeInt() on the
     *        decoder side (RFC 9114 Section 7.2.4.1 and Section 11.2.2
     *        Table 3 define the absent setting as unlimited)
     * @param enableConnectProtocol Whether to enable extended CONNECT (RFC 9220)
     * @param h2CompatibleIdentity Whether to advertise the unregistered
     *        local extension identifier 0x22 (no specification defines it or
     *        its semantics; peers MUST ignore unknown setting identifiers)
     */
    public static void encode(ByteBuffer buffer, long qpackMaxTableCapacity,
            int qpackBlockedStreams, long maxFieldSectionSize,
            boolean enableConnectProtocol, boolean h2CompatibleIdentity) {
        // SETTINGS frame payload: identifier (QUIC varint) + value (QUIC varint), repeated
        Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY);
        // Clamp the configured capacity with the shared bound the decoder
        // construction also applies (Constants.clampToNonNegativeInt): a
        // negative value would otherwise be written as its low byte, whose
        // two-bit length prefix can announce a multi-byte varint (swallowing
        // following SETTINGS bytes) or decode as a different value, depending
        // on the byte.
        Qpack.encodeQuicInteger(buffer,
                Constants.clampToNonNegativeInt(qpackMaxTableCapacity));
        // QPACK_BLOCKED_STREAMS (0x07, RFC 9204 Section 5) states how many
        // streams this endpoint's decoder is willing to block waiting for the
        // peer's encoder-stream inserts (RFC 9204 Sections 2.1.2 and 2.2.1).
        // It is sent only when the decoder accepts blocked streams: by
        // default qpackBlockedStreams is 0, Http3Processor.decodeFieldSection()
        // never waits for inserts and fails the connection instead, so no
        // stream can be blocked and the RFC 9204 Section 5 default of 0
        // applies.
        if (qpackBlockedStreams > 0) {
            Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS_QPACK_BLOCKED_STREAMS);
            Qpack.encodeQuicInteger(buffer, qpackBlockedStreams);
        }
        // SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 Section 4.2.2) must
        // advertise the same limit the local decoder enforces. Values are
        // clamped here to [0, Integer.MAX_VALUE] for QUIC-varint safety;
        // Http3ConnectionManager applies the additional
        // Constants.MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT clamp when it
        // snapshots the setting, and AbstractHttp3Protocol
        // getMaxFieldSectionSizeInt() applies the same frame-limit clamp on
        // the decoder side. This includes an explicit zero: the RFC default
        // when the setting is absent is unlimited, so omitting the setting
        // while the local decoder enforces a zero-byte limit would make the
        // peer send field sections the server is guaranteed to reject. The
        // clamp also handles a value of 2^62 or more, which does not fit a
        // QUIC varint (RFC 9000 Section 16 caps it at 62 payload bits);
        // writing it raw would merge its top bit with the 2-bit prefix and
        // silently advertise a smaller limit.
        Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS_MAX_FIELD_SECTION_SIZE);
        Qpack.encodeQuicInteger(buffer,
                Constants.clampToNonNegativeInt(maxFieldSectionSize));
        if (enableConnectProtocol) {
            Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS_ENABLE_CONNECT_PROTOCOL);
            Qpack.encodeQuicInteger(buffer, 1);
        }
        if (h2CompatibleIdentity) {
            Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS_H2_COMPATIBLE_IDENTITY);
            Qpack.encodeQuicInteger(buffer, 1);
        }
        // RFC 9114 Section 7.2.4.1: endpoints SHOULD include at least one
        // setting from the reserved experimental identifier family
        // (0x1f * N + 0x21) in their SETTINGS frame, to exercise the peer's
        // obligation to ignore unknown identifiers (RFC 9114 Section 7.2.4).
        // Such settings have no defined meaning: the value is arbitrary.
        Qpack.encodeQuicInteger(buffer, Constants.H3_SETTINGS_EXPERIMENTAL);
        Qpack.encodeQuicInteger(buffer, 0);
    }
}
