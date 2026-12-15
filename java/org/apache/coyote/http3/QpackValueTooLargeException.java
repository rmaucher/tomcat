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

import java.io.Serial;


/**
 * Signals that a value decoded from QPACK was larger than this
 * implementation is able to decode (RFC 9204 Section 7.4).
 * <p>
 * The limit covered here is an implementation limit on literal values and
 * locally int-typed lengths (field-name/value string lengths, dynamic table
 * capacities and encoder instruction indexes), plus the Delta Base of a
 * field-section prefix, which is decoded as a long iRP rather than an
 * int-typed length (still bounded by the 62-bit iRP domain of RFC 9204
 * Section 4.1.1). The
 * stream-scoped error below does not apply to invalid field-section table
 * indexes or an impossible Encoded Insert Count. Those are invalid
 * references or values that a conformant encoder could not produce, and
 * RFC 9204 Sections 2.2.3, 3.1 and 4.5.1.1 require a connection error of
 * type {@code QPACK_DECOMPRESSION_FAILED} instead. The decoder distinguishes
 * the two cases before this exception is raised for a request field section.
 * <p>
 * A redundant (overlong) encoding of a value is an encoded-length limit
 * rather than a value limit; {@link QpackIntegerEncodingLimitException}, a
 * subclass of this exception, distinguishes that case so it is scoped as a
 * stream error even when the represented value is a valid table index or
 * Encoded Insert Count.
 * <p>
 * RFC 9204 Section 7.4 scopes the failure by stream: met on a request
 * stream it MUST be treated as a <em>stream</em> error of type
 * {@code QPACK_DECOMPRESSION_FAILED} (only the affected stream is reset,
 * the connection and its other streams survive); met on the QPACK encoder
 * or decoder stream it is a connection error of the appropriate type.
 * Since the same decode primitives back both contexts, the distinction is
 * made by the consumer: {@code Http3Processor} resets the request stream,
 * while the {@code Http3ConnectionManager} QPACK stream handlers keep
 * treating it as a connection error via the {@link QpackException} catch.
 * </p>
 * <p>
 * Failing only the stream is safe for the shared {@link QpackDecoder}:
 * an oversize value is rejected before it can mutate any decoder state.
 * </p>
 */
public class QpackValueTooLargeException extends QpackException {

    @Serial
    private static final long serialVersionUID = 1L;

    /**
     * The decoded value at the point of rejection, or -1 when the throw site
     * did not supply it. For a value-domain iRP overflow (Qpack.decodeIrp)
     * this is the running prefix sum before the offending group and is a
     * lower bound on the offending value (always below the limit); for the
     * other throw sites it is the fully decoded offending value (always above
     * the limit). Observability only; consumers classify by exception type.
     */
    private final long value;

    /**
     * The limit that was exceeded, or -1 when the throw site did not supply
     * it (observability only; consumers classify by exception type).
     */
    private final long limit;


    /**
     * Creates the exception with the given diagnostic message and no captured
     * offending value or limit (both reported as -1).
     *
     * @param msg the diagnostic message
     */
    public QpackValueTooLargeException(String msg) {
        super(msg);
        this.value = -1;
        this.limit = -1;
    }


    /**
     * Creates the exception with the given diagnostic message and the captured
     * offending value and limit.
     *
     * @param msg   the diagnostic message
     * @param value the decoded value at the point of rejection (see
     *              {@link #getValue()} for the iRP-overflow lower-bound caveat)
     * @param limit the limit that was exceeded
     */
    public QpackValueTooLargeException(String msg, long value, long limit) {
        super(msg);
        this.value = value;
        this.limit = limit;
    }


    /**
     * Returns the decoded value at the point of rejection, or -1 when it was
     * not captured. For a value-domain iRP overflow (Qpack.decodeIrp) this is
     * the running prefix sum before the offending group and is a lower bound
     * on the offending value (always below the limit); for the other throw
     * sites it is the fully decoded offending value (always above the limit).
     *
     * @return the value, or -1 when it was not captured
     */
    public long getValue() {
        return value;
    }


    /**
     * Returns the limit that was exceeded.
     *
     * @return the limit, or -1 when it was not captured
     */
    public long getLimit() {
        return limit;
    }
}
