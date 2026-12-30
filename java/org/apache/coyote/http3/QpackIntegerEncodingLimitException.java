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
 * Signals that an encoded prefixed integer used more continuation octets
 * than this implementation accepts (implementation limit derived from
 * RFC 9204 Section 7.4).
 * <p>
 * RFC 9204 Section 7.4 requires an implementation limit on encoded integer
 * values and encoded lengths and mandates a stream error of type
 * {@code QPACK_DECOMPRESSION_FAILED} for a value the decoder is unable to
 * decode on a request stream (and a connection error of the appropriate type
 * on the encoder or decoder stream). RFC 9204 Section 4.1.1 reuses RFC 7541
 * Section 5.1's prefixed-integer format, and RFC 7541 Section 5.1 requires
 * integer encodings exceeding implementation limits in value or octet length
 * to be treated as decoding errors. This implementation scopes the
 * encoded-length limit on a request stream as a stream error of type
 * {@code QPACK_DECOMPRESSION_FAILED}. An encoder can represent a valid value
 * with redundant continuation groups; the decoder aborts on the length before
 * it knows the value, so the condition must not be classified as an invalid
 * reference or an impossible count. On the encoder or decoder stream the limit
 * is still a connection error (mapped by {@code Http3ConnectionManager}).
 */
public class QpackIntegerEncodingLimitException extends QpackValueTooLargeException {

    @Serial
    private static final long serialVersionUID = 1L;


    /**
     * Creates the exception with the given diagnostic message.
     *
     * @param msg the diagnostic message
     */
    public QpackIntegerEncodingLimitException(String msg) {
        super(msg);
    }
}
