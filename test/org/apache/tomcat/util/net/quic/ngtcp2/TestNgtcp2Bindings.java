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
package org.apache.tomcat.util.net.quic.ngtcp2;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for the ngtcp2 binding argument-validation helpers that can be
 * exercised without a live native connection. The FFM types are a preview API
 * on the test compiler's release, so only the primitive-only helpers are
 * tested directly.
 */
public class TestNgtcp2Bindings {

    @Test
    public void testCheckCloseReasonLengthAcceptsBounded() {
        Ngtcp2Bindings.checkCloseReasonLength(0, 0);
        Ngtcp2Bindings.checkCloseReasonLength(3, 3);
        Ngtcp2Bindings.checkCloseReasonLength(2, 3);
        Ngtcp2Bindings.checkCloseReasonLength(1, Long.MAX_VALUE);
    }


    @Test
    public void testCheckCloseReasonLengthRejectsOversized() {
        try {
            Ngtcp2Bindings.checkCloseReasonLength(4, 3);
            Assert.fail("An oversized reasonLen must be rejected instead of over-reading");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
        try {
            Ngtcp2Bindings.checkCloseReasonLength(Long.MAX_VALUE, 3);
            Assert.fail("An oversized reasonLen must be rejected instead of over-reading");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
    }
}
