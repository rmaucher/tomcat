/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.quic.quiche;

import java.lang.reflect.Method;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the FFM layouts in {@link QuicheBindings}.
 */
public class TestQuicheBindings {

    @Test
    public void testNonLp64LayoutsAreInert() throws Exception {
        Class<?> bindings = Class.forName(
                "org.apache.tomcat.util.net.quic.quiche.QuicheBindings");
        Method msghdr = bindings.getDeclaredMethod("msghdrLayout", long.class);
        Method iovec = bindings.getDeclaredMethod("iovecLayout", long.class);
        msghdr.setAccessible(true);
        iovec.setAccessible(true);

        assertLayoutSize(msghdr.invoke(null, Long.valueOf(4L)), 56L);
        assertLayoutSize(iovec.invoke(null, Long.valueOf(4L)), 16L);
        assertLayoutSize(msghdr.invoke(null, Long.valueOf(8L)), 56L);
        assertLayoutSize(iovec.invoke(null, Long.valueOf(8L)), 16L);
    }


    private static void assertLayoutSize(Object layout, long expected)
            throws Exception {
        Class<?> layoutClass = Class.forName("java.lang.foreign.MemoryLayout");
        long actual = ((Long) layoutClass.getMethod("byteSize").invoke(layout))
                .longValue();
        Assert.assertEquals(expected, actual);
    }
}
