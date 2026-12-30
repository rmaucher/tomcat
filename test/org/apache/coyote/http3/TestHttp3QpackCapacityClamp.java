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
package org.apache.coyote.http3;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

/**
 * Verifies the conservative QPACK table-capacity clamp at the boundary where
 * the largest legal Insert instruction would exceed the per-stream read
 * buffer.
 */
public class TestHttp3QpackCapacityClamp extends Http3TestBase {

    @Test
    public void testCapacityClampAtReadBufferBoundary() throws Exception {
        AbstractHttp3Protocol protocol = newHttp3Protocol();
        Method setReadBufferSize = protocol.getQuicEndpoint().getClass()
                .getMethod("setReadBufferSize", int.class);
        setReadBufferSize.invoke(protocol.getQuicEndpoint(), 1025);
        Method getReadBufferSize = protocol.getQuicEndpoint().getClass()
                .getMethod("getReadBufferSize");
        int effectiveReadBufferSize = (Integer) getReadBufferSize.invoke(
                protocol.getQuicEndpoint());
        Assume.assumeTrue("Endpoint does not allow a 1025-byte read buffer",
                effectiveReadBufferSize == 1025);
        Http3ConnectionManager manager = new Http3ConnectionManager(protocol);

        Field field = Http3ConnectionManager.class.getDeclaredField(
                "settingsQpackMaxTableCapacity");
        field.setAccessible(true);
        long capacity = field.getLong(manager);

        // (1025 - 22) * 4 / 15 + 32 == 299. The largest legal Insert then
        // fits in the 1025-byte read buffer.
        Assert.assertEquals(299L, capacity);
    }
}
