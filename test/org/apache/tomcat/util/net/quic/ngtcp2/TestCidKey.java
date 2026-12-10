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
package org.apache.tomcat.util.net.quic.ngtcp2;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for the untrusted-DCID demux key: length bounds, content-based
 * equality, and the defensive copy that keeps the key independent of the
 * reused native packet buffer / caller array.
 */
public class TestCidKey {

    @Test
    public void testLengthBounds() {
        Assert.assertThrows(IllegalArgumentException.class, () -> new CidKey((byte[]) null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CidKey(new byte[21]));
        // 0..20 are accepted and content-based equality is consistent.
        for (int len = 0; len <= 20; len++) {
            CidKey key = new CidKey(new byte[len]);
            CidKey other = new CidKey(new byte[len]);
            Assert.assertEquals(key, other);
            Assert.assertEquals(key.hashCode(), other.hashCode());
        }
    }


    @Test
    public void testEqualsAndHashCode() {
        CidKey a = new CidKey(new byte[] { 1, 2, 3 });
        CidKey b = new CidKey(new byte[] { 1, 2, 3 });
        CidKey c = new CidKey(new byte[] { 1, 2, 4 });
        Assert.assertEquals(a, b);
        Assert.assertEquals(a.hashCode(), b.hashCode());
        Assert.assertNotEquals(a, c);
        Assert.assertNotEquals(a, new Object());
        Assert.assertEquals(a, a);
    }


    @Test
    public void testDefensiveCopyByteArray() {
        byte[] bytes = new byte[] { 5, 6, 7 };
        CidKey key = new CidKey(bytes);
        CidKey expected = new CidKey(new byte[] { 5, 6, 7 });
        bytes[0] = 9;
        Assert.assertEquals(expected, key);
        Assert.assertEquals(expected.hashCode(), key.hashCode());
    }
}
