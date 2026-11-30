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
package org.apache.tomcat.util.net.quic.quiche;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for {@link QuicheBindings} version gating.
 */
public class TestQuicheBindings {

    @Test
    public void testSupportedVersions() {
        Assert.assertTrue("0.30.1 must be supported",
                QuicheBindings.isVersionCompatible("0.30.1"));
        Assert.assertTrue("0.30.2 must be supported",
                QuicheBindings.isVersionCompatible("0.30.2"));
        Assert.assertTrue("A 0.30.1 patch suffix must be ignored",
                QuicheBindings.isVersionCompatible("0.30.1-rc1"));
    }


    @Test
    public void testUnsupportedVersions() {
        Assert.assertFalse("0.30.0 must be rejected",
                QuicheBindings.isVersionCompatible("0.30.0"));
        Assert.assertFalse("0.30 without a patch must be rejected",
                QuicheBindings.isVersionCompatible("0.30"));
        Assert.assertFalse("Another series must be rejected",
                QuicheBindings.isVersionCompatible("0.31.0"));
        Assert.assertFalse("A malformed version must be rejected",
                QuicheBindings.isVersionCompatible("0.30.x"));
        Assert.assertFalse("A null version must be rejected",
                QuicheBindings.isVersionCompatible(null));
    }
}
