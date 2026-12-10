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
package org.apache.tomcat.util.net.quic.openssl;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for the QUIC certificate configuration's JVM-default groups
 * detection.
 */
public class TestQuicCertConfig {

    @Test
    public void testInheritedJvmDefaultGroupsDetection() {
        // No configured value: never the inherited default.
        Assert.assertFalse(QuicCertConfig.isInheritedJvmDefaultGroups(
                null, "X25519,P-256"));
        // The configured value equals the JVM default: inherited.
        Assert.assertTrue(QuicCertConfig.isInheritedJvmDefaultGroups(
                "X25519,P-256", "X25519,P-256"));
        // Both sides are trimmed before comparison.
        Assert.assertTrue(QuicCertConfig.isInheritedJvmDefaultGroups(
                " X25519,P-256 ", "X25519,P-256"));
        // A different explicit value: configured, not inherited.
        Assert.assertFalse(QuicCertConfig.isInheritedJvmDefaultGroups(
                "X25519", "X25519,P-256"));
        // No JVM default: a configured value is explicit.
        Assert.assertFalse(QuicCertConfig.isInheritedJvmDefaultGroups(
                "X25519,P-256", null));
        // Empty values are never treated as the inherited default.
        Assert.assertFalse(QuicCertConfig.isInheritedJvmDefaultGroups(
                "", ""));
        Assert.assertFalse(QuicCertConfig.isInheritedJvmDefaultGroups(
                "X25519,P-256", "   "));
    }
}
