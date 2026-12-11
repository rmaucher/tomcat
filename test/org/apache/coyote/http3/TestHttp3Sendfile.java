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
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.coyote.http3;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.connector.Connector;

/*
 * HTTP/3 has no sendfile path: response bodies must be written through the
 * output buffer as DATA frames. The connector's useSendfile attribute must
 * therefore never make the protocol handler report sendfile support, even when
 * the attribute is re-enabled at runtime (for example via JMX), because
 * DefaultServlet otherwise takes the sendfile path whose filename attributes no
 * HTTP/3 component consumes, silently dropping large static response bodies.
 */
public class TestHttp3Sendfile extends Http3TestBase {

    @Test
    public void testSendfileStaysUnsupportedWhenAttributeEnabled()
            throws Exception {
        Assume.assumeTrue("OpenSSL QUIC support not available",
                isQuicSupported());

        Connector connector = startHttp3Server();
        AbstractHttp3Protocol protocol =
                (AbstractHttp3Protocol) connector.getProtocolHandler();

        // Re-enable the endpoint attribute at runtime, as JMX would. The
        // endpoint defaults useSendfile to true and the HTTP/3 constructor
        // turns it off, so the attribute can only be observed via JMX.
        Assert.assertTrue("useSendfile attribute not settable",
                protocol.setProperty("useSendfile", "true"));
        Assert.assertEquals("useSendfile attribute not enabled", "true",
                protocol.getProperty("useSendfile"));

        // The HTTP/3 protocol handler must still report sendfile unsupported
        // so DefaultServlet uses the buffered copy path and sends the body.
        Assert.assertFalse("HTTP/3 must never report sendfile support",
                protocol.isSendfileSupported());
    }
}
