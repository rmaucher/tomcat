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

import java.io.IOException;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.startup.Tomcat;

/**
 * FIN handling tests. Responses with an empty body or a small body exercise
 * the zero-length FIN path, and repeated requests on the same connection
 * verify that the stream is collected and its stream credit returned once the
 * peer acknowledges the FIN. These cases are especially important for the
 * quiche endpoint, which relies on quiche 0.30.1's separate FIN
 * acknowledgement tracking.
 */
public class TestHttp3FinHandling extends Http3TestBase {

    private static final int[] BODY_SIZES = { 0, 1, 127, 128, 129, 1024 };


    @Test
    public void testRepeatedEmptyAndSmallResponses() throws Exception {
        startHttp3Server(ctxt -> {
            Tomcat.addServlet(ctxt, "empty", new EmptyServlet());
            ctxt.addServletMapping("/empty", "empty");
            Tomcat.addServlet(ctxt, "sized", new SizedServlet());
            ctxt.addServletMapping("/sized", "sized");
        });

        for (int size : BODY_SIZES) {
            String path = size == 0 ? "/empty" : "/sized?n=" + size;
            ClientOutput output = runClient(clientCommand("get", "127.0.0.1",
                    Integer.toString(port), path, "--requests", "3"),
                    CLIENT_TIMEOUT_SECONDS);

            Assert.assertNull("Unexpected stream error for response size "
                    + size, output.getStreamError());
            Assert.assertNull("Unexpected connection error for response size "
                    + size, output.getConnectionError());
            Assert.assertEquals("Unexpected response count for response size "
                    + size, 3, output.getResponses().size());
            for (Http3Response response : output.getResponses()) {
                validateStatus(response, size == 0 ? 204 : 200);
                Assert.assertEquals("Unexpected body length for response size "
                        + size, size, response.getBody().length);
            }
        }
    }


    private static class EmptyServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws IOException {
            resp.setStatus(HttpServletResponse.SC_NO_CONTENT);
        }
    }


    private static class SizedServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws IOException {
            int length;
            try {
                length = Integer.parseInt(req.getParameter("n"));
            } catch (NumberFormatException e) {
                resp.sendError(HttpServletResponse.SC_BAD_REQUEST);
                return;
            }
            if (length < 0 || length > 1024) {
                resp.sendError(HttpServletResponse.SC_BAD_REQUEST);
                return;
            }
            resp.setContentLength(length);
            resp.getOutputStream().write(new byte[length]);
        }
    }
}
