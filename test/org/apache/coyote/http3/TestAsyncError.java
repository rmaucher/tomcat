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
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;

/*
 * HTTP/3 version of org.apache.coyote.http2.TestAsyncError.
 *
 * Based on
 * https://bz.apache.org/bugzilla/show_bug.cgi?id=66841
 */
public class TestAsyncError extends Http3TestBase {

    private final AsyncErrorServlet asyncErrorServlet = new AsyncErrorServlet();


    @Test
    public void testError() throws Exception {
        startHttp3Server(ctxt -> {
            Wrapper w = Tomcat.addServlet(ctxt, "async", asyncErrorServlet);
            w.setAsyncSupported(true);
            ctxt.addServletMapping("/async", "async");
        });

        // Cancel the request after three response lines ("OK\n" each). This
        // is the HTTP/3 equivalent of the HTTP/2 test reading three events
        // and then cancelling the stream with a CANCEL RST_STREAM frame.
        ClientOutput output = getCancelled("/async", 3 * "OK\n".length());

        boolean observed = asyncErrorServlet.awaitError(15, TimeUnit.SECONDS);
        Assert.assertTrue("The async listener must observe the cancelled "
                        + "request without relying on a short polling window; "
                        + "client=" + output.getLines()
                        + " streamError=" + output.getStreamError()
                        + " connectionError=" + output.getConnectionError(),
                observed);
        Assert.assertEquals(1, asyncErrorServlet.getErrorCount());
    }


    @Test
    public void testWriteListenerFailureResetsStreamWithError() throws Exception {
        startHttp3Server(ctxt -> {
            Wrapper w = Tomcat.addServlet(ctxt, "asyncWriteError",
                    new AsyncWriteErrorServlet());
            w.setAsyncSupported(true);
            ctxt.addServletMapping("/async-write-error", "asyncWriteError");
        });

        ClientOutput output = runClient(rawCommandWith(
                "--headers", buildFieldSection(simpleGetHeaders(
                        "/async-write-error")),
                "--wait", "2",
                "--timeout", "20"), CLIENT_TIMEOUT_SECONDS);

        Assert.assertEquals("A failed non-blocking write must reset the "
                        + "stream with H3_INTERNAL_ERROR, got "
                        + output.getLines(),
                Integer.valueOf(H3_INTERNAL_ERROR), output.getStreamError());
        Assert.assertNull("The failure must remain stream-scoped",
                output.getConnectionError());
    }


    private static final class AsyncWriteErrorServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws IOException {
            req.startAsync();
            resp.setStatus(HttpServletResponse.SC_OK);
            resp.setContentType("text/plain");
            ServletOutputStream output = resp.getOutputStream();
            output.setWriteListener(new WriteListener() {

                @Override
                public void onWritePossible() throws IOException {
                    throw new IOException("write failure");
                }

                @Override
                public void onError(Throwable t) {
                    // NO-OP
                }
            });
        }
    }


    private static final class AsyncErrorServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final TestListener testListener = new TestListener();

        int getErrorCount() {
            return testListener.getErrorCount();
        }

        boolean awaitError(long timeout, TimeUnit unit)
                throws InterruptedException {
            return testListener.awaitError(timeout, unit);
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            final AsyncContext asyncContext = req.startAsync();
            asyncContext.addListener(testListener);

            resp.setContentType("text/plain");
            resp.setCharacterEncoding(StandardCharsets.UTF_8);
            ServletOutputStream output = resp.getOutputStream();
            output.setWriteListener(new WriteListener() {

                @Override
                public void onWritePossible() throws IOException {
                    while (output.isReady()) {
                        output.write("OK\n".getBytes(StandardCharsets.UTF_8));
                    }
                }

                @Override
                public void onError(Throwable t) {
                    // The async listener owns the error notification.
                }
            });
        }
    }


    private static final class TestListener implements AsyncListener {

        private final AtomicInteger errorCount = new AtomicInteger(0);
        private final CountDownLatch errorLatch = new CountDownLatch(1);

        public int getErrorCount() {
            return errorCount.get();
        }

        public boolean awaitError(long timeout, TimeUnit unit)
                throws InterruptedException {
            return errorLatch.await(timeout, unit);
        }

        @Override
        public void onComplete(AsyncEvent event) throws IOException {
            // NO-OP
        }

        @Override
        public void onTimeout(AsyncEvent event) throws IOException {
            // NO-OP
        }

        @Override
        public void onError(AsyncEvent event) throws IOException {
            errorCount.incrementAndGet();
            errorLatch.countDown();
            event.getAsyncContext().complete();
        }

        @Override
        public void onStartAsync(AsyncEvent event) throws IOException {
            // NO-OP
        }
    }
}
