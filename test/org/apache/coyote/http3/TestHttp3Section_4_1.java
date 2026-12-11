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
package org.apache.coyote.http3;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;

/**
 * Tests for the request message requirements of
 * <a href="https://www.rfc-editor.org/rfc/rfc9114#section-4.1">RFC 9114
 * Section 4.1</a>.
 */
public class TestHttp3Section_4_1 extends Http3TestBase {

    @Test
    public void testValidRequest() throws Exception {
        startHttp3Server();

        Http3Response response = get("/simple");

        validateStatus(response, 200);
        Assert.assertEquals("Hello over HTTP/3", response.getBodyAsString());
    }


    @Test
    public void testMissingMethod() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":scheme", "https",
                ":authority", "127.0.0.1:" + port, ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testMissingScheme() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":method", "GET",
                ":authority", "127.0.0.1:" + port, ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testMissingPath() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testEmptyPath() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testEmptyHeadersFrameRejected() throws Exception {
        startHttp3Server();

        // A zero-length HEADERS frame cannot carry a valid field section
        // (a request must at least contain the :method pseudo-header), so
        // it is a malformed message and must be reset immediately rather
        // than ignored and waited on.
        ClientOutput output = runClient(
                rawCommandWith("--frame", buildFrameB64(0x01, new byte[0])),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testEmptyTrailerSectionRejected() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // The same rule applies to a zero-length trailer section: it must
        // raise a stream error of type H3_MESSAGE_ERROR rather than
        // silently completing the request.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--frame-after-data",
                                buildFrameB64(0x01, new byte[0])),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testPseudoHeaderInTrailerSectionRejected() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // RFC 9114 Section 4.3: pseudo-header fields MUST NOT appear in
        // trailer sections. The request field section carries nothing but
        // pseudo-headers, so the ordering gate (a pseudo-header after a
        // regular field) can never fire: the rejection must come from the
        // trailer-mode gate itself. :protocol is used because the four
        // request pseudo-headers would be caught by the duplicate gate
        // instead, masking the hole.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho");
        String trailers = buildFieldSection(":protocol", "websocket");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testNonHttpSchemeAcceptedWhenMismatchAllowed() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowSchemeMismatch(true);

        // RFC 9114 Section 4.3.1: the :scheme pseudo-header is not
        // restricted to "http" and "https"; any (valid) scheme must be
        // accepted for non-CONNECT requests. QUIC always uses TLS, so a
        // non-https scheme is a scheme/TLS mismatch that the connector
        // policy (allowSchemeMismatch) must permit.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "ftp", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testNonHttpSchemeRejectedByDefault() throws Exception {
        startHttp3Server();

        // By default (allowSchemeMismatch=false), a scheme that is
        // inconsistent with the connector's TLS state is rejected, as the
        // HTTP/2 connector does.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "ftp", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testAuthorityRejectedForNoAuthorityScheme() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowSchemeMismatch(true);

        // RFC 9114 Section 4.3.1: a scheme without a mandatory authority
        // component must not carry :authority when the request target has no
        // authority. urn is such a scheme.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "urn", ":authority", "example.com",
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testHostRejectedForNoAuthorityScheme() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowSchemeMismatch(true);

        // Same rule as testAuthorityRejectedForNoAuthorityScheme, with the
        // authority supplied by the Host field instead.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "urn", "host", "example.com",
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testNoAuthoritySchemeWithEmptyPathAccepted() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowSchemeMismatch(true);

        // RFC 9114 Section 4.3.1 requires a non-empty :path only for http
        // and https URIs. An empty path is legitimate for a scheme without a
        // hierarchical path component such as urn, and must not be rejected
        // as a malformed message.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "urn", ":path", "");

        Assert.assertNull("An empty :path must not be rejected for a "
                + "non-HTTP scheme", output.getStreamError());
    }


    @Test
    public void testNoAuthoritySchemeWithoutAuthorityAccepted() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowSchemeMismatch(true);

        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "urn", ":path", "/simple");

        Assert.assertNull("A no-authority scheme without an authority must "
                + "not be rejected as malformed", output.getStreamError());
    }


    @Test
    public void testHttpSchemeRejectedByDefault() throws Exception {
        startHttp3Server();

        // QUIC always uses TLS: with the default allowSchemeMismatch=false
        // the connector must reject an "http" scheme, mirroring HTTP/2's
        // stream.header.inconsistentScheme check.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "http", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testHttpSchemeAcceptedWhenMismatchAllowed() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowSchemeMismatch(true);

        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "http", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testUppercaseHttpsSchemeAccepted() throws Exception {
        startHttp3Server();

        // RFC 3986 scheme names are case-insensitive. "HTTPS" is the same
        // scheme as "https" and is therefore consistent with the QUIC TLS
        // usage; it must not be rejected by the scheme/TLS check.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "HTTPS", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testUppercaseHttpsSchemeIsSecure() throws Exception {
        startHttp3Server(this::addSecureServlet);

        // RFC 3986 scheme names are case-insensitive. The canonical lower
        // case form must reach the container so that CoyoteAdapter's
        // case-sensitive "https" comparison sets request.isSecure() and
        // the session cookie is marked Secure.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "HTTPS", ":authority", "127.0.0.1:" + port,
                ":path", "/secure");

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
        Assert.assertEquals("true", response.getBodyAsString().trim());
        String setCookie = response.getHeader("set-cookie");
        Assert.assertNotNull("Expected a session cookie", setCookie);
        Assert.assertTrue("Expected Secure in: " + setCookie,
                setCookie.contains("Secure"));
    }


    @Test
    public void testInvalidSchemeRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.3.1 points the :scheme pseudo-header at the
        // scheme portion of the URI (RFC 3986 grammar); a value that is not
        // a valid scheme is an invalid pseudo-header value and the message
        // is malformed (same HttpParser.isScheme check as HTTP/2).
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "ht!tp", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testSchemeStartingWithDigitRejected() throws Exception {
        startHttp3Server();

        // RFC 3986: a scheme must start with a letter.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "1https", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testRequestTargetWithBackslashRejected() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 7.1 / HTTP/2 pre-dispatch whitelist: the
        // backslash is outside the request-target character set (it must
        // not reach the mapper to be mistaken for a separator).
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/foo\\bar");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testRequestTargetWithSpaceRejected() throws Exception {
        startHttp3Server();

        // A space in the :path value is valid field-content (so it passes
        // value validation) but not a valid request-target character.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/foo bar");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testQueryWithInvalidCharacterRejected() throws Exception {
        startHttp3Server();

        // '<' is valid field-content but outside the query character set
        // (same isQueryRelaxed whitelist HTTP/2 applies before dispatch).
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/echo?a=<b>");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testRelativePathRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.3.1: :path carries the path-absolute production.
        // A relative path is not a valid HTTP/3 request target.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testDoubleSlashPathRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.3.1: :path is the path-absolute production of
        // RFC 3986, which requires a non-empty first segment after the
        // leading slash. "//simple" is a network-path reference, not a
        // valid HTTP/3 request target.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "//simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testAbsoluteUriPathRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.3.1: :path is path-absolute + optional query,
        // not an absolute-form URI. An absolute URI can also carry a
        // different authority, which must not be accepted as a request
        // target.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "https://other.example/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testStarPathRejectedForGet() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.3.1: only OPTIONS may use the asterisk-form
        // request target.
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "*");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testStarPathAcceptedForOptions() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":method", "OPTIONS",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "*");

        Assert.assertNull("Asterisk-form must remain valid for OPTIONS",
                output.getStreamError());
    }


    @Test
    public void testStarPathWithQueryRejected() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 7.1: asterisk-form is exactly "*" and carries no
        // query component. "*?x=1" (and the empty-query form "*?") must be
        // rejected as a malformed request target even though the path part
        // alone is valid for OPTIONS.
        ClientOutput output = rawRequest(":method", "OPTIONS",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "*?x=1");
        assertStreamError(output, H3_MESSAGE_ERROR);

        output = rawRequest(":method", "OPTIONS",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "*?");
        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testExtendedConnectRelativePathRejected() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // The extended CONNECT :path has the same path-absolute requirement
        // as a normal request.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "simple", ":protocol", "websocket");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testDuplicatePseudoHeader() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/simple", ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testPseudoHeaderAfterRegularHeader() throws Exception {
        startHttp3Server();

        // The field section :method GET, x-test: value, :path /simple.
        // It is built with pylsqpack (the QPACK implementation used by
        // the client) because the production QPACK encoder re-orders
        // field section entries (pseudo headers first).
        ClientOutput output = runClient(rawCommandWith("--headers",
                "AADRLfKySoT/hO46LS9RhWEGproL"),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testNonTokenMethodRejected() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 9 / RFC 9114 Section 4.1.2: a :method value that
        // is not a token is an invalid pseudo-header value; the message is
        // malformed (it is a syntax violation, not an unknown method).
        ClientOutput output = rawRequest(":method", "GE T",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testUnknownTokenMethodYieldsNotImplemented() throws Exception {
        startHttp3Server();

        // A syntactically valid method token the server does not implement
        // is passed to the container, which responds (RFC 9110 Section
        // 15.6.1) with 501 Not Implemented.
        ClientOutput output = rawRequest(":method", "BREW",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testLowercaseConnectMethodIsUnknownMethod() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 9.1: methods are case-sensitive. ":method
        // connect" is an unknown method token, not CONNECT: with the
        // normal :scheme/:path shape it must be dispatched to the
        // container (501), not subjected to the CONNECT pseudo-header
        // checks and rejected as malformed.
        ClientOutput output = rawRequest(":method", "connect",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testConnectSchemeNotWildcard() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.4: CONNECT must omit :scheme entirely; any
        // value (including "https" or the legacy "*" convention) is a
        // malformed request.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "*");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectWithPath() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.4: CONNECT must omit both :scheme and :path.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port,
                ":path", "/simple");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectMissingAuthority() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.4: CONNECT requires :authority.
        ClientOutput output = rawRequest(":method", "CONNECT");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectHostHeaderDoesNotReplaceAuthority() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.4 requires the :authority pseudo-header for
        // CONNECT; a Host field is not a substitute.
        ClientOutput output = rawRequest(":method", "CONNECT",
                "host", "127.0.0.1:" + port);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectAuthorityWithoutPortRejected() throws Exception {
        startHttp3Server();

        // CONNECT uses the authority-form, which includes the port.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":authority", "127.0.0.1");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectNotImplemented() throws Exception {
        startHttp3Server();

        // A conformant RFC 9114 Section 4.4 CONNECT (no :scheme, no :path,
        // :authority present) reaches the container, which responds 501
        // since tunneling is not implemented.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port);

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testConnectContentLengthDoesNotFrameTunnelData() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 9.3.6: a CONNECT request has no content, so a
        // Content-Length field must not bound or complete the DATA frames,
        // which carry tunnel bytes (RFC 9114 Section 4.4). A common
        // "Content-Length: 0" on a bodyless request must not turn the first
        // tunnel DATA frame into a body overrun (H3_MESSAGE_ERROR).
        String headers = buildFieldSection(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port,
                "content-length", "0");
        ClientOutput output = runClient(rawCommandWith("--headers", headers,
                "--data", Base64.getEncoder().encodeToString(
                        new byte[] { 1, 2, 3 }),
                "--timeout", "15"), CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull("Tunnel DATA must not be classified as a "
                + "Content-Length overrun", output.getStreamError());
    }


    @Test
    public void testConnectMalformedContentLengthRejected() throws Exception {
        startHttp3Server();

        // CONNECT ignores Content-Length for framing, but a non-numeric value
        // is still an invalid HTTP field value (RFC 9110 Section 8.6) and
        // must make the request malformed.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port,
                "content-length", "not-a-number");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectDuplicateContentLengthRejected() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 8.6 forbids multiple Content-Length fields. The
        // framing semantics are ignored for CONNECT, but the duplicate field
        // still makes the HTTP message malformed.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port,
                "content-length", "0",
                "content-length", "1");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectTrailersRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.4: after the initial CONNECT HEADERS frame only
        // DATA frames (and extension frames explicitly permitted by their
        // definition) may be sent. A second HEADERS frame is an invalid
        // frame sequence and must be a connection error of type
        // H3_FRAME_UNEXPECTED, not decoded as a trailer section.
        String headers = buildFieldSection(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port);
        String trailers = buildFieldSection("x-test", "value");
        ClientOutput output = runClient(rawCommandWith("--headers", headers,
                "--trailers", trailers, "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        // The connector may answer the CONNECT (currently 501) before it
        // observes the trailing HEADERS frame, because the frames can arrive
        // in separate QUIC packets. A response is therefore allowed here and
        // is not a protocol violation: a server may respond before reading
        // the rest of the request stream. The invariant is that the invalid
        // frame sequence still causes the mandated connection error.
        Assert.assertNull("Expected no stream error",
                output.getStreamError());
        Assert.assertEquals("A HEADERS frame after a CONNECT header section "
                + "must fail the connection", Integer.valueOf(H3_FRAME_UNEXPECTED),
                output.getConnectionError());
    }


    @Test
    public void testConnectProtocolPseudoHeader() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "*", ":authority", "127.0.0.1:" + port,
                ":protocol", "webtransport");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testExtendedConnectWithoutSettingRejected() throws Exception {
        startHttp3Server();

        // RFC 9220 Section 3.2: :protocol must not be sent unless the
        // server advertised ENABLE_CONNECT_PROTOCOL. It is not enabled by
        // default, so the request must be rejected.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":protocol", "websocket");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testExtendedConnectMissingPathRejected() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 8441 Section 4 (inherited by RFC 9220 Section 3): an extended
        // CONNECT must include :scheme and :path alongside :protocol. The
        // :path identifies the targeted resource; without it the request
        // cannot be routed and is malformed.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":protocol", "websocket");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testExtendedConnectWithPathAccepted() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 9220 Section 3 / RFC 8441 Section 4: the extended CONNECT
        // includes :scheme and :path like a normal request; the :path
        // identifies the resource the extended CONNECT is targeted at. The
        // request must be dispatched, not rejected as malformed.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":protocol", "websocket", ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testExtendedConnectUnknownProtocolYieldsNotImplemented()
            throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 9220 Section 3: an extended CONNECT with a :protocol value the
        // server does not support SHOULD be answered with 501 Not
        // Implemented. The connector supports no :protocol by default, so the
        // request must not be dispatched to the application.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":protocol", "unknown-protocol", ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testExtendedConnectWithoutPortAccepted() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 8441 Section 4 interprets the :authority of an extended CONNECT
        // using the normal request-authority rules, not the host:port
        // authority-form required for a plain tunnel CONNECT (RFC 9114
        // Section 4.4). A port is therefore optional; the RFC 8441 example
        // uses an authority without one. The request must reach the
        // container (501 because no tunnel protocol is implemented).
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1",
                ":protocol", "websocket", ":path", "/simple");

        Http3Response response = output.getResponse();
        validateStatus(response, 501);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testExtendedConnectInvalidPathRejected() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 9220 Section 3 / RFC 8441 Section 4: the extended CONNECT :path
        // identifies the targeted resource and must obey the same request
        // target character rules as a non-CONNECT :path. A backslash is not
        // permitted in a request target and makes the message malformed.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":protocol", "websocket", ":path", "/simple\\evil");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testExtendedConnectInvalidQueryRejected() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // The extended CONNECT :path query string is validated with the same
        // relaxed query whitelist as a non-CONNECT request.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":protocol", "websocket", ":path", "/simple?bad=sp ace");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testExtendedConnectMissingSchemeRejected() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 9220 Section 3.1: extended CONNECT must include :scheme
        // alongside :protocol.
        ClientOutput output = rawRequest(":method", "CONNECT",
                ":authority", "127.0.0.1:" + port,
                ":protocol", "websocket");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testProtocolOnNonConnectRejected() throws Exception {
        startHttp3Server();
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setEnableConnectProtocol(true);

        // RFC 9220 Section 3: :protocol is only defined for CONNECT. Even
        // with the setting enabled, a GET carrying :protocol is malformed
        // (RFC 9114 Section 4.3).
        ClientOutput output = rawRequest(":method", "GET",
                ":scheme", "https", ":authority", "127.0.0.1:" + port,
                ":path", "/simple", ":protocol", "websocket");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testConnectionHeaderRejected() throws Exception {
        startHttp3Server();

        ClientOutput output = rawGet("/simple", "connection", "close");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testTeHeaderWithoutTrailersRejected() throws Exception {
        startHttp3Server();

        ClientOutput output = rawGet("/simple", "te", "gzip");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testTeHeaderWithTrailersAccepted() throws Exception {
        startHttp3Server();

        ClientOutput output = rawGet("/simple", "te", "trailers");

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testTeHeaderWithMixedCaseTrailersAccepted() throws Exception {
        startHttp3Server();

        // HTTP field values that are tokens are matched case-insensitively
        // (RFC 9110 Sections 5.5 and 10.1.4), so this is the same TE value
        // as "trailers" and must be accepted.
        ClientOutput output = rawGet("/simple", "te", "Trailers");

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testTransferEncodingHeaderRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.1/4.2: Transfer-Encoding MUST NOT be used;
        // a message containing it is malformed.
        ClientOutput output = rawGet("/simple", "transfer-encoding",
                "chunked");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testKeepAliveHeaderRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.2: keep-alive is a connection-specific field;
        // a message containing it is malformed.
        ClientOutput output = rawGet("/simple", "keep-alive", "timeout=5");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testProxyConnectionHeaderRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.2: proxy-connection is a connection-specific
        // field; a message containing it is malformed.
        ClientOutput output = rawGet("/simple", "proxy-connection",
                "keep-alive");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testUpgradeHeaderRejected() throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.2: upgrade is a connection-specific field;
        // a message containing it is malformed.
        ClientOutput output = rawGet("/simple", "upgrade", "websocket");

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testSignedContentLengthRejected() throws Exception {
        startHttp3Server();

        // RFC 9110 Section 8.6 defines Content-Length as 1*DIGIT. A sign
        // (including "-0", which Long.parseLong treats as zero) is not part
        // of the grammar and makes the request malformed (RFC 9114
        // Section 4.1.2).
        String[] values = new String[] { "+0", "-0", "+5", "-5" };
        java.util.concurrent.ExecutorService executor =
                java.util.concurrent.Executors.newFixedThreadPool(values.length);
        try {
            java.util.List<java.util.concurrent.Future<ClientOutput>> results =
                    new java.util.ArrayList<>(values.length);
            for (String value : values) {
                results.add(executor.submit(
                        () -> rawGet("/simple", "content-length", value)));
            }
            for (java.util.concurrent.Future<ClientOutput> result : results) {
                assertStreamError(result.get(), H3_MESSAGE_ERROR);
            }
        } finally {
            executor.shutdownNow();
        }
    }


    @Test
    public void testRequestWithBody() throws Exception {
        startHttp3Server();

        Http3Response response = request("POST", "/echo",
                "12345".getBytes(StandardCharsets.ISO_8859_1), null);

        validateStatus(response, 200);
        Assert.assertTrue("Expected the echoed request body in:\n"
                + response.getBodyAsString(),
                response.getBodyAsString().contains("BODY: 5:12345"));
    }


    @Test
    public void testStreamedBodyShorterThanContentLengthRejected()
            throws Exception {
        startHttp3Server();

        // RFC 9114 Section 4.1.2: a request whose DATA frames total less
        // than the declared Content-Length is malformed (H3_MESSAGE_ERROR).
        // The body crosses the pre-buffering bound, so the short total is
        // only observable on the streaming read path at stream end (FIN):
        // the reset must happen there, not be reported as a complete body.
        byte[] body = new byte[64 * 1024];
        Arrays.fill(body, (byte) 'a');
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(":method", "POST",
                        ":scheme", "https",
                        ":authority", "127.0.0.1:" + port, ":path", "/echo",
                        "content-length", "70000"),
                "--data", Base64.getEncoder().encodeToString(body),
                "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    private static volatile Throwable shortBodyReadException;


    @Test
    public void testStreamedBodyShortfallSurfacedAsIOException()
            throws Exception {
        shortBodyReadException = null;
        startHttp3Server(this::addShortBodyServlet);

        // The request body crosses the pre-dispatch buffer and the FIN
        // arrives only after dispatch, so the shortfall is observed by the
        // streaming read. The application must not see a clean EOF for the
        // truncated body.
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(":method", "POST", ":scheme", "https",
                        ":authority", "127.0.0.1:" + port, ":path",
                        "/shortbody", "content-length", "10"),
                "--data", Base64.getEncoder().encodeToString(
                        "12345".getBytes(StandardCharsets.US_ASCII)),
                "--fin-after", "0.5", "--timeout", "8"),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
        Assert.assertNotNull("The truncated body must raise an I/O error "
                + "to the application", shortBodyReadException);
        Assert.assertTrue("Expected an IOException, got "
                        + shortBodyReadException.getClass().getName(),
                shortBodyReadException instanceof IOException);
    }


    @Test
    public void testConnectionCloseWithShortBodySurfacedAsIOException()
            throws Exception {
        shortBodyReadException = null;
        startHttp3Server(this::addShortBodyServlet);

        // The client sends only part of the declared body and closes the QUIC
        // connection (CONNECTION_CLOSE) rather than ending the request stream
        // with a clean FIN. The servlet must see an I/O error, not a clean
        // EOF that would let it process the truncated body as complete.
        runClient(rawCommandWith(
                "--headers",
                buildFieldSection(":method", "POST", ":scheme", "https",
                        ":authority", "127.0.0.1:" + port, ":path",
                        "/shortbody", "content-length", "10"),
                "--data", Base64.getEncoder().encodeToString(
                        "12345".getBytes(StandardCharsets.US_ASCII)),
                "--no-fin",
                "--close-error", "0",
                "--timeout", "1", "--wait", "1"),
                CLIENT_TIMEOUT_SECONDS);

        long deadline = System.currentTimeMillis() + 5000;
        while (shortBodyReadException == null &&
                System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
        Assert.assertNotNull("A connection close with a short body must raise "
                + "an I/O error to the application", shortBodyReadException);
        Assert.assertTrue("Expected an IOException, got "
                        + shortBodyReadException.getClass().getName(),
                shortBodyReadException instanceof IOException);
    }


    private void addShortBodyServlet(Context ctxt) {
        Tomcat.addServlet(ctxt, "shortbody", new HttpServlet() {
            private static final long serialVersionUID = 1L;

            @Override
            protected void doPost(HttpServletRequest req,
                    HttpServletResponse resp) throws IOException {
                try {
                    req.getInputStream().readAllBytes();
                } catch (IOException ioe) {
                    shortBodyReadException = ioe;
                }
                resp.setContentType("text/plain");
                resp.getWriter().write("done");
            }
        });
        ctxt.addServletMapping("/shortbody", "shortbody");
    }


    @Test
    public void testTrailerFieldsReadyAfterContentLengthBodyWithoutTrailers()
            throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // A content-length body with no trailer section must still observe
        // the stream end: readAllBytes() has to consume the FIN before
        // isTrailerFieldsReady() can report ready for the (empty) trailer
        // map. Before the fix the pre-dispatch reader marked the body
        // complete and doRead() returned -1 without reading the FIN, so the
        // servlet's getTrailerFields() threw IllegalStateException.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8))),
                CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertTrue("Expected ready=true in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("ready=true"));
    }


    @Test
    public void testTrailerFieldsReadyWithoutBodyReadAndWithoutTrailers()
            throws Exception {
        startHttp3Server(this::addTrailerReadyServlet);

        // A complete body-less request with no trailer section must report
        // the empty trailer map as ready even when the application never
        // reads the input stream. The client FIN is consumed by the protocol
        // layer, not by the application.
        ClientOutput output = runClient(rawCommandWith("--headers",
                buildFieldSection(simpleGetHeaders("/trailerready")),
                "--timeout", "15"), CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertTrue("Expected ready=true without ISE in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("ready=true"));
        Assert.assertFalse("getTrailerFields() threw in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("ISE"));
    }


    @Test
    public void testContentLengthShortfallAfterResponse() throws Exception {
        startHttp3Server();

        // The response is produced before the client FINs the request stream.
        // The declared Content-Length (100) is larger than the DATA payload
        // (10 bytes). The clean frame-boundary FIN makes the shortfall
        // observable during the after-response scan, which must apply the
        // malformed-message rule (RFC 9114 Section 4.1.2): H3_MESSAGE_ERROR.
        String initial = buildFieldSection(":method", "GET", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/sleep?ms=1000", "content-length", "100");
        ClientOutput output = runClient(rawCommandWith(
                "--headers", initial,
                "--data", Base64.getEncoder().encodeToString(
                        "0123456789".getBytes(StandardCharsets.US_ASCII)),
                "--fin-after", "0.5",
                "--timeout", "15",
                // The /sleep servlet answers after 1 s and the client stops
                // observing COMPLETED_GRACE (0.5 s) after EOF, so a delayed
                // response can be missed under load. The explicit --wait is
                // capped at MAX_WAIT_GRACE (2 s); raise it from 1 to 5 to use
                // the full grace and avoid the intermittent
                // "expected 1 response but was 0" failure.
                "--wait", "5"), CLIENT_TIMEOUT_SECONDS);

        validateStatus(output.getResponse(), 200);
        Assert.assertEquals("Expected stream error H3_MESSAGE_ERROR after the "
                        + "Content-Length shortfall, got "
                        + output.getStreamError(),
                Integer.valueOf(H3_MESSAGE_ERROR), output.getStreamError());
    }


    @Test
    public void testSplitTrailerAfterContentLengthBodyIsDecoded()
            throws Exception {
        startHttp3Server(this::addTrailerReadyServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("x-checksum");
        // The body fits entirely in the pre-dispatch buffer, so the
        // streaming read path is never entered after bodyComplete is set.
        // A trailer section whose payload is split across reads is staged;
        // the trailer-fields readiness path must be able to finish it.
        java.util.List<String> command = new java.util.ArrayList<>();
        command.add(PYTHON);
        command.add(new java.io.File(
                "test/org/apache/coyote/http3/split_trailer_client.py")
                        .getAbsolutePath());
        command.add(Integer.toString(port));
        ClientOutput output = runClient(command, CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected ready=true in: " + body,
                body.contains("ready=true"));
        Assert.assertTrue("Expected x-checksum trailer in: " + body,
                body.contains("x-checksum=abc123"));
    }


    @Test
    public void testTrailerFieldsWithoutBodyRead() throws Exception {
        startHttp3Server(this::addTrailerReadyServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("x-test");

        // Trailer fields carried by a body-less request must be decoded
        // without requiring the application to read the input stream.
        ClientOutput output = runClient(rawCommandWith("--headers",
                buildFieldSection(simpleGetHeaders("/trailerready")),
                "--trailers", buildFieldSection("x-test", "value"),
                "--timeout", "15"), CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertTrue("Expected ready=true without ISE in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("ready=true"));
        Assert.assertTrue("Expected trailer x-test=value in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("x-test=value"));
    }


    @Test
    public void testTrailersAfterShortBodyRejected() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // RFC 9114 Section 4.1.2 again: the trailer section ends the
        // message, which makes the body shortfall observable as soon as
        // the (otherwise valid) trailer section completes - even
        // pre-dispatch, before any streaming read of the body.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "10");
        String trailers = buildFieldSection("x-checksum", "abc123");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testTrailersAfterShortBodyStreamRejected() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // The same short-body trailer case, with the body crossing the
        // pre-buffering bound so the trailer section completes on the
        // streaming read path instead of the pre-dispatch read.
        byte[] body = new byte[64 * 1024];
        Arrays.fill(body, (byte) 'a');
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "70000");
        String trailers = buildFieldSection("x-checksum", "abc123");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(body),
                        "--trailers", trailers,
                        "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testTrailingDataAfterTrailerConnectionError() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // RFC 9114 Section 4.1: a DATA or HEADERS frame after the trailing
        // HEADERS frame is an invalid frame sequence and MUST be treated as
        // a connection error of type H3_FRAME_UNEXPECTED. The trailing DATA
        // frame is sent in the same flight (before any FIN), so the server
        // observes it after the trailer section and must fail the
        // connection rather than discard the frame silently at stream
        // teardown. The response itself is unaffected (already sent).
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        String trailers = buildFieldSection("x-checksum", "abc123");
        byte[] extra = "trailing".getBytes(StandardCharsets.UTF_8);
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--frame-after-data", buildFrameB64(0x01,
                                Base64.getDecoder().decode(trailers)),
                        "--frame-after-data", buildFrameB64(0x00, extra),
                        "--no-fin",
                        "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        Assert.assertEquals("Expected connection error H3_FRAME_UNEXPECTED, "
                        + "got " + output.getConnectionError(),
                Integer.valueOf(H3_FRAME_UNEXPECTED),
                output.getConnectionError());
    }


    @Test
    public void testTrailingHeadersAfterTrailerConnectionError()
            throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // RFC 9114 Section 4.1 again, for a second HEADERS (trailer) frame
        // after the trailer section: a connection error of type
        // H3_FRAME_UNEXPECTED.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        String trailers = buildFieldSection("x-checksum", "abc123");
        String second = buildFieldSection("x-second", "after");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--frame-after-data", buildFrameB64(0x01,
                                Base64.getDecoder().decode(trailers)),
                        "--frame-after-data", buildFrameB64(0x01,
                                Base64.getDecoder().decode(second)),
                        "--no-fin",
                        "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        Assert.assertEquals("Expected connection error H3_FRAME_UNEXPECTED, "
                        + "got " + output.getConnectionError(),
                Integer.valueOf(H3_FRAME_UNEXPECTED),
                output.getConnectionError());
    }


    @Test
    public void testTrailingHeadersAfterTrailerConnectionErrorAsync()
            throws Exception {
        startHttp3Server(this::addAsyncTrailerEchoServlet);

        // RFC 9114 Section 4.1 again, for a request that completes
        // asynchronously: service() returns LONG before the synchronous
        // post-trailer scan can run, so the scan must also be performed on
        // the async completion path (dispatchEndRequest()). The extra
        // HEADERS frame after the trailer section must fail the connection
        // with H3_FRAME_UNEXPECTED there too, not be discarded silently
        // when the concluded stream is torn down.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/asynctrailerecho", "content-length", "5");
        String trailers = buildFieldSection("x-checksum", "abc123");
        String second = buildFieldSection("x-second", "after");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--frame-after-data", buildFrameB64(0x01,
                                Base64.getDecoder().decode(trailers)),
                        "--frame-after-data", buildFrameB64(0x01,
                                Base64.getDecoder().decode(second)),
                        "--no-fin",
                        "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        Assert.assertEquals("Expected connection error H3_FRAME_UNEXPECTED, "
                        + "got " + output.getConnectionError(),
                Integer.valueOf(H3_FRAME_UNEXPECTED),
                output.getConnectionError());
    }


    @Test
    public void testAsyncTrailerFieldsReadyWithDelayedTrailers()
            throws Exception {
        startHttp3Server(this::addAsyncTrailerReadyServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("x-test");

        // The trailer section arrives after the request has been dispatched
        // and after the Content-Length body has been read. Async applications
        // must still be able to observe the trailer fields through
        // isTrailerFieldsReady()/getTrailerFields().
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/asynctrailerready", "content-length", "5");
        String trailers = buildFieldSection("x-test", "value");
        ClientOutput output = runClient(rawCommandWith("--headers", initial,
                "--data", Base64.getEncoder().encodeToString(
                        "body!".getBytes(StandardCharsets.UTF_8)),
                "--trailers", trailers, "--trailers-delay", "0.5",
                "--timeout", "20"), CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertTrue("Expected ready=true and x-test=value in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("ready=true"));
        Assert.assertTrue("Expected x-test=value in:\n" +
                response.getBodyAsString(),
                response.getBodyAsString().contains("x-test=value"));
    }


    @Test
    public void testTruncatedIgnoredFrameAfterTrailerConnectionError()
            throws Exception {
        startHttp3Server();

        // RFC 9114 Section 7.1: a frame truncated by the end of the stream is
        // a connection error of type H3_FRAME_ERROR. Unknown frames are
        // permitted after the trailing HEADERS section (Section 4.1), so the
        // after-trailer scan must still detect the truncated payload rather
        // than discard it at stream teardown.
        String initial = buildFieldSection(":method", "GET", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/simple");
        String trailers = buildFieldSection("x-checksum", "abc123");
        // Unknown frame type 0x0a, declared payload length 10, but only two
        // payload bytes followed by the stream FIN.
        byte[] truncated = new byte[] { 0x0a, 0x0a, 'a', 'b' };
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--frame-after-data", buildFrameB64(0x01,
                                Base64.getDecoder().decode(trailers)),
                        "--frame-after-data",
                        Base64.getEncoder().encodeToString(truncated),
                        "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        Assert.assertEquals("Expected connection error H3_FRAME_ERROR, got "
                        + output.getConnectionError(),
                Integer.valueOf(H3_FRAME_ERROR), output.getConnectionError());
    }


    @Test
    public void testRequestTrailers() throws Exception {
        startHttp3Server();

        // Request trailers are sent in a second HEADERS frame. The
        // server does not expose them to the servlet but must not treat
        // the request as malformed.
        Http3Response response = request("POST", "/echo", null,
                new String[] { "x-test-trailer", "test" });

        validateStatus(response, 200);
    }


    @Test
    public void testAllowedRequestTrailerSurfacedWithBody() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("x-checksum");

        // A body larger than zero means the trailer section is read by the
        // streaming body path rather than the pre-dispatch read.
        Http3Response response = request("POST", "/trailerecho",
                "checksum-payload".getBytes(StandardCharsets.UTF_8),
                new String[] { "x-checksum", "abc123" });

        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected ready=true in:\n" + body,
                body.contains("ready=true"));
        Assert.assertTrue("Expected the trailer in:\n" + body,
                body.contains("x-checksum=abc123"));
    }


    @Test
    public void testAllowedRequestTrailerSurfacedEmptyBody() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("x-checksum");

        // No body: the trailer section follows the request headers
        // immediately and is consumed by the pre-dispatch read.
        Http3Response response = request("POST", "/trailerecho", null,
                new String[] { "x-checksum", "abc123" });

        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected ready=true in:\n" + body,
                body.contains("ready=true"));
        Assert.assertTrue("Expected the trailer in:\n" + body,
                body.contains("x-checksum=abc123"));
    }


    @Test
    public void testProhibitedRequestTrailersNotSurfaced() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders(
                        "authorization,set-cookie,if-match,content-language,"
                                + "x-checksum");

        // Even when an operator explicitly allows these names, RFC 9110
        // Section 6.5.1 prohibits their use in trailers. The HTTP/3 trailer
        // filter must drop them while retaining a valid allowed trailer.
        Http3Response response = request("POST", "/trailerecho", null,
                new String[] { "authorization", "secret", "set-cookie",
                        "session=evil", "if-match", "\"etag\"",
                        "content-language", "en", "x-checksum", "ok" });

        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected ready=true in:\n" + body,
                body.contains("ready=true"));
        Assert.assertFalse("Authorization must not be surfaced as a trailer: "
                + body, body.contains("authorization="));
        Assert.assertFalse("Set-Cookie must not be surfaced as a trailer: "
                + body, body.contains("set-cookie="));
        Assert.assertFalse("If-Match must not be surfaced as a trailer: "
                + body, body.contains("if-match="));
        Assert.assertFalse("Content-Language must not be surfaced as a trailer: "
                + body, body.contains("content-language="));
        Assert.assertTrue("Expected the valid trailer in:\n" + body,
                body.contains("x-checksum=ok"));
    }


    @Test
    public void testAllowedCookieTrailerIsKeptInTrailerFields()
            throws Exception {
        startHttp3Server(this::addCookieEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("cookie");

        // RFC 9110 Section 6.5.1 forbids merging a trailer field into a
        // header section unless the field definition explicitly permits it.
        // A cookie field in the trailer section must therefore be exposed as
        // a trailer field, while a regular cookie field is still joined in
        // the request headers as before.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/cookieecho", "content-length", "4", "cookie", "header=0");
        String trailers = buildFieldSection("cookie", "a=1", "cookie",
                "b=2");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        validateStatus(output.getResponse(), 200);
        String body = output.getResponse().getBodyAsString();
        Assert.assertTrue("The regular request cookie must not absorb the "
                + "trailer cookie: " + body,
                body.contains("header-cookie=header=0;ready="));
        Assert.assertTrue("The trailer cookie field lines must be joined with "
                + "the RFC 9114 Section 4.2.1 delimiter \"; \": " + body,
                body.contains("trailer-cookie=a=1; b=2"));
        Assert.assertFalse("Trailer cookie field lines must not be joined "
                + "with a comma: " + body,
                body.contains("trailer-cookie=a=1,b=2"));
    }


    @Test
    public void testRequestTrailerDroppedWhenNotAllowed() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // Default configuration: the trailer allow-list is empty, so every
        // trailer field must be dropped (same behavior as HTTP/2). The
        // request itself is not malformed.
        Http3Response response = request("POST", "/trailerecho",
                "checksum-payload".getBytes(StandardCharsets.UTF_8),
                new String[] { "x-checksum", "abc123" });

        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected ready=true in:\n" + body,
                body.contains("ready=true"));
        Assert.assertFalse("Trailer should not be exposed: " + body,
                body.contains("x-checksum"));
    }


    @Test
    public void testAllowedContentLengthTrailerDoesNotUseFraming()
            throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("content-length");

        // RFC 9110 Sections 6.5/6.5.1: Content-Length is a framing field and
        // must not be used as a trailer. An operator may allow-list the name,
        // but it must remain an ordinary trailer field; it must not reinstall
        // or duplicate the request framing.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        String trailers = buildFieldSection("content-length", "99");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        validateStatus(output.getResponse(), 200);
        Assert.assertNull(output.getStreamError());
        // RFC 9110 Section 6.5.1 prohibits Content-Length in trailers even
        // when the operator allow-lists the name: the field must be ignored,
        // not exposed to the application.
        Assert.assertFalse("An allow-listed prohibited trailer field must be "
                + "ignored: " + output.getResponse().getBodyAsString(),
                output.getResponse().getBodyAsString()
                        .contains("content-length=99"));
    }


    @Test
    public void testAllowedContentLengthTrailerDoesNotInstallFraming()
            throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("content-length");

        // A request whose head carries no Content-Length must not gain a
        // framing declaration from a permitted trailer field.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho");
        String trailers = buildFieldSection("content-length", "5");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        validateStatus(output.getResponse(), 200);
        Assert.assertNull(output.getStreamError());
        // RFC 9110 Section 6.5.1 prohibits Content-Length in trailers even
        // when allow-listed: the field must be ignored.
        Assert.assertFalse("An allow-listed prohibited trailer field must be "
                + "ignored: " + output.getResponse().getBodyAsString(),
                output.getResponse().getBodyAsString()
                        .contains("content-length=5"));
    }


    @Test
    public void testAllowedProhibitedTrailerFieldsAreIgnored() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders(
                        "x-ok, host, te, content-encoding, max-forwards");

        // RFC 9110 Section 6.5.1: fields needed for message framing, routing,
        // request modifiers, authentication, response control data or payload
        // processing must be ignored in a trailer section. The operator
        // allow-list cannot override the prohibition; a non-prohibited field
        // in the same section is still exposed.
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        String trailers = buildFieldSection("x-ok", "yes",
                "host", "evil.example:443",
                "te", "trailers",
                "max-forwards", "5",
                "content-encoding", "gzip");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        validateStatus(output.getResponse(), 200);
        Assert.assertNull(output.getStreamError());
        String body = output.getResponse().getBodyAsString();
        Assert.assertTrue("A permitted non-prohibited trailer field must "
                + "still be exposed: " + body, body.contains("x-ok=yes"));
        Assert.assertFalse("A prohibited trailer field must be ignored even "
                + "when allow-listed: " + body, body.contains("host="));
        Assert.assertFalse("A prohibited trailer field must be ignored even "
                + "when allow-listed: " + body, body.contains("te="));
        Assert.assertFalse("A prohibited trailer field must be ignored even "
                + "when allow-listed: " + body,
                body.contains("content-encoding="));
        Assert.assertFalse("The request-modifier Max-Forwards trailer field "
                + "must be ignored even when allow-listed: " + body,
                body.contains("max-forwards="));
    }


    @Test
    public void testAllowedHostTrailerDoesNotSupplyAuthority()
            throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setAllowedTrailerHeaders("host");

        // RFC 9110 Sections 6.5/6.5.1: Host is a routing field and must not
        // be used as a trailer. A Host trailer must not satisfy a missing
        // initial :authority/Host, which is required for the https scheme
        // (RFC 9114 Section 4.3.1).
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":path", "/trailerecho", "content-length", "5");
        String trailers = buildFieldSection("host", "evil.example:443");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testPseudoHeaderInTrailerRejected() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);

        // RFC 9114 Section 4.3: pseudo-header fields MUST NOT appear in
        // trailer sections; a request that contains one is malformed
        // (H3_MESSAGE_ERROR stream error).
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        String trailers = buildFieldSection(":method", "GET");
        ClientOutput output = runClient(
                rawCommandWith("--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", trailers),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testBlockedTrailerSectionWaitsForInserts() throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        AbstractHttp3Protocol protocol =
                (AbstractHttp3Protocol) connector.getProtocolHandler();
        protocol.setQpackBlockedStreams(4);
        protocol.setAllowedTrailerHeaders("x-blocked-header");

        // RFC 9204 Section 2.2.2.1 makes trailer sections a
        // multiple-field-sections-per-stream case, so a trailer that
        // references in-flight dynamic table entries is ordinary blocked
        // behaviour (Section 2.2.1): with qpackBlockedStreams above zero
        // (advertised via SETTINGS_QPACK_BLOCKED_STREAMS) the trailer
        // section must go through the same bounded wait-and-re-decode as
        // a request field section, not fail the connection.
        ByteBuffer encoder = ByteBuffer.allocate(64);
        Qpack.encodeIrp(encoder, 0x20, 5, 512);
        insertLiteral(encoder, "x-blocked-header", "unblocked-value");

        // Trailer section: Required Insert Count 1 (encoded 2, RFC 9204
        // Section 4.5.1.1), Sign 0 / Delta Base 0, one dynamic reference
        // that cannot resolve until the encoder stream delivers the
        // insert one second after the request.
        ByteBuffer trailers = ByteBuffer.allocate(16);
        Qpack.encodeIrp(trailers, 0, 8, 2);
        Qpack.encodeIrp(trailers, 0, 7, 0);
        Qpack.encodeIrp(trailers, 0x80, 6, 0);

        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "5");
        long start = System.currentTimeMillis();
        ClientOutput output = runClient(
                rawCommandWith("--encoder", b64(encoder),
                        "--encoder-after-request", "1.0",
                        "--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                "body!".getBytes(StandardCharsets.UTF_8)),
                        "--trailers", b64(trailers),
                        "--wait", "1"),
                CLIENT_TIMEOUT_SECONDS);
        long elapsed = System.currentTimeMillis() - start;

        Assert.assertNull("A conformant blocked trailer must not fail the "
                        + "connection: " + output.getLines(),
                output.getConnectionError());
        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected the blocked trailer after unblocking, "
                        + "body was: " + body,
                body.contains("x-blocked-header=unblocked-value"));
        // The response can only have been produced after the encoder
        // stream delivered the insert one second after the request.
        Assert.assertTrue("Response arrived after " + elapsed
                + " ms, expected at least the 1 s encoder delay",
                elapsed >= 800);
    }


    @Test
    public void testBlockedTrailerSectionWaitsOnStreamingPath()
            throws Exception {
        startHttp3Server(this::addTrailerEchoServlet);
        AbstractHttp3Protocol protocol =
                (AbstractHttp3Protocol) connector.getProtocolHandler();
        protocol.setQpackBlockedStreams(4);
        protocol.setAllowedTrailerHeaders("x-blocked-header");

        // The same blocked trailer, with a body beyond the pre-dispatch
        // buffering bound so the trailer section is completed and decoded
        // by the streaming read path instead.
        ByteBuffer encoder = ByteBuffer.allocate(64);
        Qpack.encodeIrp(encoder, 0x20, 5, 512);
        insertLiteral(encoder, "x-blocked-header", "unblocked-value");

        ByteBuffer trailers = ByteBuffer.allocate(16);
        Qpack.encodeIrp(trailers, 0, 8, 2);
        Qpack.encodeIrp(trailers, 0, 7, 0);
        Qpack.encodeIrp(trailers, 0x80, 6, 0);

        byte[] bodyBytes = new byte[70000];
        Arrays.fill(bodyBytes, (byte) 'a');
        String initial = buildFieldSection(":method", "POST", ":scheme",
                "https", ":authority", "127.0.0.1:" + port, ":path",
                "/trailerecho", "content-length", "70000");
        long start = System.currentTimeMillis();
        ClientOutput output = runClient(
                rawCommandWith("--encoder", b64(encoder),
                        "--encoder-after-request", "1.0",
                        "--headers", initial,
                        "--data", Base64.getEncoder().encodeToString(
                                bodyBytes),
                        "--trailers", b64(trailers),
                        "--timeout", "20",
                        "--wait", "1"),
                CLIENT_TIMEOUT_SECONDS);
        long elapsed = System.currentTimeMillis() - start;

        Assert.assertNull("A conformant blocked trailer must not fail the "
                        + "connection: " + output.getLines(),
                output.getConnectionError());
        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        String body = response.getBodyAsString();
        Assert.assertTrue("Expected the blocked trailer after unblocking, "
                        + "body was: " + body,
                body.contains("x-blocked-header=unblocked-value"));
        Assert.assertTrue("Response arrived after " + elapsed
                + " ms, expected at least the 1 s encoder delay",
                elapsed >= 800);
    }


    /*
     * Base64 of a flipped buffer's contents.
     */
    private static String b64(ByteBuffer buffer) {
        buffer.flip();
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }


    /*
     * Encoder instruction: Insert With Literal Name (RFC 9204 Section
     * 4.3.3, 01 H NameLen(5+)).
     */
    private static void insertLiteral(ByteBuffer target, String name,
            String value) {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        Qpack.encodeIrp(target, 0x40, 5, nameBytes.length);
        target.put(nameBytes);
        byte[] valueBytes = value.getBytes(StandardCharsets.UTF_8);
        Qpack.encodeIrp(target, 0, 7, valueBytes.length);
        target.put(valueBytes);
    }


    @Test
    public void testServerTrailerInvalidNamesDropped() throws Exception {
        startHttp3Server();

        // Response trailers built directly from the servlet-supplied trailer
        // map (setTrailerFields, unlike addHeader) bypass the container's
        // header-name filtering. A field whose name is not a valid token
        // (empty, contains a space) must be dropped rather than reaching
        // the QPACK encode path (where it used to abort the response mid
        // flight); the valid trailer and the body must still arrive.
        Http3Response response = get("/trailersInvalid");

        validateStatus(response, 200);
        Assert.assertEquals("body", response.getBodyAsString());
        Assert.assertEquals("valid",
                response.getTrailer("x-valid-trailer"));
    }


    private void addSecureServlet(Context ctxt) {
        Tomcat.addServlet(ctxt, "secure", new SecureServlet());
        ctxt.addServletMapping("/secure", "secure");
    }


    private static class SecureServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Create a session so the response carries the session cookie;
            // the container decides its Secure attribute from isSecure().
            req.getSession(true);
            resp.setContentType("text/plain");
            resp.getWriter().write(Boolean.toString(req.isSecure()));
        }
    }


    private void addTrailerReadyServlet(Context ctxt) {
        Tomcat.addServlet(ctxt, "trailerready", new TrailerReadyServlet());
        ctxt.addServletMapping("/trailerready", "trailerready");
    }


    private static class TrailerReadyServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Give a separately delivered trailer/FIN packet time to arrive
            // so the readiness check exercises the protocol-side trailer
            // reader rather than merely "no data yet".
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            StringBuilder body = new StringBuilder();
            body.append("ready=").append(req.isTrailerFieldsReady());
            try {
                req.getTrailerFields().forEach(
                        (name, value) -> body.append(';').append(name)
                                .append('=').append(value));
            } catch (IllegalStateException e) {
                body.append(";ISE");
            }
            resp.setContentType("text/plain");
            resp.getWriter().write(body.toString());
        }
    }


    private void addTrailerEchoServlet(Context ctxt) {
        Tomcat.addServlet(ctxt, "trailerecho", new TrailerEchoServlet());
        ctxt.addServletMapping("/trailerecho", "trailerecho");
    }


    private void addAsyncTrailerEchoServlet(Context ctxt) {
        Wrapper w = Tomcat.addServlet(ctxt, "asynctrailerecho",
                new AsyncTrailerEchoServlet());
        w.setAsyncSupported(true);
        ctxt.addServletMapping("/asynctrailerecho", "asynctrailerecho");
    }


    private void addAsyncTrailerReadyServlet(Context ctxt) {
        Wrapper w = Tomcat.addServlet(ctxt, "asynctrailerready",
                new AsyncTrailerReadyServlet());
        w.setAsyncSupported(true);
        ctxt.addServletMapping("/asynctrailerready", "asynctrailerready");
    }


    private static class AsyncTrailerEchoServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Suspend and complete from another thread so the request
            // really takes the async path: service() sees isAsync(),
            // returns LONG, and the stream concludes through
            // dispatchEndRequest(). The short delay keeps the suspension
            // observable while service() checks for async.
            AsyncContext asyncContext = req.startAsync();
            asyncContext.start(() -> {
                try {
                    // Reading the body to its end decodes the trailer
                    // section.
                    req.getInputStream().readAllBytes();
                    Thread.sleep(200);
                    resp.setContentType("text/plain");
                    resp.setCharacterEncoding("UTF-8");
                    resp.getWriter().write(
                            "ready=" + req.isTrailerFieldsReady());
                    asyncContext.complete();
                } catch (IOException | InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            });
        }
    }


    private void addCookieEchoServlet(Context ctxt) {
        Tomcat.addServlet(ctxt, "cookieecho", new CookieEchoServlet());
        ctxt.addServletMapping("/cookieecho", "cookieecho");
    }


    /**
     * Async servlet that reads the declared body and then waits for a
     * separately delivered trailer section before reporting the trailer
     * readiness and fields. The polling loop keeps the test independent of
     * exact network timings.
     */
    private static class AsyncTrailerReadyServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            AsyncContext asyncContext = req.startAsync();
            asyncContext.start(() -> {
                try {
                    req.getInputStream().readAllBytes();
                    long deadline = System.currentTimeMillis() + 5000;
                    while (!req.isTrailerFieldsReady() &&
                            System.currentTimeMillis() < deadline) {
                        Thread.sleep(50);
                    }
                    StringBuilder body = new StringBuilder();
                    body.append("ready=").append(req.isTrailerFieldsReady());
                    try {
                        req.getTrailerFields().forEach((name, value) -> body
                                .append(';').append(name).append('=')
                                .append(value));
                    } catch (IllegalStateException e) {
                        body.append(";ISE");
                    }
                    resp.setContentType("text/plain");
                    resp.setCharacterEncoding("UTF-8");
                    resp.getWriter().write(body.toString());
                    asyncContext.complete();
                } catch (IOException | InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            });
        }
    }


    private static class CookieEchoServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Reading the body to its end decodes the trailer section.
            req.getInputStream().readAllBytes();
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            StringBuilder body = new StringBuilder();
            body.append("header-cookie=").append(req.getHeader("cookie"));
            body.append(";ready=").append(req.isTrailerFieldsReady());
            req.getTrailerFields().forEach((name, value) -> body.append(
                    ";trailer-").append(name).append('=').append(value));
            resp.getWriter().write(body.toString());
        }
    }


    private static class TrailerEchoServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;


        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            doPost(req, resp);
        }


        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // The trailer fields are only available once the request body
            // has been fully read.
            req.getInputStream().readAllBytes();

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            StringBuilder body = new StringBuilder();
            body.append("ready=").append(req.isTrailerFieldsReady());
            req.getTrailerFields().forEach(
                    (name, value) -> body.append(';').append(name).append('=').append(value));
            resp.getWriter().write(body.toString());
        }
    }
}
