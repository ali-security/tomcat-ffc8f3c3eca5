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
package org.apache.coyote.http2;

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Test;

/*
 * CVE-2026-116830: During the initial connection the server expects a SETTINGS frame. A different frame type that is
 * also larger than the maximum frame size must trigger the (more serious) connection error immediately rather than a
 * stream error that leaves the server trying to read / swallow a payload it can never hold (blocking IO holds the
 * connection until the read timeout, async IO enters an endless read loop).
 */
public class TestHttp2InitialConnectionFrameValidation extends Http2TestBase {

    @Test
    public void testOversizedNonSettingsFrameAfterPreface() throws Exception {
        enableHttp2();
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();

        // Server settings
        parser.readFrame();
        Assert.assertEquals("0-Settings-[3]-[200]\n" + "0-Settings-End\n", output.getTrace());
        output.clearTrace();

        /*
         * The server must reject the frame immediately. Without the fix it waits for (blocking) or loops trying to
         * read (async) a payload that will never arrive so nothing is received before this timeout.
         */
        s.setSoTimeout(3000);

        // Client preface followed by a PING frame header (not SETTINGS) declaring a payload far larger than the
        // maximum frame size. The payload is never sent.
        os.write(Http2Parser.CLIENT_PREFACE_START);
        byte[] pingHeader = new byte[9];
        ByteUtil.setThreeBytes(pingHeader, 0, 0xFFFFFF);
        pingHeader[3] = FrameType.PING.getIdByte();
        // Flags 0, stream 0
        os.write(pingHeader);
        os.flush();

        /*
         * Expect the connection to be closed promptly. Depending on the I/O mode the server either sends a GOAWAY
         * (async) or just closes the connection (blocking, the preface failure is reported as a ProtocolException).
         */
        try {
            parser.readFrame();
            String trace = output.getTrace();
            Assert.assertTrue(trace, trace.startsWith("0-Goaway-["));
        } catch (SocketTimeoutException ste) {
            Assert.fail("Server did not reject the oversized frame during the initial connection");
        } catch (IOException ioe) {
            // Connection closed by the server - expected for blocking I/O
        }
    }
}
