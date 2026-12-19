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
package org.apache.coyote;

import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * Output buffer. This class is used internally by the protocol implementation. All writes from higher level code should
 * happen via Response.doWrite().
 */
public interface OutputBuffer {

    /**
     * Write the given data to the response. The caller owns the chunks.
     *
     * @param chunk data to write
     *
     * @return The number of bytes written which may be less than available in the input chunk
     *
     * @throws IOException an underlying I/O error occurred
     */
    int doWrite(ByteBuffer chunk) throws IOException;


    /**
     * Marks the beginning of a logical application write. Protocols that queue non-blocking output may use this
     * boundary to treat all frames produced by one application write as a unit even when the connector splits the
     * write into several {@link #doWrite(ByteBuffer)} calls. Implementations that do not need this information may
     * ignore it. The default implementation is a NO-OP.
     */
    default void startWriteBatch() {
        // NO-OP
    }


    /**
     * Marks the end of a logical application write previously started with {@link #startWriteBatch()}. The default
     * implementation is a NO-OP.
     *
     * @throws IOException If finalizing the write reveals a terminal output failure
     */
    default void endWriteBatch() throws IOException {
        // NO-OP
    }


    /**
     * Bytes written to the underlying socket. This includes the effects of chunking, compression, etc.
     *
     * @return Bytes written for the current request
     */
    long getBytesWritten();
}
