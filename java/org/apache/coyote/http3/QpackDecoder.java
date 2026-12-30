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

import java.nio.ByteBuffer;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.res.StringManager;


/**
 * QPACK decoder per RFC 9204.
 * <p>
 * The decoder consumes encoder instructions from the encoder stream, decodes
 * field sections received on request streams (request headers and trailers)
 * and maintains the dynamic table. It does not write the decoder stream
 * itself. Section Acknowledgment
 * and Stream Cancellation instructions are queued by the processor through
 * the connection manager's {@code note*} methods when it acknowledges or
 * abandons a field section. Insert Count Increment instructions are not
 * requested by the decoder at all: the connection manager derives the
 * increment from {@link #getTotalInserts()} in its decoder-stream flush. The
 * manager writes and flushes all three instruction types. Unlike HPACK, QPACK
 * uses out-of-band dynamic table management.
 */
public class QpackDecoder {

    private static final Log log = LogFactory.getLog(QpackDecoder.class);
    private static final StringManager sm = StringManager.getManager(QpackDecoder.class);

    private static final int INITIAL_RING_BUFFER_SIZE = 10;

    /**
     * Receives decoded headers.
     */
    public interface HeaderEmitter {
        /**
         * Called once for each decoded field line, in field-section order.
         *
         * @param name  The decoded field name (ISO-8859-1 characters)
         * @param value The decoded field value (ISO-8859-1 characters)
         *
         * @throws QpackException If the field section cannot be decoded
         * @throws Http3Exception If the field line is outside the limits or
         *         malformed at the HTTP message layer
         */
        void emitHeader(String name, String value) throws QpackException, Http3Exception;
    }


    /**
     * Dynamic table stored as a ring array indexed by absolute insert index
     * (RFC 9204 Section 3.2.4): the entry with absolute index {@code a} lives
     * at slot {@code a % dynamicTable.length}. Entries are inserted with a
     * strictly increasing absolute index and evicted oldest-first, so the
     * live entries always occupy a contiguous range of absolute indices and
     * their slots never collide while the array holds at least
     * {@link #dynamicTableEntryCount} slots. A reference resolves in O(1) with no
     * per-reference copying (compare the former ArrayDeque-based lookup).
     */
    private Qpack.HeaderField[] dynamicTable = new Qpack.HeaderField[INITIAL_RING_BUFFER_SIZE];

    /**
     * Current memory size of the dynamic table.
     */
    private long currentTableSize = 0;

    /**
     * Maximum table size (soft limit; the encoder may change it up to the
     * hard limit with a Set Dynamic Table Capacity instruction).
     */
    private int maxTableSize;

    /**
     * Hard limit on table size.
     */
    private final int maxTableSizeHard;

    /**
     * Total number of entries inserted into the dynamic table so far
     * (never decremented on eviction). Per RFC 9204 Section 3.2.4, the
     * i-th inserted entry (0-based) has absolute index i. Volatile because
     * it may be read outside the decoder's monitor: the connection manager's
     * decoder-stream flush derives the Insert Count Increment from it
     * (Http3ConnectionManager.flushPendingDecoderInstructions).
     */
    private volatile long totalInserts = 0;

    /**
     * Set when the connection owning this decoder is closed. Blocked stream
     * waits must stop instead of waiting for inserts that can no longer
     * arrive. Volatile for visibility across the decoder and wait monitors.
     */
    private volatile boolean closed = false;

    /**
     * Base value of the field section currently being decoded, in dynamic
     * table absolute index units (RFC 9204 Section 4.5.1.2). Long because
     * RFC 9204 Section 3.2.4's abstract absolute index space is unbounded
     * (TotalNumberOfInserts never decreases) and this standalone decoder API
     * supports that range; the current Tomcat connector's per-connection
     * QPACK instruction budget ({@code MAX_QPACK_INSTRUCTIONS = 262,144})
     * bounds practical lifetime inserts well below 2^31. -1 when not decoding
     * a field section (e.g. while processing encoder instructions).
     */
    private long currentBase = -1;

    /**
     * Number of live entries currently in the dynamic table. The byte size is
     * tracked separately by {@link #currentTableSize}.
     */
    private int dynamicTableEntryCount = 0;

    /**
     * Maximum number of headers.
     */
    private int maxHeaderCount = 100;

    /**
     * Maximum total header size.
     */
    private int maxHeaderSize = 8 * 1024;

    private int headerCount = 0;
    private long headerSize = 0;

    /*
     * Whether the cookie header has been counted for the current field
     * section. Cookie field lines are split for compression efficiency
     * (RFC 9114 Section 4.2.1) and re-joined at the boundary, so only the
     * first occurrence is counted against maxHeaderCount - same accounting
     * as HTTP/2's HpackDecoder.
     */
    private boolean countedCookie = false;

    /**
     * Required Insert Count of the field section currently being decoded
     * (RFC 9204 Section 4.5.1), or -1 when not decoding a field section
     * (e.g. while processing encoder instructions). Used to enforce the
     * RFC 9204 Section 2.2.3 validation on dynamic table references. Long
     * for the same reason as {@link #currentBase}.
     */
    private long currentRic = -1;

    /*
     * Monitor used by request streams waiting for dynamic table inserts. It is
     * independent of the decoder monitor so close() can wake them without
     * waiting for an active field-section decode.
     */
    private final Object blockedWaitMonitor = new Object();


    /**
     * Creates a decoder with the RFC 9204 Section 3.2.2 initial dynamic table
     * capacity of zero and the default maximum table capacity. The encoder
     * must send a Set Dynamic Table Capacity instruction before inserting
     * entries.
     */
    public QpackDecoder() {
        this(0, Qpack.DEFAULT_TABLE_SIZE);
    }


    /**
     * Creates a QPACK decoder with a configurable hard limit on the dynamic
     * table size.
     *
     * @param maxTableSize     The initial (soft) table capacity. May be
     *                         reduced by the peer's Set Dynamic Table
     *                         Capacity instruction (RFC 9204 Section 4.3.1).
     *                         Must be between zero and
     *                         {@code maxTableSizeHard}.
     * @param maxTableSizeHard The hard limit on the table capacity. A Set
     *                         Dynamic Table Capacity instruction that
     *                         exceeds this limit is a connection error.
     *                         Typically the connector's
     *                         {@code qpackMaxTableCapacity} setting. Must
     *                         not be negative.
     *
     * @throws IllegalArgumentException If either value is negative or the
     *                                  initial capacity exceeds the hard
     *                                  limit (RFC 9204 Section 3.2.3)
     */
    public QpackDecoder(int maxTableSize, int maxTableSizeHard) {
        if (maxTableSize < 0 || maxTableSizeHard < 0 ||
                maxTableSize > maxTableSizeHard) {
            throw new IllegalArgumentException(sm.getString(
                    "qpackdecoder.invalidTableCapacity",
                    Integer.valueOf(maxTableSize),
                    Integer.valueOf(maxTableSizeHard)));
        }
        this.maxTableSizeHard = maxTableSizeHard;
        this.maxTableSize = maxTableSize;
    }


    /**
     * Decodes a prefixed integer (iRP) per RFC 9204 Section 4.1.1 (the
     * RFC 7541 Section 5.1 format), narrowed to {@code int}. The low n bits
     * of the given first byte hold the prefix; the remaining high bits encode
     * the enclosing instruction/representation type or flags (for example the
     * T/N/H bits of a field-line representation). If the prefix is all ones,
     * the excess is encoded as 7-bit groups, least significant group first
     * (RFC 7541 Section 5.1 Figure 3), with the high bit as continuation
     * flag.
     * <p>
     * This narrowing shim is used for the int-bounded values of this
     * decoder: literal name lengths on both the encoder and request streams,
     * the Set Dynamic Table Capacity value, and the table indexes of encoder
     * instructions (Insert with Name Reference and Duplicate). String value
     * lengths are bounded by the same rule inside {@link Qpack#decodeString}.
     * A value above {@code Integer.MAX_VALUE} is reported as a QPACK
     * implementation-limit failure (RFC 9204 Section 7.4; the caller scopes
     * it to a stream or connection error according to the stream the
     * instruction arrived on).
     * <p>
     * Field-section table indexes and the Encoded Insert Count are decoded to
     * {@code long} instead (see decodeFieldIndex() and the prefix decoder): a
     * value above {@code Integer.MAX_VALUE} there is an invalid reference or an
     * impossible Encoded Insert Count, i.e. a connection error (RFC 9204
     * Sections 2.2.3, 3.1 and 4.5.1.1), not the RFC 9204 Section 7.4
     * value-too-large error. The Delta Base is also decoded as a {@code long}
     * (up to the 62-bit iRP domain) and may legitimately exceed
     * {@code Integer.MAX_VALUE} for a section with no dynamic references; a
     * Delta Base beyond the iRP domain or an overlong encoding remains
     * stream-scoped on a request stream as a value-too-large/
     * integer-encoding-limit error.
     *
     * @param buffer    Buffer to read continuation bytes from
     * @param n         Prefix size in bits (1-8)
     * @param firstByte First byte, already consumed from the buffer
     * @return The decoded integer, or -1 if more data is needed
     * @throws QpackException If the integer exceeds the maximum permitted value
     */
    private static int decodeIrpIntRest(ByteBuffer buffer, int n, int firstByte) throws QpackException {
        long value = Qpack.decodeIrp(buffer, n, firstByte);
        if (value == -1) {
            return -1;
        }
        if (value > Integer.MAX_VALUE) {
            // RFC 9204 Section 7.4 - see QpackValueTooLargeException.
            throw new QpackValueTooLargeException(
                    sm.getString("qpack.integerOverflow",
                            Long.valueOf(value),
                            Long.valueOf(Integer.MAX_VALUE)),
                    value, Integer.MAX_VALUE);
        }
        return (int) value;
    }


    /*
     * Decodes a field-line table index. Unlike an implementation-limit
     * literal length, a table index that cannot even be represented in the
     * 62-bit iRP domain is an invalid reference, not a stream-scoped
     * value-too-large error: RFC 9204 Sections 3.1 and 2.2.3 require a
     * connection error, matching the invalid-index handling for representable
     * values. The same applies to the Required Insert Count prefix (Section
     * 4.5.1.1), handled separately in decodeHeaderBlockInternal().
     */
    private static long decodeFieldIndex(ByteBuffer buffer, int n, int firstByte)
            throws QpackException {
        try {
            return Qpack.decodeIrp(buffer, n, firstByte);
        } catch (QpackIntegerEncodingLimitException e) {
            // An overlong encoding of an index is an implementation limit on
            // the encoded length (RFC 9204 Section 7.4), not an invalid
            // reference: the decoder never learns the represented value. Let
            // it reach the processor as a stream-scoped decompression
            // failure.
            throw e;
        } catch (QpackValueTooLargeException e) {
            // The encoded value is beyond the 62-bit iRP domain, so it is an
            // invalid reference (RFC 9204 Sections 2.2.3 and 3.1).
            throw new QpackException(
                    sm.getString("qpackdecoder.indexTooLarge"), e);
        }
    }


    /**
     * Processes an encoder instruction from the encoder stream.
     * Per RFC 9204 Section 4.3, encoder instructions use prefixes:
     *   001 = Set Dynamic Table Capacity (Section 4.3.1)
     *   1   = Insert with Name Reference (Section 4.3.2)
     *   01  = Insert with Literal Name (Section 4.3.3)
     *   000 = Duplicate (Section 4.3.4)
     * <p>
     * This decoder instance is shared by all request streams of a QUIC
     * connection and may be invoked concurrently from different worker
     * threads, so instruction processing and header block decoding are
     * mutually exclusive.
     * <p>
     * On return the buffer position is past the consumed instruction. If the
     * instruction is incomplete the position is restored to where the
     * instruction started, so the caller can retain the bytes and re-invoke
     * this method with more data; a zero-progress return therefore means
     * "incomplete, retain". The decoder mutates no state on an incomplete
     * instruction.
     *
     * @param buffer The buffer containing the instruction; on return its
     *               position reflects the contract above
     * @throws QpackException If the instruction is invalid
     */
    public synchronized void processInstruction(ByteBuffer buffer) throws QpackException {
        if (buffer.remaining() < 1) {
            return;
        }
        if (maxTableSizeHard == 0) {
            // RFC 9204 Section 3.2.3: when the maximum table capacity is
            // zero, the encoder MUST NOT insert entries and MUST NOT send any
            // encoder instructions. Any such instruction is therefore an
            // encoding error, including the otherwise-valid Set Dynamic
            // Table Capacity instruction with capacity zero.
            throw new QpackException(
                    sm.getString("qpackdecoder.encoderInstructionZeroCapacity"));
        }

        int sp = buffer.position();
        int firstByte = buffer.get() & 0xFF;

        // RFC 9204 Section 4.3: Encoder Instructions. The branches test
        // disjoint masks, so the order of the checks carries no meaning;
        // the capacity instruction is simply tested first, mirroring the
        // RFC's enumeration order.
        if ((firstByte & 0xE0) == 0x20) {
            // 001xxxxx: Set Dynamic Table Capacity (Section 4.3.1)
            // 001 + iRP(m=5) capacity
            int capacity = decodeIrpIntRest(buffer, 5, firstByte);
            if (capacity == -1) {
                buffer.position(sp);
                return;
            }
            if (capacity > maxTableSizeHard) {
                throw new QpackException(sm.getString("qpackdecoder.tableSizeExceeded",
                        Integer.valueOf(capacity), Integer.valueOf(maxTableSizeHard)));
            }
            maxTableSize = capacity;
            evictToSize(capacity);
        } else if ((firstByte & 0x80) == 0x80) {
            // 1 T iRP(m=6): Insert with Name Reference (Section 4.3.2)
            // Bit 7=1 (type), bit 6=T, bits 5-0=Index (iRP m=6)
            boolean isStatic = (firstByte & 0x40) != 0;
            int nameIndex = decodeIrpIntRest(buffer, 6, firstByte);
            if (nameIndex == -1) {
                buffer.position(sp);
                return;
            }
            String value = Qpack.decodeString(buffer,
                    (int) Math.min(Integer.MAX_VALUE, encodedLiteralBudget(0)));
            if (value == null) {
                buffer.position(sp);
                return;
            }
            String name;
            if (isStatic) {
                if (nameIndex >= Qpack.STATIC_TABLE_LENGTH) {
                    // RFC 9204 Section 3.1: an invalid static table index
                    // received on the encoder stream is a distinct condition
                    // from an unknown instruction type.
                    throw new QpackException(sm.getString("qpackdecoder.invalidIndex", Integer.valueOf(nameIndex)));
                }
                name = Qpack.staticTableEntry(nameIndex).name;
            } else {
                // Per RFC 9204 Section 3.2.5, in encoder instructions a
                // relative index of 0 refers to the most recently inserted
                // entry: absolute = totalInserts - 1 - relativeIndex.
                long absoluteIndex = totalInserts - 1 - nameIndex;
                name = getDynamicEntryByAbsolute(absoluteIndex).name;
            }
            addToDynamicTable(name, value);
        } else if ((firstByte & 0xC0) == 0x40) {
            // 01xxxxxx: Insert with Literal Name (Section 4.3.3)
            // 01 H + 5-bit prefix name length, then name bytes, then value string
            // H is bit 5 of the byte (bit 2 in Figure 7)
            boolean huffman = (firstByte & 0x20) != 0;
            int nameLen = decodeIrpIntRest(buffer, 5, firstByte);
            if (nameLen == -1) {
                buffer.position(sp);
                return;
            }
            long nameBudget = encodedLiteralBudget(0);
            if (nameLen > nameBudget) {
                // The declared name alone can never be part of an entry
                // that fits the dynamic table (see encodedLiteralBudget()).
                // Fail the connection instead of retaining the partial
                // instruction across reads forever.
                throw new QpackException(sm.getString("qpack.stringTooLong",
                        Integer.valueOf(nameLen), Long.valueOf(nameBudget)));
            }
            if (buffer.remaining() < nameLen) {
                buffer.position(sp);
                return;
            }
            // Preflight the value string before decoding the literal name.
            // If the value is incomplete, the instruction must be rewound
            // without decoding the name again on the next read: otherwise a
            // peer can trickle the value one byte at a time to make the
            // retained name prefix be decoded quadratically.
            ByteBuffer valueView = buffer.duplicate();
            valueView.position(valueView.position() + nameLen);
            String value = Qpack.decodeString(valueView,
                    (int) Math.min(Integer.MAX_VALUE,
                            encodedLiteralBudget(nameLen)));
            if (value == null) {
                buffer.position(sp);
                return;
            }
            StringBuilder nameSb = new StringBuilder(nameLen);
            if (huffman) {
                QpackHuffman.decode(buffer, nameLen, nameSb);
            } else {
                Qpack.decodeRawLiteral(buffer, nameLen, nameSb);
            }
            // valueView consumed the value string; advance the original
            // buffer past both the name and value bytes.
            buffer.position(valueView.position());
            addToDynamicTable(nameSb.toString(), value);
        } else if ((firstByte & 0xE0) == 0x00) {
            // 000xxxxx: Duplicate (Section 4.3.4)
            // 000 + iRP(m=5) relative index
            int relIndex = decodeIrpIntRest(buffer, 5, firstByte);
            if (relIndex == -1) {
                buffer.position(sp);
                return;
            }
            // Duplicate always references the dynamic table (RFC 9204 Section 4.3.4).
            // Per RFC 9204 Section 3.2.5, a relative index of 0 in encoder
            // instructions refers to the most recently inserted entry.
            long absoluteIndex = totalInserts - 1 - relIndex;
            Qpack.HeaderField entry = getDynamicEntryByAbsolute(absoluteIndex);
            addToDynamicTable(entry.name, entry.value);
        }
    }


    private void addToDynamicTable(String name, String value) throws QpackException {
        long entrySize = Qpack.entrySize(name, value);
        if (entrySize > maxTableSize) {
            // Per RFC 9204 Section 3.2.2, an entry larger than the dynamic
            // table capacity is a connection error of type
            // QPACK_ENCODER_STREAM_ERROR.
            throw new QpackException(sm.getString("qpackdecoder.entryTooLarge",
                    Long.valueOf(entrySize), Integer.valueOf(maxTableSize)));
        }

        while (currentTableSize + entrySize > maxTableSize) {
            if (dynamicTableEntryCount == 0) {
                break;
            }
            evictOldest();
        }

        ensureCapacity(dynamicTableEntryCount + 1);
        Qpack.HeaderField entry = new Qpack.HeaderField(name, value);
        // The next insert takes absolute index totalInserts (RFC 9204
        // Section 3.2.4); its slot is fixed by the modulo once the array is
        // large enough to hold it alongside every live entry.
        dynamicTable[slot(totalInserts)] = entry;
        currentTableSize += entrySize;
        dynamicTableEntryCount++;
        totalInserts++;
        // Wake any request stream blocked waiting for this insert
        // (RFC 9204 Section 2.1.2). The decoder monitor remains held by the
        // caller, while the independent wait monitor lets close() notify
        // waiters without waiting for an active field-section decode.
        notifyAll();
        synchronized (blockedWaitMonitor) {
            blockedWaitMonitor.notifyAll();
        }
    }


    /*
     * Removes the oldest live entry (smallest absolute index, i.e. total
     * inserts minus the number of live entries). The caller must ensure at
     * least one entry is live.
     */
    private void evictOldest() {
        long oldestAbsolute = totalInserts - dynamicTableEntryCount;
        int slot = slot(oldestAbsolute);
        Qpack.HeaderField removed = dynamicTable[slot];
        dynamicTable[slot] = null;
        currentTableSize -= Qpack.entrySize(removed.name, removed.value);
        dynamicTableEntryCount--;
    }


    private void evictToSize(int maxSize) {
        while (currentTableSize > maxSize && dynamicTableEntryCount > 0) {
            evictOldest();
        }
    }


    /*
     * Grows the ring array so it can hold at least minSlots live entries
     * without slot collisions. Because live entries occupy a contiguous
     * range of absolute indices, each is re-placed at its absolute index
     * modulo the new length.
     */
    private void ensureCapacity(int minSlots) {
        if (minSlots <= dynamicTable.length) {
            return;
        }
        int newLength = dynamicTable.length;
        while (newLength < minSlots) {
            newLength = newLength * 2;
        }
        Qpack.HeaderField[] newTable = new Qpack.HeaderField[newLength];
        long oldestAbsolute = totalInserts - dynamicTableEntryCount;
        for (long absolute = oldestAbsolute; absolute < totalInserts; absolute++) {
            newTable[(int) (absolute % newLength)] = dynamicTable[(int) (absolute % dynamicTable.length)];
        }
        dynamicTable = newTable;
    }


    private int slot(long absoluteIndex) {
        return (int) (absoluteIndex % dynamicTable.length);
    }


    /*
     * The maximum combined encoded (wire) length of the name and value
     * string literals of an insert instruction that could still describe a
     * legal entry, minus the name's already-known encoded length. Encoder
     * instructions are re-assembled across stream reads, so a declared
     * length above this bound can never complete from the bytes the read
     * buffer retains and must fail the connection rather than stall the
     * stream. The bound is a superset of every legal entry: an entry's size
     * is 32 plus the decoded byte length of name and value (RFC 9204 Section
     * 3.2.1; this decoder represents each decoded wire byte as one
     * ISO-8859-1 char, so the Java string length is that byte length);
     * Huffman-decoded characters consume at most 30 bits each (the
     * longest code of the RFC 7541 Appendix B table, QpackHuffman), so N
     * decoded characters occupy at most 30N/8 = 15N/4 encoded bytes plus
     * one partial trailing byte per string, raw literals use exactly one
     * byte per character, so a legal entry's combined encoded length is at
     * most 15/4 times the size budget plus a small padding allowance:
     * ceil(30N/8) + ceil(30M/8) <= (30(N+M) + 14) / 8 <= 15S/4 + 2 for
     * N+M <= S. Based on the hard (advertised) capacity, which is stable
     * across Set Dynamic Table Capacity rewinds of a partial instruction;
     * entries too large for the current (soft) capacity are still rejected
     * by addToDynamicTable once fully parsed.
     */
    private long encodedLiteralBudget(int nameEncodedLength) {
        long sizeBudget = (long) maxTableSizeHard - 32;
        if (sizeBudget <= 0) {
            // No literal can fit: only zero-length strings are even worth
            // completing, and the full parse still checks the real size.
            return 0;
        }
        return Math.max(0, sizeBudget * 15 / 4 + 2 - nameEncodedLength);
    }


    /**
     * Resolves a dynamic table absolute index (0-based insertion order,
     * RFC 9204 Section 3.2.4) to a table entry.
     *
     * @param absolute The absolute index of the entry
     * @return The referenced entry
     * @throws QpackBlockedException If the entry has not been inserted yet
     *         (RFC 9204 Section 2.2.1: the field section is blocked, this
     *         is not an error). Defensive only: this private primitive is
     *         unreachable from all current callers via this branch - the
     *         field-section prefix check blocks a section whose declared
     *         Required Insert Count exceeds the decoder's insert count before
     *         any field line is decoded, references at or above that count are
     *         rejected by the guard above, and encoder/decoder-instruction
     *         lookups always resolve indexes below {@code totalInserts}.
     * @throws QpackException If the reference is invalid (negative index or
     *         reference to an evicted entry)
     */
    private Qpack.HeaderField getDynamicEntryByAbsolute(long absolute) throws QpackException {
        if (absolute < 0) {
            // Per RFC 9204 Section 2.2.3, an invalid reference to the
            // dynamic table is a connection error of type
            // QPACK_DECOMPRESSION_FAILED (or QPACK_ENCODER_STREAM_ERROR
            // when the reference is in an encoder instruction).
            throw new QpackException(sm.getString("qpackdecoder.dynamicTableIndexInvalid"));
        }
        // Per RFC 9204 Section 2.2.3, a field line reference to a dynamic
        // table entry with an absolute index greater than or equal to the
        // declared Required Insert Count is a connection error of type
        // QPACK_DECOMPRESSION_FAILED.
        if (currentRic >= 0 && absolute >= currentRic) {
            throw new QpackException(sm.getString("qpackdecoder.dynamicTableIndexInvalid"));
        }
        if (absolute >= totalInserts) {
            // The entry has not been inserted yet. Per RFC 9204
            // Section 2.2.1, the stream is blocked until the entry is
            // inserted; this is not an error. Guard the required-count
            // addition against a defensive caller passing Long.MAX_VALUE.
            long requiredInsertCount = absolute == Long.MAX_VALUE ?
                    Long.MAX_VALUE : absolute + 1L;
            throw new QpackBlockedException(requiredInsertCount);
        }
        // The entry has been inserted. It is live unless its absolute index
        // precedes the oldest live entry (totalInserts minus the live count),
        // in which case it has been evicted. Per RFC 9204 Section 2.2.3 a
        // reference to an evicted entry is a connection error of type
        // QPACK_DECOMPRESSION_FAILED.
        if (absolute < totalInserts - dynamicTableEntryCount) {
            throw new QpackException(sm.getString("qpackdecoder.dynamicTableIndexInvalid"));
        }
        // O(1) ring-array access: the live absolute index maps directly to its
        // slot. A null here would mean the live-range invariant was violated,
        // which the contiguous-range eviction/insert logic makes unreachable;
        // it is defended against to keep a bad reference an error, not an NPE.
        Qpack.HeaderField entry = dynamicTable[slot(absolute)];
        if (entry == null) {
            throw new QpackException(sm.getString("qpackdecoder.dynamicTableIndexInvalid"));
        }
        return entry;
    }


    /**
     * Decodes a header block from a request/response stream.
     * Per RFC 9204 Section 4.5, field line representations:
     *   1xxxxxxx = Indexed Field Line (Section 4.5.2)
     *   01xxxxxx = Literal Field Line with Name Reference (Section 4.5.4)
     *   001xxxxx = Literal Field Line with Literal Name (Section 4.5.6)
     *   0001xxxx = Indexed Field Line with Post-Base Index (Section 4.5.3)
     *   0000xxxx = Literal Field Line with Post-Base Name Reference (Section 4.5.5)
     *
     * This decoder instance is shared by all request streams of a QUIC
     * connection and may be invoked concurrently from different worker
     * threads, so header block decoding and instruction processing are
     * mutually exclusive. The transport thread that reads the client's
     * QPACK encoder stream acquires the same monitor (see
     * {@link #processInstruction(ByteBuffer)}), so a field section decode
     * head-of-line blocks instruction processing for its duration. A decode is
     * bounded by the applicable per-section count/size limits (the configured
     * limits for this two-argument overload, the explicit per-call limits for
     * the four-argument overload including trailer limits) and, where
     * applicable, the buffered frame-length cap ({@code MAX_FRAME_LENGTH}).
     * This is a known, bounded trade-off of processing encoder stream data
     * inline on the transport thread.
     *
     * <p>
     * Error handling contract (RFC 9204 Section 6):
     * </p>
     * <ul>
     * <li>{@link QpackBlockedException}: the field section requires dynamic
     * table entries that have not been inserted yet (RFC 9204
     * Section 2.2.1). This is not an error. A conformant decoder MAY block
     * the stream until {@link #getTotalInserts()} reaches or exceeds
     * {@link QpackBlockedException#getRequiredInsertCount()}; it fails the
     * connection with {@code H3_QPACK_DECOMPRESSION_FAILED} otherwise
     * (RFC 9204 Section 2.2.1). Blocking is opt-in via the
     * {@code qpackBlockedStreams} property of {@code AbstractHttp3Protocol} (which
     * also drives the advertised {@code QPACK_BLOCKED_STREAMS} value); with
     * the default of 0 the caller fails the connection.</li>
     * <li>{@link QpackException}: a fatal QPACK error (invalid reference,
     * invalid static table index, impossible Encoded Insert Count, Huffman
     * decode failure). Per RFC 9204 Sections 2.2.3, 3.1 and 4.5.1.1 the
     * caller MUST fail the whole connection with
     * {@code H3_QPACK_DECOMPRESSION_FAILED} (0x0200), not just the stream,
     * because this decoder is shared by all streams of the connection.</li>
     * <li>{@link QpackValueTooLargeException}: a value larger than this
     * implementation is able to decode (RFC 9204 Section 7.4). On a
     * request stream the caller MUST treat it as a stream error of type
     * {@code QPACK_DECOMPRESSION_FAILED}; on the encoder or decoder
     * stream it remains a connection error of the appropriate type.</li>
     * <li>{@link Http3Exception}: size-limit violations on the request
     * stream (decoded field section exceeds the advertised
     * {@code max_field_section_size} or header count; RFC 9114
     * Section 4.2.2 makes rejecting an oversized section optional without
     * mandating an error code, and this connector treats it as a
     * malformed message). The caller fails only the affected stream with
     * the error carried by the exception ({@code H3_MESSAGE_ERROR}),
     * matching the HTTP/2 connector's limit handling.</li>
     * </ul>
     *
     * <p>
     * The size/count limits applied are this instance's configured fields
     * (see {@link #setMaxHeaderCount(int)} / {@link #setMaxHeaderSize(int)}).
     * Production field-section decodes do not use this overload: they pass
     * per-section limits through the four-argument overload below, which
     * temporarily overrides (and then restores) the instance fields.
     *
     * <p>
     * Incomplete input handling: if the field-section prefix is incomplete,
     * the buffer position is restored to where the block started (no bytes
     * consumed). If a field line is incomplete, the position is restored to
     * the start of that field line; field lines decoded before it remain
     * consumed. Callers detect a truncated section by checking
     * {@code buffer.hasRemaining()} after the call; a zero-length buffer
     * (position == limit, no prefix bytes at all) is not reported as
     * truncated by that check and must be rejected by the caller before
     * invoking the decoder.
     * <p>
     * {@link QpackBlockedException} handling: when blocked at the field-section
     * prefix (the only reachable case), the buffer position is restored to the
     * start of the field section before the exception is thrown, so a caller
     * that waits for the required inserts can retry with the retry overload
     * and the original exception. The exception carries the prefix context,
     * so later inserts cannot change the wrap reconstruction on that retry.
     *
     * @param buffer The buffer containing the header block
     * @param emitter The callback invoked for each decoded header field
     * @throws QpackException If decoding fails
     * @throws Http3Exception If a size/count limit is exceeded
     */
    public synchronized void decodeHeaderBlock(ByteBuffer buffer, HeaderEmitter emitter) throws QpackException, Http3Exception {
        decodeHeaderBlockInternal(buffer, emitter, null);
    }


    /**
     * Decodes a field section applying the given size/count limits for the
     * duration of this call only.
     * <p>
     * The decoder instance is shared by all streams of an HTTP/3 connection
     * and field sections are decoded concurrently on per-stream worker
     * threads. Limits that differ per field section (a trailer section is
     * checked against the connector's trailer limits, request headers
     * against the header limits) must therefore travel with the decode call
     * rather than be written to the shared instance from outside the monitor
     * (which would race with concurrent decodes). The limits are applied
     * under the decoder monitor and restored on exit, so a concurrent
     * decode either sees its own limits or waits for the monitor.
     *
     * <p>
     * Incomplete input and blocked-section handling is the same as for
     * {@link #decodeHeaderBlock(ByteBuffer, HeaderEmitter)}: an incomplete
     * prefix leaves the whole block unconsumed, an incomplete field line
     * leaves that line unconsumed, a {@link QpackBlockedException} leaves the
     * buffer at the block start, and callers detect truncation with
     * {@code buffer.hasRemaining()}. As for the two-argument overload, a
     * zero-length buffer is not reported as truncated by that check and must
     * be rejected by the caller before invoking the decoder.
     *
     * @param buffer          The buffer containing the header block
     * @param emitter         The callback invoked for each decoded header
     *                        field
     * @param maxHeaderCount  Maximum header count for this field section, or
     *                        a negative value for no limit
     * @param maxHeaderSize   Maximum total header size for this field
     *                        section, or a negative value for no limit
     *
     * @throws QpackException If decoding fails
     * @throws Http3Exception If a size/count limit is exceeded
     */
    public synchronized void decodeHeaderBlock(ByteBuffer buffer, HeaderEmitter emitter,
            int maxHeaderCount, int maxHeaderSize) throws QpackException, Http3Exception {
        decodeHeaderBlock(buffer, emitter, maxHeaderCount, maxHeaderSize, null);
    }


    /**
     * Retries a field section after a {@link QpackBlockedException}. The
     * exception must come from the immediately preceding decode of the same
     * buffer. Its prefix context is used only when it matches the prefix read
     * on this call; otherwise the Required Insert Count is reconstructed
     * normally.
     *
     * @param buffer          The buffer containing the header block
     * @param emitter         The callback invoked for each decoded header field
     * @param maxHeaderCount  Maximum header count for this field section, or
     *                        a negative value for no limit
     * @param maxHeaderSize   Maximum total header size for this field
     *                        section, or a negative value for no limit
     * @param retry           The blocked exception from the preceding decode
     * @throws QpackException If decoding fails
     * @throws Http3Exception If a size/count limit is exceeded
     */
    public synchronized void decodeHeaderBlock(ByteBuffer buffer, HeaderEmitter emitter,
            int maxHeaderCount, int maxHeaderSize, QpackBlockedException retry)
            throws QpackException, Http3Exception {
        int savedHeaderCount = this.maxHeaderCount;
        int savedHeaderSize = this.maxHeaderSize;
        this.maxHeaderCount = maxHeaderCount;
        this.maxHeaderSize = maxHeaderSize;
        try {
            decodeHeaderBlockInternal(buffer, emitter, retry);
        } finally {
            this.maxHeaderCount = savedHeaderCount;
            this.maxHeaderSize = savedHeaderSize;
        }
    }


    private void decodeHeaderBlockInternal(ByteBuffer buffer, HeaderEmitter emitter,
            QpackBlockedException retry) throws QpackException, Http3Exception {
        headerCount = 0;
        headerSize = 0;
        countedCookie = false;

        int blockStart = buffer.position();
        QpackBlockedException.RetryContext retryContext =
                retry == null ? null : retry.getRetryContext();

        // RFC 9204 Section 4.5.1: Encoded Field Section Prefix
        // Required Insert Count (iRP m=8), then Sign bit (S) + Delta Base (iRP m=7)
        // A value beyond the 62-bit iRP domain cannot have been produced by
        // a conformant encoder: RFC 9204 Section 4.5.1.1 requires a
        // connection error, not the stream-scoped value-too-large error
        // used for oversized implementation-limit literals.
        long encodedInsertCount;
        try {
            encodedInsertCount = Qpack.decodeIrp(buffer, 8);
        } catch (QpackIntegerEncodingLimitException e) {
            // An overlong encoding of the Encoded Insert Count is an
            // implementation limit on the encoded length (RFC 9204
            // Section 7.4), not an impossible count: the value it represents
            // is never decoded. Leave it stream-scoped.
            throw e;
        } catch (QpackValueTooLargeException e) {
            // A value beyond the 62-bit iRP domain could not have been
            // produced by a conformant encoder (RFC 9204 Section 4.5.1.1).
            throw new QpackException(
                    sm.getString("qpackdecoder.encodedInsertCountTooLarge"), e);
        }
        if (encodedInsertCount == -1) {
            // The prefix was not decodable (e.g. an all-ones first byte
            // whose continuation bytes are missing). Rewind like the two
            // exits below so every incomplete-prefix case leaves the
            // whole block unconsumed: callers detect the truncation via
            // hasRemaining() and must not mistake a partially consumed
            // prefix for a complete field section.
            buffer.position(blockStart);
            return;
        }
        if (buffer.remaining() == 0) {
            buffer.position(blockStart);
            return;
        }
        int secondByte = buffer.get() & 0xFF;
        boolean sign = (secondByte & 0x80) != 0;
        long deltaBase = Qpack.decodeIrp(buffer, 7, secondByte);
        if (deltaBase == -1) {
            buffer.position(blockStart);
            return;
        }

        // Reconstruct the Required Insert Count per RFC 9204 Section 4.5.1.1.
        // A retry carries the context from the original blocked decode. Use it
        // only when the prefix still matches; an independent decode always
        // reconstructs from the current insert count.
        long requiredInsertCount;
        if (retryContext != null && retryContext.matches(blockStart,
                encodedInsertCount, sign, deltaBase)) {
            requiredInsertCount = retryContext.requiredInsertCount();
        } else {
            requiredInsertCount = reconstructReqInsertCount(encodedInsertCount);
        }
        if (requiredInsertCount < 0) {
            throw new QpackException(sm.getString("qpackdecoder.encodedInsertCountInvalid",
                    Long.valueOf(encodedInsertCount)));
        }

        // Per RFC 9204 Section 4.5.1.2, a field block with a Sign bit of 1
        // is invalid if the Required Insert Count is less than or equal to
        // the Delta Base. This validation is purely a property of the decoded
        // prefix and must precede the blocked-stream check so an invalid Base
        // is never misclassified as a waitable block.
        if (sign && requiredInsertCount <= deltaBase) {
            throw new QpackException(sm.getString("qpackdecoder.invalidBase",
                    Long.valueOf(requiredInsertCount), Long.valueOf(deltaBase)));
        }

        // Per RFC 9204 Section 2.2.1, a field section whose Required Insert
        // Count exceeds the decoder's Insert Count is blocked, not an error.
        if (requiredInsertCount > totalInserts) {
            buffer.position(blockStart);
            QpackBlockedException.RetryContext newRetry =
                    new QpackBlockedException.RetryContext(blockStart,
                            encodedInsertCount, sign, deltaBase, requiredInsertCount);
            throw new QpackBlockedException(requiredInsertCount, newRetry);
        }

        // Compute Base per RFC 9204 Section 4.5.1.2. The Base is expressed in
        // dynamic table absolute index units (RFC 9204 Section 3.2.4).
        // RFC 9204 Section 4.5.1.2 permits an arbitrary Base when the field
        // section contains no dynamic table references, so Delta Base is
        // decoded as a long and is not subject to the literal-length limit.
        long sectionBase;
        if (!sign) {
            if (deltaBase > Long.MAX_VALUE - requiredInsertCount) {
                throw new QpackException(sm.getString("qpackdecoder.invalidBase",
                        Long.valueOf(requiredInsertCount), Long.valueOf(deltaBase)));
            }
            sectionBase = requiredInsertCount + deltaBase;
        } else {
            sectionBase = requiredInsertCount - deltaBase - 1;
        }
        currentBase = sectionBase;
        currentRic = requiredInsertCount;

        // Reset the per-section state on every exit path after currentBase/
        // currentRic are assigned: the blocked-stream signal at the section
        // prefix is thrown before the assignment and needs no reset; the
        // defensive mid-decode signal (unreachable by construction) would
        // also be covered. The decoder is shared by all streams of the
        // connection: a stale RIC would otherwise make the dynamic-reference
        // guard reject a legal subsequent encoder stream insert
        // (RFC 9204 Sections 3.2.1, 4.5.1).
        try {
            if (log.isDebugEnabled()) {
                log.debug("QPACK Header Block Prefix: RequiredInsertCount=" + requiredInsertCount
                        + ", Sign=" + sign + ", DeltaBase=" + deltaBase + ", Base=" + sectionBase);
            }

            decodeFieldLines(buffer, emitter);
        } finally {
            currentRic = -1;
            currentBase = -1;
        }
    }


    private void decodeFieldLines(ByteBuffer buffer, HeaderEmitter emitter) throws QpackException, Http3Exception {
        while (buffer.hasRemaining()) {
            int fieldStart = buffer.position();
            int b = buffer.get() & 0xFF;

            if ((b & 0x80) == 0x80) {
                // 1 T Index(6+): Indexed Field Line (RFC 9204 Section 4.5.2)
                boolean isStatic = (b & 0x40) != 0;
                long index = decodeFieldIndex(buffer, 6, b);
                if (index == -1) {
                    buffer.position(fieldStart);
                    return;
                }
                emitIndexedEntry(index, isStatic, emitter);
            } else if ((b & 0xC0) == 0x40) {
                // 01 N T NameIndex(4+): Literal Field Line with Name Reference (Section 4.5.4)
                boolean isStatic = (b & 0x10) != 0;
                long index = decodeFieldIndex(buffer, 4, b);
                if (index == -1) {
                    buffer.position(fieldStart);
                    return;
                }
                String value = Qpack.decodeString(buffer);
                if (value == null) {
                    buffer.position(fieldStart);
                    return;
                }
                emitNameRefEntry(index, isStatic, value, emitter);
            } else if ((b & 0xE0) == 0x20) {
                // 001 N H NameLen(3+): Literal Field Line with Literal Name (Section 4.5.6)
                // Name length is an iRP with a 3-bit prefix; the first byte also
                // carries the H flag at bit 3 (and the ignored N bit at bit 4).
                boolean huffman = (b & 0x08) != 0;
                int nameLen = decodeIrpIntRest(buffer, 3, b);
                if (nameLen == -1 || buffer.remaining() < nameLen) {
                    buffer.position(fieldStart);
                    return;
                }
                StringBuilder sb = new StringBuilder(nameLen);
                if (huffman) {
                    QpackHuffman.decode(buffer, nameLen, sb);
                } else {
                    Qpack.decodeRawLiteral(buffer, nameLen, sb);
                }
                String name = sb.toString();
                String value = Qpack.decodeString(buffer);
                if (value == null) {
                    buffer.position(fieldStart);
                    return;
                }
                emit(name, value, emitter);
            } else if ((b & 0xF0) == 0x10) {
                // 0001 Index(4+): Indexed Field Line with Post-Base Index (Section 4.5.3)
                long index = decodeFieldIndex(buffer, 4, b);
                if (index == -1) {
                    buffer.position(fieldStart);
                    return;
                }
                emitPostBaseIndexedEntry(index, emitter);
            } else if ((b & 0xF0) == 0x00) {
                // 0000 N NameIdx(3+): Literal Field Line with Post-Base Name Reference (Section 4.5.5)
                long index = decodeFieldIndex(buffer, 3, b);
                if (index == -1) {
                    buffer.position(fieldStart);
                    return;
                }
                String value = Qpack.decodeString(buffer);
                if (value == null) {
                    buffer.position(fieldStart);
                    return;
                }
                emitPostBaseNameRefEntry(index, value, emitter);
            }
        }
    }


    /*
     * Resolves a field line table reference to its header field. Static
     * table indexes are bounds-checked (an out-of-range index is a QPACK
     * error, RFC 9204 Section 4.5.2). Dynamic references are relative to
     * Base: a relative index of 0 refers to the entry with absolute index
     * Base - 1 (RFC 9204 Section 3.2.5).
     * <p>
     * The index is a {@code long}: a value above {@code Integer.MAX_VALUE}
     * is necessarily an invalid static table index or an invalid dynamic
     * table reference, i.e. a connection error, not an implementation-limit
     * value-too-large error.
     */
    private Qpack.HeaderField resolveIndexedEntry(long index, boolean isStatic)
            throws QpackException {
        if (isStatic) {
            if (index >= Qpack.STATIC_TABLE_LENGTH) {
                throw new QpackException(sm.getString("qpackdecoder.invalidIndex", Long.valueOf(index)));
            }
            return Qpack.staticTableEntry((int) index);
        }
        return getDynamicEntryByAbsolute(currentBase - 1 - index);
    }


    /*
     * The TRACE messages below include decoded field names and values, which
     * may contain credentials, cookies or tokens (HTTP/3 splits the cookie
     * header). Enable TRACE only when debugging and treat captured trace logs
     * as sensitive, matching the warning on the QPACK encoder's header dump.
     */
    private void emitIndexedEntry(long index, boolean isStatic, HeaderEmitter emitter) throws QpackException, Http3Exception {
        Qpack.HeaderField entry = resolveIndexedEntry(index, isStatic);
        String name = entry.name;
        String value = entry.value != null ? entry.value : "";
        if (log.isTraceEnabled()) {
            log.trace("QPACK Indexed: name=" + Http3Log.printable(name) +
                    " value=" + Http3Log.printable(value));
        }
        emit(name, value, emitter);
    }


    private void emitNameRefEntry(long index, boolean isStatic, String value, HeaderEmitter emitter) throws QpackException, Http3Exception {
        String name = resolveIndexedEntry(index, isStatic).name;
        if (log.isTraceEnabled()) {
            log.trace("QPACK NameRef: name=" + Http3Log.printable(name) +
                    " value=" + Http3Log.printable(value));
        }
        emit(name, value, emitter);
    }


    /*
     * Resolves a post-base field line reference. Per RFC 9204
     * Section 3.2.6, a post-base index of 0 refers to the entry with
     * absolute index equal to Base.
     */
    private Qpack.HeaderField resolvePostBaseEntry(long postBaseIndex) throws QpackException {
        if (postBaseIndex > Long.MAX_VALUE - currentBase) {
            throw new QpackException(sm.getString("qpackdecoder.dynamicTableIndexInvalid"));
        }
        return getDynamicEntryByAbsolute(currentBase + postBaseIndex);
    }


    private void emitPostBaseIndexedEntry(long postBaseIndex, HeaderEmitter emitter) throws QpackException, Http3Exception {
        Qpack.HeaderField entry = resolvePostBaseEntry(postBaseIndex);
        String name = entry.name;
        String value = entry.value != null ? entry.value : "";
        if (log.isTraceEnabled()) {
            log.trace("QPACK PostBase Indexed: name=" + Http3Log.printable(name) +
                    " value=" + Http3Log.printable(value));
        }
        emit(name, value, emitter);
    }


    private void emitPostBaseNameRefEntry(long postBaseIndex, String value, HeaderEmitter emitter) throws QpackException, Http3Exception {
        String name = resolvePostBaseEntry(postBaseIndex).name;
        if (log.isTraceEnabled()) {
            log.trace("QPACK PostBase NameRef: name=" + Http3Log.printable(name) +
                    " value=" + Http3Log.printable(value));
        }
        emit(name, value, emitter);
    }


    private void emit(String name, String value, HeaderEmitter emitter) throws QpackException, Http3Exception {
        long inc = Qpack.entrySize(name, value);
        if ("cookie".equals(name)) {
            // Only count the cookie header once since HTTP/3 splits it into
            // multiple headers to aid compression
            if (!countedCookie) {
                headerCount++;
                countedCookie = true;
            }
        } else {
            headerCount++;
        }
        headerSize += inc;
        if (maxHeaderCount >= 0 && headerCount > maxHeaderCount) {
            throw new Http3Exception(sm.getString("qpackdecoder.headerCountExceeded",
                    Integer.valueOf(headerCount), Integer.valueOf(maxHeaderCount)),
                    Http3Error.H3_MESSAGE_ERROR);
        }
        if (maxHeaderSize >= 0 && headerSize > maxHeaderSize) {
            throw new Http3Exception(sm.getString("qpackdecoder.headerSizeExceeded",
                    Long.valueOf(headerSize), Integer.valueOf(maxHeaderSize)),
                    Http3Error.H3_MESSAGE_ERROR);
        }
        if (log.isTraceEnabled()) {
            log.trace("QPACK emit: name=" + Http3Log.printable(name) +
                    " value=" + Http3Log.printable(value) + " count=" +
                    headerCount + " size=" + headerSize);
        }
        emitter.emitHeader(name, value);
    }


    /**
     * Sets the instance-level maximum number of decoded field lines. This
     * limit is used by the two-argument
     * {@link #decodeHeaderBlock(ByteBuffer, HeaderEmitter)} overload; the
     * four-argument overload applies its own per-call limit instead. A
     * negative value disables the count limit.
     * <p>
     * Synchronized: the limit is read by decodes running on other threads
     * under this decoder's monitor.
     *
     * @param maxHeaderCount The maximum field-line count, or a negative value
     *                       for no limit
     */
    public synchronized void setMaxHeaderCount(int maxHeaderCount) {
        this.maxHeaderCount = maxHeaderCount;
    }


    /**
     * Sets the instance-level maximum decoded field-section size in bytes,
     * using the RFC 9114 Section 4.2.2 accounting (name and value byte
     * lengths plus 32 bytes per field line). This limit is used by the
     * two-argument {@link #decodeHeaderBlock(ByteBuffer, HeaderEmitter)}
     * overload; the four-argument overload applies its own per-call limit
     * instead. A negative value disables the size limit.
     * <p>
     * Synchronized: the limit is read by decodes running on other threads
     * under this decoder's monitor.
     *
     * @param maxHeaderSize The maximum decoded field-section size in bytes,
     *                      or a negative value for no limit
     */
    public synchronized void setMaxHeaderSize(int maxHeaderSize) {
        this.maxHeaderSize = maxHeaderSize;
    }


    /**
     * Returns the total number of entries inserted into the dynamic table
     * so far (never decremented on eviction). A stream blocked by
     * {@link QpackBlockedException} can be unblocked once this value
     * reaches or exceeds
     * {@link QpackBlockedException#getRequiredInsertCount()}.
     *
     * @return The total number of inserts (RFC 9204 Section 3.2.4)
     */
    public long getTotalInserts() {
        return totalInserts;
    }


    /**
     * Marks this decoder as closed and wakes every stream waiting for
     * dynamic table inserts. Called by the connection manager when the owning
     * QUIC connection closes: no further inserts can arrive, so a blocked
     * stream must stop waiting immediately rather than wait out the
     * configured blocked-stream timeout.
     */
    void close() {
        // Do not acquire the decoder monitor here: an active field-section
        // decode may hold it for a long time. The independent wait monitor
        // lets us wake blocked readers without waiting for that decode.
        closed = true;
        synchronized (blockedWaitMonitor) {
            blockedWaitMonitor.notifyAll();
        }
    }


    /*
     * Returns the monitor used by blocked-stream waiters. The processor uses
     * it instead of the decoder monitor so inserts and close can notify while
     * a field-section decode is in progress.
     */
    Object getBlockedWaitMonitor() {
        return blockedWaitMonitor;
    }


    /**
     * Returns whether this decoder has been marked closed.
     *
     * @return {@code true} if the owning connection has closed
     */
    boolean isClosed() {
        return closed;
    }


    /**
     * Reconstructs the Required Insert Count from its encoded value per
     * RFC 9204 Section 4.5.1.1.
     *
     * @param encoded The encoded insert count (iRP m=8 value)
     * @return The Required Insert Count, or -1 if the value could not have
     *         been produced by a conformant encoder. In particular, the
     *         ambiguous case in RFC 9204 Section 4.5.1.1 is rejected rather
     *         than being treated as a blocked stream. Long because RFC 9204
     *         Section 3.2.4's abstract absolute index space is unbounded (the
     *         current connector instruction budget bounds practical lifetime
     *         inserts to MAX_QPACK_INSTRUCTIONS).
     */
    private long reconstructReqInsertCount(long encoded) {
        if (encoded == 0) {
            return 0;
        }
        // Per RFC 9204 Section 4.5.1.1, MaxEntries is the maximum capacity
        // of the dynamic table as specified by the decoder (Section 3.2.3,
        // i.e. the hard limit advertised via
        // SETTINGS_QPACK_MAX_TABLE_CAPACITY) divided by 32. The current
        // (soft) capacity must not be used here because the encoder may
        // reduce it at any time via Set Dynamic Table Capacity (Section
        // 4.3.1) while the Required Insert Count encoding still uses the
        // maximum.
        int maxEntries = maxTableSizeHard / 32;
        if (maxEntries == 0) {
            return -1;
        }
        int fullRange = 2 * maxEntries;
        if (encoded > fullRange) {
            return -1;
        }
        long maxValue = totalInserts + maxEntries;
        // MaxWrapped is the largest possible value of ReqInsertCount that is
        // 0 mod 2 * MaxEntries
        long maxWrapped = (maxValue / fullRange) * fullRange;
        long ric = maxWrapped + encoded - 1;
        // If ReqInsertCount exceeds MaxValue, the encoder's value must have
        // wrapped one fewer time
        if (ric > maxValue) {
            if (ric <= fullRange) {
                // RFC 9204 Section 4.5.1.1 requires a connection error for
                // this ambiguous encoding. Returning a candidate here could
                // block the stream and later accept the same invalid field
                // section after more inserts arrive.
                return -1;
            }
            ric -= fullRange;
        }
        // A value of 0 must be encoded as 0
        if (ric == 0) {
            return -1;
        }
        return ric;
    }
}
