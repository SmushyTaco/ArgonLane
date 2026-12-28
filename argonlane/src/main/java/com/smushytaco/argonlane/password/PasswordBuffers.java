/*
 * Copyright 2026 Nikan Radan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.smushytaco.argonlane.password;

import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.ffm.Wiper;

import java.lang.foreign.MemorySegment;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.ReadOnlyBufferException;
import java.nio.charset.Charset;
import java.util.Arrays;
import java.util.function.Function;

/**
 * Scoped password encoding and best-effort erasure of caller-owned mutable storage. Wiping does not close a buffer or
 * arena and cannot erase other copies made by a VM, application or charset provider.
 * The caller must have exclusive access while wiping. The verified native function is
 * shared across calls. Each call derives its own range and retains no caller storage
 * after returning. The JVM may eliminate temporary views after warmup. Ordinary writable native ranges use
 * Rust zeroization when available. Wiping can load the verified bridge on first native use.
 * Heap storage, memory mappings and fallback cleanup use Java writes. No heap address
 * is passed to Rust. Wiping a mapping does not guarantee erasure on persistent storage.
 */
public final class PasswordBuffers {
    private PasswordBuffers() {}

    /**
     * Checks whether a trusted charset supports encoding. This does not test
     * whether any particular password can be represented in that encoding.
     *
     * @param charset application-selected password encoding
     * @return the same charset for use in a validated configuration
     * @throws IllegalArgumentException if the charset is decode-only
     */
    public static Charset requireEncodable(Charset charset) {
        if (!charset.canEncode()) throw new IllegalArgumentException("Password charset must support encoding");
        return charset;
    }

    /**
     * Strictly encodes a password for one synchronous byte-based operation. Never
     * retain or return the temporary bytes. They are erased even if the callback fails.
     * For PHC writes and checks prefer the bounded charset overloads on Argon2.
     * @param <T> callback result type
     * @param password borrowed, stable characters
     * @param charset trusted encoding used by the original application
     * @param action synchronous use of the encoded password
     * @return result of the action
     * @throws IllegalArgumentException for a decode-only charset
     * @throws MalformedPasswordException for malformed or unmappable text
     * @throws ArithmeticException if the encoded password exceeds the Java buffer size limit
     */
    public static <T> T withEncoded(char[] password, Charset charset, Function<byte[], T> action) {
        return Buffers.encode(password, charset, Integer.MAX_VALUE, action, Buffers::encodingOverflow);
    }

    /**
     * Overwrites every byte with zero.
     * @param value caller-owned bytes
     */
    public static void wipe(byte[] value) {
        Arrays.fill(value, (byte) 0);
    }

    /**
     * Overwrites every character with zero.
     * @param value caller-owned characters
     */
    public static void wipe(char[] value) {
        Arrays.fill(value, (char) 0);
    }

    /**
     * Clears bytes from position to limit without moving either boundary or the mark.
     * For repeated wipes of the same storage, a caller can retain a
     * {@link MemorySegment#ofBuffer(Buffer) segment view} and use {@link #wipe(MemorySegment)}.
     * The view captures the remaining range at creation. For changing ranges, capture the
     * full buffer at position zero with its limit at capacity and slice it on each wipe.
     * @param value writable heap or direct buffer
     * @throws ReadOnlyBufferException for read-only storage
     */
    public static void wipe(ByteBuffer value) {
        if (value.isReadOnly()) throw new ReadOnlyBufferException();
        wipe(MemorySegment.ofBuffer(value));
    }

    /**
     * Clears characters from position to limit without moving either boundary or the mark.
     * @param value writable character buffer
     * @throws ReadOnlyBufferException for read-only storage
     */
    public static void wipe(CharBuffer value) {
        if (value.isReadOnly()) throw new ReadOnlyBufferException();
        if (value.isDirect()) {
            wipe(MemorySegment.ofBuffer(value));
            return;
        }
        for (int i = value.position(); i < value.limit(); i++) value.put(i, (char) 0);
    }

    /**
     * Clears every byte in a segment or slice. Normal segment access checks apply.
     * For a full view of a byte buffer, {@code wipe(view.asSlice(buffer.position(), buffer.remaining()))}
     * clears the current remaining bytes. Keep the view only while you own the storage
     * and have exclusive access during each wipe. A view can keep a direct buffer alive.
     * @param value live, writable segment accessible to the current thread
     */
    public static void wipe(MemorySegment value) {
        Wiper.wipe(value);
    }
}
