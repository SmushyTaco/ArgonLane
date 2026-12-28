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

package com.smushytaco.argonlane.internal;

import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.password.PasswordBuffers;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import java.util.function.Function;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * Unlocked password staging for a single synchronous operation. Short inputs use
 * the packed heap path. Larger inputs can be borrowed directly by native operations.
 * Protected requests always use the separately accounted sensitive region.
 */
final class TemporaryInput {
    private static final ValueLayout.OfChar BIG = ValueLayout.JAVA_CHAR_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final ValueLayout.OfChar LITTLE = ValueLayout.JAVA_CHAR_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN);

    private static final ValueLayout.OfShort PAIR = ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final ValueLayout.OfInt QUAD = ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);

    private TemporaryInput() {}

    /** Keep the small-input path eligible for packed verification and erase the entire array. */
    private static <T> T heap(long size, Consumer<MemorySegment> write, Function<MemorySegment, T> call) {
        byte[] bytes = new byte[Math.toIntExact(size)];
        try {
            var input = MemorySegment.ofArray(bytes);
            write.accept(input);
            return call.apply(input);
        } finally {
            PasswordBuffers.wipe(bytes);
        }
    }

    /** Amortize the arena cost and bound extra native storage held before admission. */
    static boolean bulk(long bytes) {
        return bytes >= 1024 && bytes <= Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE.toBytes();
    }

    /** Keep unadmitted storage bounded even for raw operations with a larger input limit. */
    static boolean utf16(Charset charset, long bytes) {
        return (charset == StandardCharsets.UTF_16 || charset == StandardCharsets.UTF_16LE
                || charset == StandardCharsets.UTF_16BE) && bytes > 0
                && bytes <= Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE.toBytes();
    }

    /** Wipe the entire allocation on encoder, callback and normal exits before revoking its scope. */
    static <T> T use(long size, Consumer<MemorySegment> write, Function<MemorySegment, T> call) {
        if (!bulk(size)) return heap(size, write, call);
        try (var owner = Arena.ofConfined()) {
            var input = Buffers.allocate(owner, size, 1);
            try {
                write.accept(input);
                return call.apply(input);
            } finally {
                PasswordBuffers.wipe(input);
            }
        }
    }

    /** Writes validated UTF-16 code units, including a big-endian BOM only for UTF-16. */
    static void writeUtf16(char[] chars, Charset charset, MemorySegment out) {
        boolean bom = charset == StandardCharsets.UTF_16;
        if (bom) out.set(BIG, 0, '\uFEFF');
        var layout = charset == StandardCharsets.UTF_16LE ? LITTLE : BIG;
        MemorySegment.copy(chars, 0, out, layout, bom ? 2 : 0, chars.length);
    }

    /**
     * Encode strictly validated input into an exact UTF-8 buffer. Big-endian stores put
     * the leading byte first on every platform. The masks supply the UTF-8 prefix bits
     * and each continuation byte receives six bits from the scalar value.
     */
    static void writeUtf8(char[] chars, MemorySegment out) {
        int offset = 0;
        int i = 0;
        while (i < chars.length) {
            int c = chars[i++];
            if (c < 0x80) {
                out.set(JAVA_BYTE, offset++, (byte) c);
            } else if (c < 0x800) {
                out.set(PAIR, offset, (short) (0xc080 | ((c >>> 6) << 8) | (c & 0x3f)));
                offset += 2;
            } else if (Character.isSurrogate((char) c)) {
                if (i == chars.length || !Character.isSurrogatePair((char) c, chars[i]))
                    throw new MalformedPasswordException();
                c = Character.toCodePoint((char) c, chars[i++]);
                out.set(QUAD, offset, 0xf0808080 | ((c >>> 18) << 24) | (((c >>> 12) & 0x3f) << 16)
                        | (((c >>> 6) & 0x3f) << 8) | (c & 0x3f));
                offset += 4;
            } else {
                out.set(JAVA_BYTE, offset++, (byte) (0xe0 | (c >>> 12)));
                out.set(PAIR, offset, (short) (0x8080 | (((c >>> 6) & 0x3f) << 8) | (c & 0x3f)));
                offset += 2;
            }
        }
        if (offset != out.byteSize()) throw new MalformedPasswordException();
    }
}
