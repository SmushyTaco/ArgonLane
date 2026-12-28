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
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.MemoryAllocationException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.internal.migration.bridge.PasswordText;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.*;
import java.util.Arrays;
import java.util.function.Function;
import java.util.function.Supplier;

/** Owns temporary native copies for one operation and validates caller-supplied segments. */
public final class Buffers implements AutoCloseable {
    /** Conservative page boundary shared by all supported native targets. */
    public static final long LOCK_ALIGNMENT = 65536;
    private final Arena arena;
    private final @Nullable SensitiveRegion region;
    /** Capacity for short inputs, the output and a non-null empty sentinel. */
    public static final int INLINE_BYTES = 128;
    private final MemorySegment storage;
    private long used;
    private @Nullable MemorySegment emptyInput;
    private @Nullable MemorySegment reference;

    /**
     * Pre-sizes a single native staging area. Already native segments stay borrowed.
     * @param account optional protection policy and page budget
     * @param password raw input
     * @param salt salt input
     * @param data associated data
     * @param output result destination
     */
    public Buffers(SensitiveRegion.@Nullable Account account, MemorySegment password, MemorySegment salt,
            AssociatedData data, MemorySegment output) {
        this(account, password, salt, data, staged(output), 0);
    }

    /**
     * Reserves staging for one verification with separate candidate and reference ranges.
     * @param account optional protection policy and page budget
     * @param password raw input
     * @param salt salt input
     * @param data associated data
     * @param tagLength validated length of each tag
     */
    public Buffers(SensitiveRegion.@Nullable Account account, MemorySegment password, MemorySegment salt,
            AssociatedData data, int tagLength) {
        this(account, password, salt, data, tagLength, tagLength);
    }

    @SuppressWarnings("java:S1181")
    private Buffers(SensitiveRegion.@Nullable Account account, MemorySegment password, MemorySegment salt,
            AssociatedData data, long output, int reference) {
        // Empty inputs share one sentinel. A zero-length destination needs a separate address.
        long bytes = Math.addExact(staged(password), staged(salt));
        bytes = Math.addExact(bytes, 1L + data.length() + Math.max(1, output));
        arena = Arena.ofConfined();
        if (account == null) {
            region = null;
            try {
                storage = allocate(arena, Math.addExact(bytes, reference), 1);
            } catch (RuntimeException | Error failure) {
                arena.close();
                throw failure;
            }
        } else {
            region = new SensitiveRegion(arena, bytes, account.policy(), account);
            storage = region.pages();
        }
    }

    /** Reserves a private candidate that is erased on close even if the native call fails.
     * @param length validated tag length
     * @return writable native bytes
     */
    public MemorySegment candidate(int length) {
        return reserve(length);
    }

    /**
     * Use spare bytes in the existing reservation for the supplied reference when possible.
     * Otherwise stage only the caller-supplied tag separately to preserve locked-page limits.
     * @param length validated tag length
     * @return native range erased before release
     */
    public MemorySegment reference(int length) {
        // Leave room for the absent-key sentinel even when the associated data is nonempty.
        if (region == null || storage.byteSize() - used > length) return reserve(length);
        if (reference != null) throw new IllegalStateException("Reference already staged");
        reference = allocate(arena, length, 1);
        return reference;
    }

    private static long staged(MemorySegment input) {
        return input.isNative() && input.address() != 0 ? 0 : input.byteSize();
    }

    /** Reserve disjoint bytes, including one address for each zero-length allocation. */
    private MemorySegment reserve(long size) {
        long bytes = Math.max(1, size);
        if (!isAccessible(storage)) throw new IllegalArgumentException("Invalid buffer");
        if (storage.byteSize() - used < bytes) throw new IndexOutOfBoundsException("Staging exhausted");
        var slice = storage.asSlice(used, size);
        used += bytes;
        return slice;
    }

    /**
     * Stages an input for a native call. Empty inputs share one non-null native
     * address within this operation. Writable destinations remain separate.
     *
     * @param source input segment
     * @return the native input or a private copy
     */
    public MemorySegment stage(MemorySegment source) {
        if (source.byteSize() == 0) {
            checkInput(source);
            var empty = emptyInput;
            if (empty == null) {
                // Rust requires a valid pointer even for a slice of length zero.
                empty = reserve(0);
                emptyInput = empty;
            } else {
                checkInput(empty);
            }
            return empty;
        }
        var copy = destination(source);
        if (copy != source) copy.copyFrom(source);
        return copy;
    }

    /**
     * Stages immutable associated data without wrapping the defensive copy in a heap segment.
     * Empty values reuse the operation's non-null zero-length input.
     *
     * @param context public associated data for this operation
     * @return native storage valid until this staging area closes
     */
    public MemorySegment stageData(AssociatedData context) {
        if (context.isEmpty()) return stage(MemorySegment.NULL);
        var copy = reserve(context.length());
        MemorySegment.copy(context.bytes(), 0, copy, ValueLayout.JAVA_BYTE, 0, context.length());
        return copy;
    }

    /**
     * Checks that a fixed or requested output length fits the native contract.
     *
     * @param n output size in bytes
     */
    public static void checkOutputLength(long n) {
        if (n < Argon2Limits.MIN_OUTPUT_LENGTH || n > Argon2Limits.MAX_OUTPUT_LENGTH) throw new IllegalArgumentException("Invalid output size");
    }

    /**
     * Checks the segment's lifetime and thread access at the time of the call.
     * The caller must still keep its scope alive while using it.
     *
     * @param segment segment to check
     * @return whether the segment is live and accessible to the current thread
     */
    public static boolean isAccessible(MemorySegment segment) {
        return segment.scope().isAlive() && segment.isAccessibleBy(Thread.currentThread());
    }

    /**
     * Checks the size, lifetime and thread accessibility of an input.
     *
     * @param source segment to validate
     */
    public static void checkInput(MemorySegment source) {
        if (source.byteSize() > Argon2Limits.MAX_PASSWORD_LENGTH || !isAccessible(source))
            throw new IllegalArgumentException("Invalid buffer");
    }

    /**
     * Aligns workspace or probe storage within an already budgeted allocation.
     * @param owner arena managing the allocation
     * @param bytes logical payload
     * @param charge admitted capacity including alignment and any page rounding
     * @param alignment required power-of-two byte alignment
     * @return aligned payload within the allocation
     */
    public static MemorySegment allocateWorkspace(Arena owner, long bytes, long charge, long alignment) {
        var storage = allocate(owner, charge, 1);
        return storage.asSlice(-storage.address() & (alignment - 1), bytes);
    }

    /**
     * Allocates aligned storage and reports a native allocation failure once.
     *
     * @param owner arena managing the allocation
     * @param bytes allocation size
     * @param alignment required byte alignment
     * @return allocated segment
     */
    public static MemorySegment allocate(Arena owner, long bytes, long alignment) {
        try {
            return owner.allocate(bytes, alignment);
        } catch (OutOfMemoryError _) {
            throw Events.failure(new MemoryAllocationException());
        }
    }

    /**
     * Prepares a destination without copying the original contents.
     *
     * @param source requested destination
     * @return the native destination or private storage of the same size
     */
    public MemorySegment destination(MemorySegment source) {
        checkInput(source);
        if (source.isNative() && source.address() != 0) return source;
        return reserve(source.byteSize());
    }

    /** Checks writability, liveness and thread access before borrowing a destination.
     * @param target borrowed output or working storage
     */
    public static void checkWritable(MemorySegment target) {
        if (target.isReadOnly() || !isAccessible(target))
            throw new IllegalArgumentException("Destination must be live and writable");
    }

    /**
     * Checks that a writable destination does not overlap any input.
     *
     * @param target output segment
     * @param password borrowed password
     * @param salt borrowed salt
     */
    public static void distinct(MemorySegment target, MemorySegment password, MemorySegment salt) {
        checkWritable(target);
        disjoint(target, password);
        disjoint(target, salt);
    }

    /**
     * Checks that writable scratch overlaps neither input nor the destination.
     *
     * @param scratch workspace or block storage
     * @param password borrowed password
     * @param salt borrowed salt
     * @param output destination, or the empty segment for block filling
     */
    public static void distinct(MemorySegment scratch, MemorySegment password, MemorySegment salt,
            MemorySegment output) {
        distinct(scratch, password, salt);
        disjoint(scratch, output);
    }

    private static void disjoint(MemorySegment target, MemorySegment input) {
        if (target.asOverlappingSlice(input).isPresent())
            throw new IllegalArgumentException("Overlapping buffers");
    }

    /**
     * Encodes UTF-16 strictly and clears the temporary byte array on exit.
     *
     * @param <T> callback result type
     * @param chars input characters
     * @param call synchronous consumer of the temporary UTF-8 input
     * @return callback result
     */
    public static <T> T utf8(char[] chars, Function<byte[], T> call) {
        return utf8(chars, Integer.MAX_VALUE, call, () -> { throw new ArithmeticException("UTF-8 length overflow"); });
    }

    /**
     * Applies a byte ceiling before allocating the temporary encoding. A UTF-16 unit
     * requires at least one byte. Validate surrogate pairs when the lower bound fits.
     *
     * @param <T> callback result type
     * @param chars borrowed, stable input
     * @param limit maximum encoded length in bytes
     * @param call synchronous consumer, invoked only for accepted text
     * @param tooLong supplies the operation-specific policy outcome
     * @return callback result or the length refusal
     * @throws MalformedPasswordException if conversion encounters invalid text
     */
    public static <T> T utf8(char[] chars, long limit, Function<byte[], T> call, Supplier<T> tooLong) {
        if (chars.length > limit) return tooLong.get();
        return utf8Sized(chars, PasswordText.utf8Length(chars), limit, call, tooLong);
    }

    private static <T> T utf8Sized(char[] chars, long size, long limit, Function<byte[], T> call, Supplier<T> tooLong) {
        if (size > limit) return tooLong.get();
        byte[] bytes = new byte[Math.toIntExact(size)];
        try {
            var encoded = ByteBuffer.wrap(bytes);
            if (!encodeAndFlush(StandardCharsets.UTF_8.newEncoder(), chars, encoded).isUnderflow()
                    || encoded.hasRemaining())
                throw new MalformedPasswordException();
            return call.apply(bytes);
        } finally {
            PasswordBuffers.wipe(bytes);
        }
    }

    /**
     * Rejects a raw password encoding that exceeds the byte limit.
     * @param <T> result type expected by the encoding callback
     * @return never returns normally
     * @throws ArithmeticException whenever invoked
     */
    public static <T> T encodingOverflow() {
        throw new ArithmeticException("Password encoding too large");
    }

    /**
     * Rejects text that a strict password encoder cannot represent.
     * @param <T> result type expected by the encoding callback
     * @return never returns normally
     * @throws MalformedPasswordException whenever invoked
     */
    public static <T> T malformedPassword() {
        throw new MalformedPasswordException();
    }

    /**
     * Encodes trusted charset selections strictly, including stateful encoder output.
     * Both the staging area and the exact-length copy are erased on every exit.
     * @param <T> result type
     * @param chars stable character input
     * @param charset application-selected encoding
     * @param limit maximum permitted bytes
     * @param call synchronous use of the temporary bytes
     * @param tooLong outcome for a size refusal
     * @return callback result or refusal
     */
    public static <T> T encode(char[] chars, Charset charset, long limit,
            Function<byte[], T> call, Supplier<T> tooLong) {
        return encode(chars, charset, limit, call, tooLong, Buffers::malformedPassword);
    }

    /**
     * Handles an unmappable character separately from failures thrown by the operation.
     * @param <T> result type
     * @param chars stable input characters
     * @param charset trusted character encoding
     * @param limit byte ceiling
     * @param call synchronous consumer
     * @param tooLong byte limit refusal
     * @param unmappable refusal for characters absent from the encoding
     * @return result or typed refusal
     */
    public static <T> T encode(char[] chars, Charset charset, long limit, Function<byte[], T> call,
            Supplier<T> tooLong, Supplier<T> unmappable) {
        if (charset == StandardCharsets.UTF_8) return utf8(chars, limit, call, tooLong);
        PasswordBuffers.requireEncodable(charset);
        PasswordText.utf8Length(chars); // Reject isolated surrogates even with permissive legacy providers.
        return encodeLegacy(chars, charset, limit, call, tooLong, unmappable);
    }

    private static <T> T encodeLegacy(char[] chars, Charset charset, long limit,
            Function<byte[], T> call, Supplier<T> tooLong, Supplier<T> unmappable) {
        var encoder = strictEncoder(charset);
        long bound = encodingBound(encoder, chars.length);
        byte[] scratch = new byte[Math.toIntExact(Math.min(bound, limit))];
        try {
            var out = ByteBuffer.wrap(scratch);
            var result = encodeAndFlush(encoder, chars, out);
            if (result.isOverflow()) return tooLong.get();
            // UTF-16 was validated above. A custom encoder can reject an incomplete
            // sequence of valid characters as malformed rather than unmappable.
            if (result.isError()) return unmappable.get();
            if (!out.hasRemaining()) return call.apply(scratch);
            byte[] exact = Arrays.copyOf(scratch, out.position());
            try {
                return call.apply(exact);
            } finally {
                PasswordBuffers.wipe(exact);
            }
        } finally {
            PasswordBuffers.wipe(scratch);
        }
    }

    /**
     * Takes a stable snapshot for multi-step authentication and wipes it on exit.
     * @param account storage policy and page budget
     * @param password bytes to preserve
     * @param call operation borrowing the snapshot
     * @param <T> result type
     * @return operation result
     */
    public static <T> T snapshot(SensitiveRegion.Account account, byte[] password, Function<MemorySegment, T> call) {
        return snapshot(account, password, call, failure -> { throw failure; });
    }

    /**
     * Takes a stable snapshot for multi-step authentication and wipes it on exit.
     * @param account storage policy and page budget
     * @param password bytes to preserve
     * @param call operation borrowing the snapshot
     * @param refused outcome if the temporary page reservation fails before invoking the callback
     * @param <T> result type
     * @return operation result
     */
    public static <T> T snapshot(SensitiveRegion.Account account, byte[] password, Function<MemorySegment, T> call,
            Function<ResourceLimitException, T> refused) {
        if (account.policy() == MemoryLock.OFF) {
            if (TemporaryInput.bulk(password.length) && account.poolsWorkspaces()) {
                return TemporaryInput.use(password.length, out ->
                        MemorySegment.copy(password, 0, out, ValueLayout.JAVA_BYTE, 0, password.length), call);
            }
            var copy = password.clone();
            try {
                return call.apply(MemorySegment.ofArray(copy));
            } finally {
                PasswordBuffers.wipe(copy);
            }
        }
        return withTemporaryRegion(account, password.length, password, refused, call);
    }

    /**
     * Encodes characters directly into protected pages when requested. The segment is borrowed
     * exclusively for the callback, including all verification and replacement steps.
     * @param account storage policy and page budget
     * @param chars stable input
     * @param charset requested encoding
     * @param limit maximum encoded byte count
     * @param call operation borrowing the encoded input
     * @param tooLong result for an over-limit input
     * @param unmappable result for characters unsupported by this charset
     * @param <T> callback result type
     * @return callback result
     */
    public static <T> T encoded(SensitiveRegion.Account account, char[] chars, Charset charset, long limit,
            Function<MemorySegment, T> call, Supplier<T> tooLong, Supplier<T> unmappable) {
        return encoded(account, chars, charset, limit, call, tooLong, unmappable, failure -> { throw failure; });
    }

    /**
     * Encodes characters directly into protected pages when requested. The segment is borrowed
     * exclusively for the callback, including all verification and replacement steps.
     * @param account storage policy and page budget
     * @param chars stable input
     * @param charset requested encoding
     * @param limit maximum encoded byte count
     * @param call operation borrowing the encoded input
     * @param tooLong result for an over-limit input
     * @param unmappable result for characters unsupported by this charset
     * @param refused outcome if the temporary page reservation fails before invoking the callback
     * @param <T> callback result type
     * @return callback result
     */
    public static <T> T encoded(SensitiveRegion.Account account, char[] chars, Charset charset, long limit,
            Function<MemorySegment, T> call, Supplier<T> tooLong, Supplier<T> unmappable,
            Function<ResourceLimitException, T> refused) {
        PasswordBuffers.requireEncodable(charset);
        if (charset == StandardCharsets.UTF_8 && chars.length > limit) return tooLong.get();
        long utf8Bytes = PasswordText.utf8Length(chars);
        if (account.policy() == MemoryLock.OFF)
            return encodeUnlocked(chars, charset, utf8Bytes, limit, call, tooLong, unmappable);
        return encodeProtected(account, chars, charset, utf8Bytes, limit, call, tooLong, unmappable, refused);
    }

    /**
     * Encodes a stable, already validated Spring snapshot. The byte count is computed by
     * the core Unicode scan, never supplied by the Spring caller. The encoder still checks
     * the exact output length for UTF-8 and reports unmappable legacy input.
     *
     * @param account storage policy and charge owner
     * @param chars private snapshot borrowed until the callback completes
     * @param charset source charset
     * @param utf8Bytes validated UTF-8 length of the snapshot
     * @param limit source byte limit
     * @param call action borrowing the encoded input
     * @param failed response to excessive length or unmappable characters
     * @param <T> callback result
     * @return callback result or the failure response
     */
    public static <T> T encodedSnapshot(SensitiveRegion.Account account, char[] chars, Charset charset,
            long utf8Bytes, long limit, Function<MemorySegment, T> call, Supplier<T> failed) {
        PasswordBuffers.requireEncodable(charset);
        if (account.policy() == MemoryLock.OFF)
            return encodeUnlocked(chars, charset, utf8Bytes, limit, call, failed, failed);
        return encodeProtected(account, chars, charset, utf8Bytes, limit, call, failed, failed,
                failure -> { throw failure; });
    }

    /** Reuse validated lengths for both ordinary and Spring-owned snapshots. */
    private static <T> T encodeUnlocked(char[] chars, Charset charset, long utf8Bytes, long limit,
            Function<MemorySegment, T> call, Supplier<T> tooLong, Supplier<T> unmappable) {
        if (charset == StandardCharsets.UTF_8) {
            if (utf8Bytes > limit) return tooLong.get();
            // A validated byte count equal to the character count means all ASCII.
            // The JDK array encoder is faster for long runs of those characters.
            if (utf8Bytes <= Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE.toBytes()
                    && (utf8Bytes != chars.length || !TemporaryInput.bulk(utf8Bytes)))
                return TemporaryInput.use(utf8Bytes, out -> TemporaryInput.writeUtf8(chars, out), call);
            return utf8Sized(chars, utf8Bytes, limit, bytes -> call.apply(MemorySegment.ofArray(bytes)), tooLong);
        }
        long bytes = 2L * chars.length + (charset == StandardCharsets.UTF_16 && chars.length > 0 ? 2 : 0);
        if (TemporaryInput.utf16(charset, bytes)) {
            if (bytes > limit) return tooLong.get();
            return TemporaryInput.use(bytes, out -> TemporaryInput.writeUtf16(chars, charset, out), call);
        }
        return encodeLegacy(chars, charset, limit, value -> call.apply(MemorySegment.ofArray(value)), tooLong, unmappable);
    }

    private static <T> T encodeProtected(SensitiveRegion.Account account, char[] chars, Charset charset,
            long utf8Bytes, long limit, Function<MemorySegment, T> call, Supplier<T> tooLong,
            Supplier<T> unmappable, Function<ResourceLimitException, T> refused) {
        boolean utf8 = charset == StandardCharsets.UTF_8;
        if (utf8 && utf8Bytes > limit) return tooLong.get();
        var encoder = strictEncoder(charset);
        long bound = utf8 ? utf8Bytes : encodingBound(encoder, chars.length);
        int capacity = Math.toIntExact(Math.min(limit, bound));
        return withTemporaryRegion(account, capacity, null, refused, buffer -> {
            var out = buffer.asByteBuffer();
            var result = encodeAndFlush(encoder, chars, out);
            if (result.isOverflow()) return tooLong.get();
            if (utf8) {
                if (result.isError() || out.hasRemaining()) throw new MalformedPasswordException();
            } else if (result.isError()) {
                return unmappable.get();
            }
            return call.apply(buffer.asSlice(0, out.position()));
        });
    }

    /**
     * Owns a protected staging buffer for one operation. Only acquisition failures are
     * mapped by the refusal handler. Operation and cleanup failures propagate unchanged.
     *
     * @param account temporary memory account
     * @param capacity visible byte count, including zero for an empty password
     * @param snapshot bytes to copy before the operation, or null for direct encoding
     * @param refused reservation refusal handler
     * @param operation consumes the confined slice before erasure
     * @param <T> result type
     * @return the operation result or mapped refusal
     */
    private static <T> T withTemporaryRegion(SensitiveRegion.Account account, int capacity, byte @Nullable [] snapshot,
            Function<ResourceLimitException, T> refused, Function<MemorySegment, T> operation) {
        final SensitiveRegion region;
        try {
            region = new SensitiveRegion(Arena.ofConfined(), Math.max(1, capacity), account.policy(), account);
        } catch (ResourceLimitException rejected) {
            return refused.apply(rejected);
        }
        try (region) {
            var buffer = region.pages().asSlice(0, capacity);
            if (snapshot != null) buffer.copyFrom(MemorySegment.ofArray(snapshot));
            return operation.apply(buffer);
        }
    }

    /** Rejects malformed or unrepresentable input instead of silently replacing characters. */
    private static CharsetEncoder strictEncoder(Charset charset) {
        return charset.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
    }

    /** Returns the whole-byte capacity bound before applying the caller's limit. */
    private static long encodingBound(CharsetEncoder encoder, int characters) {
        return (long) Math.ceil((double) encoder.maxBytesPerChar() * characters);
    }

    /** Finishes stateful encodings only after consuming all input without error or overflow. */
    private static CoderResult encodeAndFlush(CharsetEncoder encoder, char[] chars, ByteBuffer out) {
        var result = encoder.encode(CharBuffer.wrap(chars), out, true);
        return result.isUnderflow() ? encoder.flush(out) : result;
    }

    /** Clears private copies before closing their arena. */
    @Override
    public void close() {
        if (region != null) {
            try {
                if (reference != null) PasswordBuffers.wipe(reference);
            } finally {
                region.close();
            }
            return;
        }
        try {
            PasswordBuffers.wipe(storage);
        } finally {
            arena.close();
        }
    }
}
