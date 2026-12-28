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

package com.smushytaco.argonlane.lowlevel;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.SensitiveRegion;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.platform.FailureStage;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Direct bindings for RustCrypto memory operations. Input bytes are used verbatim.
 * Password and salt may overlap each other and must remain stable during the call.
 * Each writable range (output, workspace or block storage) must be disjoint from
 * all inputs and other writable ranges. Keep all segments live and accessible.
 * Validation and admission refusals leave output untouched. If disposal fails after
 * deriving into caller storage, the runtime clears the written range before reporting
 * failure. Treat output as usable only after a normal return.
 */
public final class Argon2LowLevel {
    private static final Access.Engine ENGINE_ACCESS = Access.ENGINE.get(MethodHandles.lookup());

    private final Argon2 engine;

    Argon2LowLevel(Argon2 engine) {
        this.engine = engine;
    }

    /**
     * Derives into caller memory with automatic scratch allocation.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void hashPasswordInto(MemorySegment password, MemorySegment salt, MemorySegment out) {
        run(password, salt, out, null, false);
    }

    /**
     * Derives into caller memory using exact-sized exclusive scratch storage.
     * For larger buffers, use {@link Argon2Workspace#view} and close the resulting lease.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void hashPasswordIntoWithMemory(
            MemorySegment password, MemorySegment salt, MemorySegment out, Argon2Workspace memory) {
        run(password, salt, out, Objects.requireNonNull(memory), false);
    }

    /**
     * Fills exposed blocks with the zero-output-length operation. Clear or close after inspection.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param blocks exact-sized destination for the filled block state, disjoint from both inputs
     */
    public void fillMemory(MemorySegment password, MemorySegment salt, Argon2Blocks blocks) {
        run(password, salt, MemorySegment.NULL, blocks.space, true);
    }

    /**
     * Derives into a byte array.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void hashPasswordInto(byte[] password, byte[] salt, byte[] out) {
        runArrays(password, salt, out, null);
    }

    /**
     * Derives into an array using an explicit workspace.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void hashPasswordIntoWithMemory(
            byte[] password, byte[] salt, byte[] out, Argon2Workspace memory) {
        runArrays(password, salt, out, Objects.requireNonNull(memory));
    }

    /**
     * Fills a block sequence from arrays.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param blocks exact-sized destination for the filled block state, disjoint from both inputs
     */
    public void fillMemory(byte[] password, byte[] salt, Argon2Blocks blocks) {
        fillMemory(MemorySegment.ofArray(password), MemorySegment.ofArray(salt), blocks);
    }

    /** Full arrays can alias only by identity and cannot overlap a native workspace. */
    @SuppressWarnings("resource")
    private void runArrays(byte[] password, byte[] salt, byte[] out, @Nullable Argon2Workspace supplied) {
        var p = engine.parameters();
        var runtime = engine.runtime();
        if (!canPack(password.length, salt.length, out.length)) {
            run(MemorySegment.ofArray(password), MemorySegment.ofArray(salt), MemorySegment.ofArray(out),
                    supplied, false);
            return;
        }
        long bytes = Access.workspaceBytes(p);
        long required = ENGINE_ACCESS.preflight(engine, salt.length, out.length, false, supplied != null, bytes);
        if (out == password || out == salt) throw new IllegalArgumentException("Overlapping buffers");
        if (supplied != null) Buffers.checkWritable(checkedScratch(supplied, bytes, false));
        long charge = workspaceCharge(supplied, required);
        ENGINE_ACCESS.execute(runtime, bytes, charge, supplied == null, (pool, call, admitted) -> {
            call.begin(engine.parameters(), false, admitted);
            if (engine.runtime().temporaryMemoryLock() == MemoryLock.OFF) {
                var arenas = call.claimConfinedScratch();
                if (arenas != null) {
                    confined(arenas, pool, call, password, salt, out, admitted);
                    return Boolean.TRUE;
                }
            } else {
                long size = Access.workspaceBytes(engine.parameters());
                var memory = call.confinedScratch(size, admitted, 0);
                if (memory != null) {
                    stagePacked(ARRAYS, pool, call, password, salt, out, memory, size, Buffers.INLINE_BYTES);
                    return Boolean.TRUE;
                }
            }
            borrow(supplied, call, scratch ->
                    stagePacked(ARRAYS, pool, call, password, salt, out, scratch, scratch.byteSize(), Buffers.INLINE_BYTES));
            return Boolean.TRUE;
        });
    }

    /** Private scratch never escapes this admission. The native guard erases it on success. */
    private void confined(Supplier<Arena> arenas, MemorySegment pool, Access.Operation call,
            byte[] password, byte[] salt, byte[] out, long charge) {
        long size = Access.workspaceBytes(engine.parameters());
        boolean allocated = false;
        try (var arena = arenas.get()) {
            // Keep the workspace aligned and its charged size independent of temporary storage.
            var region = Buffers.allocate(arena, Math.addExact(size, Buffers.INLINE_BYTES),
                    Argon2Blocks.BLOCK_ALIGNMENT);
            allocated = true;
            Events.workspace(Events.Action.ALLOCATE, size, charge, MemoryLock.OFF, false);
            packed(region.asSlice(size, Buffers.INLINE_BYTES), pool, call, password, salt, out, region, size);
        } finally {
            if (allocated) Events.workspace(Events.Action.RELEASE, size, charge, MemoryLock.OFF, false);
        }
    }

    /** Preflight bounds each segment length to an unsigned 32-bit value. Leave one byte for empty inputs. */
    private boolean canPack(long password, long salt, long output) {
        return password + salt + output < Buffers.INLINE_BYTES
                && !engine.usesPepper() && engine.parameters().associatedData().isEmpty();
    }

    /** The protected block always has dedicated pages, even when workspace locking is off. */
    private SensitiveRegion protectedBlock() {
        var account = ENGINE_ACCESS.temporaryAccount(engine.runtime());
        return new SensitiveRegion(Arena.ofConfined(), Buffers.INLINE_BYTES, account.policy(), account);
    }

    /**
     * Staging operations for whole arrays, slices and private comparisons.
     * @param <T> input representation
     * @param <U> output destination or comparison context
     */
    @FunctionalInterface
    private interface PackedCall<T, U> {
        /** Copy the inputs, invoke the packed binding and publish the result within the staging scope. */
        void run(Argon2LowLevel owner, MemorySegment block, MemorySegment pool, Access.Operation call,
                T password, T salt, U out, MemorySegment memory, long size);
    }

    private static final PackedCall<byte[], byte[]> ARRAYS = Argon2LowLevel::packed;
    private static final PackedCall<MemorySegment, MemorySegment> VIEWS = Argon2LowLevel::packed;

    /**
     * Compare using private native storage with no caller-visible output.
     * @param <T> owner of the expected tag
     * @param password borrowed input bytes
     * @param salt borrowed salt
     * @param expected owner of the expected bytes
     * @param length tag length
     * @param copy trusted reader for the expected bytes
     * @return true for a matching tag
     */
    <T> boolean verifyTag(MemorySegment password, MemorySegment salt, T expected,
            int length, Access.TagCopy<T> copy) {
        long size = Access.workspaceBytes(engine.parameters());
        long charge = ENGINE_ACCESS.preflight(engine, salt.byteSize(), length, false, false, size);
        Buffers.checkInput(password);
        Buffers.checkInput(salt);
        return ENGINE_ACCESS.execute(engine.runtime(), size, charge, true,
                new Comparison<>(password, salt, expected, length, copy));
    }

    /**
     * A single synchronous call owns the comparison result, including on pooled checkouts.
     * @param <T> expected tag owner
     */
    private final class Comparison<T> implements Access.AdmittedAction<Boolean> {
        private final MemorySegment password;
        private final MemorySegment salt;
        private final T expected;
        private final int length;
        private final Access.TagCopy<T> copy;
        private boolean matched;

        private Comparison(MemorySegment password, MemorySegment salt, T expected, int length, Access.TagCopy<T> copy) {
            this.password = password;
            this.salt = salt;
            this.expected = expected;
            this.length = length;
            this.copy = copy;
        }

        @Override
        @SuppressWarnings("resource")
        public Boolean apply(MemorySegment pool, Access.Operation call, long charge) {
            var p = engine.parameters();
            call.begin(p, false, charge);
            long size = Access.workspaceBytes(p);
            long capacity = Math.max(Buffers.INLINE_BYTES, password.byteSize() + salt.byteSize() + 2L * length + 1);
            boolean unlocked = engine.runtime().temporaryMemoryLock() == MemoryLock.OFF;
            boolean pack = !password.isNative() && !salt.isNative() && !engine.usesPepper()
                    && p.associatedData().isEmpty() && (unlocked || capacity == Buffers.INLINE_BYTES);
            long blockSize = pack ? capacity : 0;
            var memory = call.confinedScratch(size, charge, unlocked ? blockSize : 0);
            if (memory != null) verify(pool, call, memory, size, blockSize);
            else call.derive(p, scratch -> verify(pool, call, scratch, size, blockSize));
            return matched;
        }

        /** Keep the expected tag and the derived candidate disjoint throughout the secret lease. */
        @SuppressWarnings("java:S1181")
        private void verify(MemorySegment pool, Access.Operation call, MemorySegment memory, long size, long blockSize) {
            if (blockSize != 0) {
                stagePacked(VERIFY, pool, call, password, salt, this, memory, size, blockSize);
                return;
            }
            var runtime = engine.runtime();
            var account = runtime.temporaryMemoryLock() == MemoryLock.OFF ? null : ENGINE_ACCESS.temporaryAccount(runtime);
            var p = engine.parameters();
            try (var buffers = new Buffers(account, password, salt, p.associatedData(), length)) {
                var pwd = buffers.stage(password);
                var inputSalt = buffers.stage(salt);
                var data = buffers.stageData(p.associatedData());
                var candidate = buffers.candidate(length);
                var reference = buffers.reference(length);
                copy.copy(expected, reference, 0);
                try {
                    if (engine.usesPepper()) {
                        ENGINE_ACCESS.useSecret(engine, key -> matched = Native.get().verify(pool, p, pwd,
                                inputSalt, buffers.stage(key), data, candidate, memory, reference));
                    } else {
                        matched = Native.get().verify(pool, p, pwd, inputSalt, buffers.stage(MemorySegment.NULL),
                                data, candidate, memory, reference);
                    }
                } catch (RuntimeException | Error failure) {
                    PasswordBuffers.wipe(memory);
                    throw failure;
                }
            }
        }

        @SuppressWarnings("java:S1181")
        private void compare(MemorySegment block, MemorySegment pool, MemorySegment memory, long size) {
            long pn = password.byteSize();
            long sn = salt.byteSize();
            try {
                MemorySegment.copy(password, 0, block, 0, pn);
                MemorySegment.copy(salt, 0, block, pn, sn);
                copy.copy(expected, block, pn + sn + length);
                try {
                    matched = Native.get().verifyPacked(pool, engine.parameters(), block, pn, sn, length, memory, size);
                } catch (RuntimeException | Error failure) {
                    PasswordBuffers.wipe(memory);
                    throw failure;
                }
            } finally {
                PasswordBuffers.wipe(block);
            }
        }
    }

    private static final PackedCall<MemorySegment, Comparison<?>> VERIFY =
            (_, block, pool, _, _, _, check, scratch, size) -> check.compare(block, pool, scratch, size);

    /** Keep staging outside the logical workspace, including on pooled and caller-owned paths. */
    @SuppressWarnings("resource")
    private <T, U> void stagePacked(PackedCall<T, U> action, MemorySegment pool, Access.Operation call,
            T password, T salt, U out, MemorySegment memory, long size, long blockSize) {
        if (engine.runtime().temporaryMemoryLock() != MemoryLock.OFF) {
            try (var region = protectedBlock()) {
                var block = region.pages().asSlice(0, Buffers.INLINE_BYTES);
                action.run(this, block, pool, call, password, salt, out, memory, size);
            }
        } else if (memory.byteSize() > size) {
            var block = memory.asSlice(size, blockSize);
            action.run(this, block, pool, call, password, salt, out, memory, size);
        } else {
            try (var arena = Arena.ofConfined()) {
                var block = Buffers.allocate(arena, blockSize, 1);
                action.run(this, block, pool, call, password, salt, out, memory, size);
            }
        }
    }

    /** Wipe the full staging area on every exit, including failures during input copying. */
    @SuppressWarnings("java:S1181")
    private void packed(MemorySegment block, MemorySegment pool, Access.Operation call,
            byte[] password, byte[] salt, byte[] out, MemorySegment scratch, long capacity) {
        try {
            MemorySegment.copy(password, 0, block, ValueLayout.JAVA_BYTE, 0, password.length);
            MemorySegment.copy(salt, 0, block, ValueLayout.JAVA_BYTE, password.length, salt.length);
            try {
                Native.get().packed(pool, engine.parameters(), block, password.length, salt.length,
                        out.length, scratch, capacity);
                MemorySegment.copy(block, ValueLayout.JAVA_BYTE, (long) password.length + salt.length, out, 0, out.length);
                call.produced(out);
            } catch (RuntimeException | Error failure) {
                PasswordBuffers.wipe(out);
                PasswordBuffers.wipe(scratch);
                throw failure;
            }
        } finally {
            PasswordBuffers.wipe(block);
        }
    }

    /** Reject mismatched storage and occupied or expired leases before admission. */
    private static MemorySegment checkedScratch(Argon2Workspace supplied, long bytes, boolean fill) {
        if (supplied.size().toBytes() != bytes)
            throw new IllegalArgumentException(fill ? "Expected an exact block count"
                    : "Expected exact workspace size. Use workspace.view(parameters) for a prefix.");
        return supplied.idle();
    }

    /** Enforce the lock policy and credit only a reservation held by this runtime. */
    @SuppressWarnings("resource")
    private long workspaceCharge(@Nullable Argon2Workspace supplied, long required) {
        if (supplied == null) return required;
        var runtime = engine.runtime();
        if (runtime.workspaceMemoryLock() == MemoryLock.REQUIRED && !supplied.isLocked())
            throw Events.failure(new MemoryLockException(FailureStage.ALLOCATE, supplied.memoryLockResult()));
        if (supplied.reservation == null) return required;
        if (supplied.reservation != runtime)
            throw new IllegalArgumentException("Workspace belongs to another runtime");
        return 0;
    }

    private void run(
            MemorySegment password,
            MemorySegment salt,
            MemorySegment out,
            @Nullable Argon2Workspace supplied,
            boolean fill) {
        var p = engine.parameters();
        long bytes = Access.workspaceBytes(p);
        long required = ENGINE_ACCESS.preflight(engine, salt.byteSize(), out.byteSize(), fill, supplied != null, bytes);
        Buffers.checkInput(password);
        Buffers.checkInput(salt);
        if (!fill) Buffers.distinct(out, password, salt);
        if (supplied != null) Buffers.distinct(checkedScratch(supplied, bytes, fill), password, salt, out);
        var runtime = engine.runtime();
        long charge = workspaceCharge(supplied, required);
        ENGINE_ACCESS.execute(runtime, bytes, charge, supplied == null, (pool, call, admittedCharge) -> {
            perform(pool, password, salt, out, supplied, call, fill, admittedCharge);
            return Boolean.TRUE;
        });
    }

    /** Verify inside the existing keyed admission without acquiring a second permit. */
    <T> boolean admittedVerification(MemorySegment pool, Access.Operation call, MemorySegment password,
            MemorySegment salt, T expected, int length, Access.TagCopy<T> copy, long charge) {
        return new Comparison<>(password, salt, expected, length, copy).apply(pool, call, charge);
    }

    /** Derives a validated PHC tag inside the key lookup's existing admission. */
    byte[] admittedTag(MemorySegment pool, Access.Operation call, MemorySegment password,
            MemorySegment salt, int length, long charge) {
        var out = new byte[length];
        perform(pool, password, salt,
                MemorySegment.ofArray(out), null, call, false, charge);
        return out;
    }

    @SuppressWarnings("resource")
    private void perform(
            MemorySegment pool,
            MemorySegment password,
            MemorySegment salt,
            MemorySegment out,
            @Nullable Argon2Workspace supplied,
            Access.Operation call,
            boolean fill,
            long charge) {
        call.begin(engine.parameters(), fill, charge);
        boolean pack = !fill && !password.isNative() && !salt.isNative() && !out.isNative()
                && canPack(password.byteSize(), salt.byteSize(), out.byteSize());
        if (!fill && supplied == null) {
            var memory = call.confinedScratch(Access.workspaceBytes(engine.parameters()), charge,
                    pack && engine.runtime().temporaryMemoryLock() == MemoryLock.OFF ? Buffers.INLINE_BYTES : 0);
            if (memory != null) {
                invoke(pool, password, salt, out, memory, false, call, pack);
                return;
            }
        }
        borrow(supplied, call, memory -> invoke(pool, password, salt, out, memory, fill, call, pack));
    }

    /** Lease caller storage or let the admission own cache checkout, erasure and disposal. */
    private void borrow(@Nullable Argon2Workspace supplied, Access.Operation call, Consumer<MemorySegment> action) {
        if (supplied != null) supplied.use(action);
        else call.derive(engine.parameters(), action);
    }

    private void invoke(
            MemorySegment pool,
            MemorySegment password,
            MemorySegment salt,
            MemorySegment out,
            MemorySegment memory,
            boolean fill,
            Access.Operation call,
            boolean pack) {
        Buffers.distinct(memory, password, salt, out);
        var p = engine.parameters();
        var runtime = engine.runtime();
        if (pack) {
            Buffers.checkInput(password);
            Buffers.checkInput(salt);
            Buffers.checkWritable(out);
            stagePacked(VIEWS, pool, call, password, salt, out, memory, Access.workspaceBytes(p), Buffers.INLINE_BYTES);
            return;
        }
        if (!fill && runtime.temporaryMemoryLock() == MemoryLock.OFF && password.byteSize() != 0
                && nativeBuffer(password) && nativeBuffer(salt) && nativeBuffer(out)
                && !engine.usesPepper() && p.associatedData().isEmpty()) {
            Buffers.checkInput(password);
            Buffers.checkInput(salt);
            Buffers.checkWritable(out);
            // Borrow a valid non-null address for both zero-length Rust slices.
            var empty = salt.asSlice(0, 0);
            derive(pool, password, salt, empty, empty, out, memory, out, false, call);
            return;
        }
        var account = runtime.temporaryMemoryLock() == MemoryLock.OFF ? null : ENGINE_ACCESS.temporaryAccount(runtime);
        try (var b = new Buffers(account, password, salt, p.associatedData(), out)) {
            var pwd = b.stage(password);
            var stagedSalt = b.stage(salt);
            var data = b.stageData(p.associatedData());
            var dest = b.destination(out);
            if (engine.usesPepper()) {
                ENGINE_ACCESS.useSecret(engine, key -> derive(pool, pwd, stagedSalt, b.stage(key), data, dest,
                        memory, out, fill, call));
            } else {
                derive(pool, pwd, stagedSalt, b.stage(MemorySegment.NULL), data, dest, memory, out, fill, call);
            }
        }
    }

    /** Only non-null native addresses can be borrowed directly by the Rust binding. */
    private static boolean nativeBuffer(MemorySegment segment) {
        return segment.isNative() && segment.address() != 0;
    }

    /** Preserve caller output on staging failure and wipe it on derivation or publication failure. */
    @SuppressWarnings("java:S1181")
    private void packed(MemorySegment block, MemorySegment pool, Access.Operation call,
            MemorySegment password, MemorySegment salt, MemorySegment out, MemorySegment scratch, long capacity) {
        long passwordLength = password.byteSize();
        long saltLength = salt.byteSize();
        try {
            MemorySegment.copy(password, 0, block, 0, passwordLength);
            MemorySegment.copy(salt, 0, block, passwordLength, saltLength);
            try {
                Native.get().packed(pool, engine.parameters(), block, passwordLength, saltLength,
                        out.byteSize(), scratch, capacity);
                MemorySegment.copy(block, passwordLength + saltLength, out, 0, out.byteSize());
                call.produced(out);
            } catch (RuntimeException | Error failure) {
                PasswordBuffers.wipe(out);
                PasswordBuffers.wipe(scratch);
                throw failure;
            }
        } finally {
            PasswordBuffers.wipe(block);
        }
    }

    /** Runs within the staging scope and any secret lease, with identical cleanup for both paths. */
    @SuppressWarnings("java:S1181")
    private void derive(MemorySegment pool, MemorySegment pwd, MemorySegment stagedSalt,
            MemorySegment stagedKey, MemorySegment data, MemorySegment dest, MemorySegment memory,
            MemorySegment out, boolean fill, Access.Operation call) {
        try {
            Native.get().run(pool, engine.parameters(), pwd, stagedSalt, stagedKey, data, dest, memory);
            if (!fill) {
                if (dest != out) out.copyFrom(dest);
                call.produced(out);
            }
        } catch (RuntimeException | Error failure) {
            if (!fill) PasswordBuffers.wipe(out);
            PasswordBuffers.wipe(memory);
            throw failure;
        }
    }
}
