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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.internal.migration.bridge.PasswordText;
import com.smushytaco.argonlane.internal.runtime.WorkspaceCache;
import com.smushytaco.argonlane.internal.runtime.WorkspaceIndex;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2LowLevel;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.migration.RehashPlan;
import com.smushytaco.argonlane.password.*;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Package boundaries inside the core module. A class installs its own adapter during
 * initialization. Only the designated callers can obtain it, even on the class path.
 * Callers cache their adapters so lookups never run per password or per cache operation.
 */
public final class Access {
    /**
     * Computes the logical workspace needed for a native operation.
     * @param parameters requested costs
     * @return aligned logical bytes for native calls and primitive accounting
     */
    public static long workspaceBytes(Argon2Parameters parameters) {
        return parameters.blockCount() * Argon2Blocks.BLOCK_BYTES;
    }

    private Access() {}

    /** One write-once adapter, initialized by its owner without reflective member access. */
    public static final class Slot<T> {
        private final Class<?> owner;
        private final Set<Class<?>> callers;
        @SuppressWarnings("java:S3077")
        private volatile @Nullable T value;

        private Slot(Class<?> owner, Class<?>... callers) {
            this.owner = owner;
            this.callers = Set.of(callers);
        }

        /** Installs the adapter from its declaring class's static initializer. */
        public synchronized void bind(MethodHandles.Lookup lookup, T adapter) {
            if (!lookup.hasFullPrivilegeAccess() || lookup.lookupClass() != owner || value != null)
                throw new IllegalStateException("Invalid binding for " + owner);
            value = Objects.requireNonNull(adapter);
        }

        /** Initializes the owner outside any monitor and returns its adapter to a trusted caller. */
        public T get(MethodHandles.Lookup lookup) {
            if (!lookup.hasFullPrivilegeAccess() || !callers.contains(lookup.lookupClass().getNestHost()))
                throw new IllegalAccessError("Unexpected caller for " + owner);
            try {
                MethodHandles.lookup().ensureInitialized(owner);
            } catch (IllegalAccessException failure) {
                throw new ExceptionInInitializerError(failure);
            }
            return Objects.requireNonNull(value);
        }
    }

    /** An allocation charge that can be canceled before ownership transfers. */
    public interface Ticket extends Runnable {
        /** Leaves the refund to the failed allocator. */
        void cancel();
    }

    /**
     * Work performed within a single runtime admission.
     *
     * @param <T> operation result type
     */
    @FunctionalInterface
    public interface AdmittedAction<T> {
        /**
         * Runs with the exact charge used for admission and release.
         *
         * @param pool borrowed native worker pool handle
         * @param operation scoped access to the admitted operation
         * @param charge incremental workspace charge in bytes, zero for an existing reservation
         * @return operation result
         */
        T apply(MemorySegment pool, Operation operation, long charge);
    }

    /** Restricted view of one admitted native operation. */
    public interface Operation {
        /** Starts timing after key resolution. */
        void begin(Argon2Parameters parameters, boolean fill, long charge);
        /** Borrows exclusive scratch for one derivation. */
        void derive(Argon2Parameters parameters, Consumer<MemorySegment> action);
        /** Remembers the output for erasure if final cleanup fails. */
        void produced(MemorySegment output);
        /** Remembers a whole array for erasure on late failure without wrapping it in a heap segment. */
        void produced(byte[] output);
        /**
         * Claims an inline allocation for a whole-array operation.
         * @return arena factory when the caller can own scratch until the packed call completes
         */
        @Nullable Supplier<Arena> claimConfinedScratch();
        /**
         * Claims runtime-owned scratch for one derivation, released during admission cleanup.
         * @param size logical workspace bytes
         * @param charge admitted workspace charge
         * @param stagingBytes size of the unlocked staging area to append, or zero
         * @return private storage or null for pooled, locked or supplied workspaces
         */
        @Nullable MemorySegment confinedScratch(long size, long charge, long stagingBytes);
    }

    /** Internal engine operations owned by {@link Argon2}. */
    public static final Slot<Engine> ENGINE = new Slot<>(Argon2.class,
            Passwords.class, Argon2LowLevel.class, PasswordMigration.class, IterationCalibrator.class, Argon2Workspace.class);

    /** Operations shared with the designated consumers of {@link Argon2}. */
    public interface Engine {
        /** Supplies the temporary account for native staging and password encodings. */
        SensitiveRegion.Account temporaryAccount(Argon2Runtime runtime);
        /** Returns the policy and profile operations for this engine. */
        Passwords passwords(Argon2 engine);
        /** Returns the rotating key source, if configured. */
        @Nullable PepperKeyring ring(Argon2 engine);
        /** Binds the existing fixed key without disclosing it. */
        Argon2 fixed(Argon2 engine, Argon2Parameters parameters);
        /** Binds an already selected key for one derivation. */
        Argon2 derive(Argon2 engine, Argon2Parameters parameters, @Nullable Secret key);
        /** Checks the lifetime of the runtime and any borrowed secret. */
        void checkOpen(Argon2 engine);
        /** Validates an operation and returns the workspace charge before any reservation credit. */
        long preflight(Argon2 engine, long salt, long output, boolean fill, boolean supplied, long bytes);
        /** Borrows the selected secret only during a native invocation. */
        void useSecret(Argon2 engine, Consumer<MemorySegment> action);
        /** Returns the allocation charge for the already lane-rounded workspace byte count. */
        long workspaceChargeBytes(Argon2Runtime runtime, long bytes);
        /** Checks admission limits without reserving memory. */
        void checkBudget(Argon2Runtime runtime, long bytes, long charge, boolean live);
        /** Bounds concurrent key selection. */
        KeyId selectKey(Argon2Runtime runtime, boolean live, Supplier<KeyId> selection);
        /** Tracks live key lookup for shutdown safety. */
        Optional<Secret> openKey(Argon2Runtime runtime, Supplier<Optional<Secret>> lookup);
        /** Registers an allocation for exactly one eventual refund. */
        Ticket reserve(Argon2Runtime runtime, long bytes, long charge);
        /** Runs an operation under runtime admission and cleanup. */
        <T> T execute(Argon2Runtime runtime, long bytes, long charge, boolean internal,
                AdmittedAction<T> action);
    }

    /** Internal memory operations owned by {@link Argon2Workspace}. */
    public static final Slot<Memory> MEMORY = new Slot<>(Argon2Workspace.class,
            Argon2.class, Argon2Runtime.class, Passwords.class, WorkspaceCache.class, WorkspaceIndex.class);

    /** Operations shared with the designated consumers of {@link Argon2Workspace}. */
    public interface Memory {
        /** Creates the low-level view for a single engine. */
        Argon2LowLevel lowLevel(Argon2 engine);
        /** Transfers ownership of an allocation to the block view. */
        Argon2Blocks blocks(Argon2Workspace space);
        /** Computes the charge including alignment. */
        long allocationBytes(long bytes, MemoryLock lock);
        /** Allocates storage against an existing runtime reservation. */
        Argon2Workspace allocate(Argon2Parameters parameters, MemoryLock lock, Argon2Runtime runtime, Arena arena);
        /** Borrows exclusive scratch for an admitted operation. */
        void use(Argon2Workspace space, Consumer<MemorySegment> action);
        /** Disposes private scratch after confirmed native erasure. */
        void closeErased(Argon2Workspace space);
        /** Records a cache transition. */
        void event(Argon2Workspace space, Events.Action action);
        /** Reads the last idle timestamp under the runtime monitor. */
        long cachedAt(Argon2Workspace space);
        /** Updates the idle timestamp under the runtime monitor. */
        void cachedAt(Argon2Workspace space, long timestamp);
        /** Reads the lazily allocated index link. */
        WorkspaceIndex.@Nullable Link link(Argon2Workspace space);
        /** Attaches a reusable index link. */
        void link(Argon2Workspace space, WorkspaceIndex.Link link);
        /**
         * Compare inside a single admitted operation.
         * @param <T> source of the expected tag
         * @param low selected binding
         * @param password borrowed input
         * @param salt original salt
         * @param expected original record or raw tag
         * @param length exact tag length
         * @param copy trusted tag copier
         * @return whether the entire tag matched
         */
        <T> boolean verifyTag(Argon2LowLevel low, MemorySegment password, MemorySegment salt,
                T expected, int length, TagCopy<T> copy);
        /** Verifies a tag while the selected pepper and existing admission are held. */
        <T> boolean admittedVerification(Argon2LowLevel low, MemorySegment pool, Operation call,
                MemorySegment password, MemorySegment salt, T expected, int length, TagCopy<T> copy, long charge);
        /** Produces a tag using the existing key lookup admission. */
        byte[] admittedTag(Argon2LowLevel low, MemorySegment pool, Operation call,
                MemorySegment password, MemorySegment salt, int length, long charge);
    }

    /** Accepts exclusive ownership of a salt snapshot and a freshly derived tag. */
    public static final Slot<RecordFactory> RECORDS = new Slot<>(PasswordHash.class, Passwords.class);

    /** Constructs records only from arrays private to the password writer. */
    @FunctionalInterface
    public interface RecordFactory {
        /**
         * Validates and adopts both arrays on success. The writer erases the tag on failure.
         * @param parameters selected write profile
         * @param salt private salt snapshot
         * @param tag freshly derived tag
         * @return immutable record owning the arrays
         */
        PasswordHash create(Argon2Parameters parameters, byte[] salt, byte[] tag);
    }

    /**
     * Copies a complete expected tag into a private staging area without exposing the source array.
     * @param <T> trusted source type
     */
    @FunctionalInterface
    public interface TagCopy<T> {
        /**
         * Copy the tag into an exact, admitted range.
         * @param source trusted tag owner
         * @param block temporary staging area
         * @param offset first byte of the expected tag
         */
        void copy(T source, MemorySegment block, long offset);
    }

    /** Only the internal password verifier may stage the tag of an immutable record. */
    public static final Slot<TagCopy<PasswordHash>> TAG_COPY = new Slot<>(PasswordHash.class, Passwords.class);

    /** Read-only salt views for immediate staging during verification. */
    public static final Slot<Function<PasswordHash, MemorySegment>> SALTS = new Slot<>(PasswordHash.class, Passwords.class);

    /** Internal write operations owned by {@link PasswordWriteResult}. */
    public static final Slot<Writes> WRITES = new Slot<>(PasswordWriteResult.class, Passwords.class);

    /** Operations shared with the designated consumers of {@link PasswordWriteResult}. */
    public interface Writes {
        /** Reports a newly generated credential. */
        PasswordWriteResult generated(PasswordHash hash);
        /** Reports an encoding failure. */
        PasswordWriteResult unsupportedEncoding();
        /** Reports a missing write key. */
        PasswordWriteResult keyUnavailable();
        /** Reports a policy refusal. */
        PasswordWriteResult rejected(PasswordPolicyViolation violation);
        /** Reports an admission failure. */
        PasswordWriteResult admissionRejected(FailureReason cause);
    }

    /** Internal planning operations owned by {@link RehashPlan}. */
    public static final Slot<Plans> PLANS = new Slot<>(RehashPlan.class,
            Passwords.class);

    /** Operations shared with the designated consumers of {@link RehashPlan}. */
    public interface Plans {
        /** Builds a plan using the exact profile selected by the policy. */
        RehashPlan create(Passwords passwords, RehashAssessment assessment, Argon2Parameters target,
                int saltLength, boolean retained, PasswordEncoding from, PasswordEncoding to);
    }

    /** Gives only the Spring bridge access to verification of a private text snapshot. */
    public static final Slot<RoutedText> ROUTED_TEXT = new Slot<>(PasswordMigration.class, PasswordText.class);

    /** Verifies a snapshot after the bridge has validated its UTF-16 contents. */
    @FunctionalInterface
    public interface RoutedText {
        /**
         * Authenticates an already validated Spring input.
         * @param migration selected route
         * @param chars private character snapshot
         * @param stored unprefixed credential
         * @param utf8Bytes exact UTF-8 length from the bridge scan
         * @return the migration outcome
         */
        MigrationResult verify(PasswordMigration migration, char[] chars, String stored, long utf8Bytes);
    }
}
