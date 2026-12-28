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
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashContext;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises verification ownership and policy preservation without inducing memory pressure. */
@NullMarked
class VerificationCleanupTest {
    /** Failed validation or an unexpected factory failure must leave no unclaimed tag. */
    @Test
    void failedRecordTransferErasesTheDerivedTag() {
        var parameters = Argon2Parameters.builder().outputLength(32).build();
        byte[] salt = new byte[16];
        salt[0] = 9;
        byte[] tag = new byte[31];
        Arrays.fill(tag, (byte) 7);
        assertThrows(IllegalArgumentException.class,
                () -> Passwords.finishWrite(parameters, salt, tag, PasswordHash::of));
        assertArrayEquals(new byte[tag.length], tag);

        var failure = new AssertionError("Record construction failed");
        byte[] valid = new byte[32];
        Arrays.fill(valid, (byte) 4);
        Access.RecordFactory rejecting = (_, _, _) -> { throw failure; };
        assertSame(failure, assertThrows(AssertionError.class,
                () -> Passwords.finishWrite(parameters, salt, valid, rejecting)));
        assertArrayEquals(new byte[valid.length], valid);
        assertEquals(9, salt[0]);
    }

    /** A shared profile never skips a comparison, including with variable raw output lengths. */
    @Test
    void configuredMatchIsReusedOnlyAfterCheckingEachCredential() {
        var engine = Argon2.builder().parallelism(1).memory(MemorySize.ofKiB(8)).iterations(1).build();
        var reader = new Passwords(engine);
        var password = new byte[]{42};
        var input = MemorySegment.ofArray(password);
        var first = engine.hashParsed(password, new byte[16]);
        var other = engine.hashParsed(new byte[]{43}, new byte[16]);
        var match = reader.authenticate(input, first);
        assertEquals(first.parameters(), match.parameters());
        assertNull(reader.authenticate(input, other).parameters());
        assertSame(match, reader.authenticate(input, first));
    }

    /** Only verified records carry a profile, even when the source revision was omitted. */
    @Test
    void historicalProfileSurvivesOnlyAMatch() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var writer = Argon2.builder().runtime(runtime).parallelism(1).memory(MemorySize.ofKiB(8))
                    .iterations(1).version(Version.V10).outputLength(16).build();
            var input = new byte[]{42};
            var stored = PasswordHash.parse(writer.hashParsed(input, new byte[16]).encode().replace("$v=16$", "$"));
            assertFalse(stored.hasExplicitVersion());
            var policy = VerificationPolicy.builder().allowedVersions(Version.V10, Version.V13)
                    .versionlessAs(Version.V10).build();
            var engine = writer.toBuilder().version(Version.V13).iterations(2).outputLength(32)
                    .verificationPolicy(policy).build();
            var reader = new Passwords(engine);
            var match = reader.authenticate(MemorySegment.ofArray(input), stored);
            assertTrue(match.verification().matches());
            assertEquals(writer.parameters(), match.parameters());
            var mismatch = reader.authenticate(MemorySegment.ofArray(new byte[]{43}), stored);
            assertEquals(VerificationStatus.MISMATCH, mismatch.verification().status());
            assertNull(mismatch.parameters());
            var strict = new Passwords(engine.toBuilder().verificationPolicy(VerificationPolicy.defaults()).build());
            var denied = strict.authenticate(MemorySegment.ofArray(input), stored);
            assertEquals(VerificationStatus.DISALLOWED, denied.verification().status());
            assertNull(denied.parameters());
        }
    }

    /** A live comparison passes the authenticated parameters to policy once and only on success. */
    @Test
    void combinedOperationsKeepTheHistoricalProfileAndEncodingLifetime() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).temporaryMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            var writer = Argon2.builder().runtime(runtime).parallelism(1).memory(MemorySize.ofKiB(8))
                    .iterations(1).outputLength(16).build();
            char[] text = {'A'};
            var stored = writer.hashParsed(text, new byte[16]);
            var seen = new ArrayList<RehashContext>();
            var policy = VerificationPolicy.builder().rehashPolicy(context -> {
                if (seen.isEmpty()) assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
                seen.add(context);
                return true;
            }).build();
            var reader = writer.toBuilder().iterations(2).outputLength(32).verificationPolicy(policy).build();
            var migration = PasswordMigration.within(reader);
            assertFalse(reader.verifyAndAssess(new char[]{'B'}, stored).matches());
            assertTrue(reader.verifyAndRehash(new byte[]{66}, stored).replacement().isEmpty());
            assertFalse(migration.verifyAndMigrate(new byte[]{66}, stored).authenticated());
            assertTrue(seen.isEmpty());
            assertTrue(reader.verifyAndAssess(text, stored).needsRehash());
            assertTrue(reader.verifyAndRehash(new byte[]{65}, stored).replacement().isPresent());
            assertEquals(MigrationStatus.MIGRATED, migration.verifyAndMigrate(text, stored).status());
            assertEquals(3, seen.size());
            for (var context : seen) {
                assertSame(stored, context.stored());
                assertEquals(writer.parameters(), context.effectiveParameters());
                assertEquals(reader.parameters(), context.target());
            }
            assertTrue(seen.get(1).sourceEncoding().isBinary());
            assertFalse(seen.getFirst().sourceEncoding().isBinary());
            assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
        }
    }

    /** Public salt copies and input arrays cannot mutate either kind of stored record. */
    @Test
    void stagesPrivateSaltsForPlainAndKeyedVerification() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .temporaryMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            var plain = Argon2.builder().runtime(runtime).parallelism(1).iterations(1).memory(MemorySize.ofKiB(8)).build();
            var keyed = plain.withKeyring(new PepperKeyring() {
                private final KeyId id = KeyId.of(new byte[]{1});
                @Override public KeyId currentKeyId() { return id; }
                @Override public Optional<Secret> open(KeyId requested) {
                    return id.equals(requested) ? Optional.of(Secret.copyOf(new byte[32])) : Optional.empty();
                }
            });
            byte[] password = {17};
            for (var engine : List.of(plain, keyed)) {
                for (int size : new int[]{16, 32}) {
                    var salt = new byte[size];
                    salt[0] = 7;
                    var expected = salt.clone();
                    var first = engine.hashParsed(password, salt);
                    salt[0] = 0;
                    for (var stored : List.of(first, PasswordHash.parse(first.encode()))) {
                        var copy = stored.salt();
                        copy[0] = 99;
                        assertTrue(engine.verify(password, stored));
                        assertFalse(engine.verify(new byte[]{18}, stored));
                        assertTrue(engine.verify(password, stored));
                        assertArrayEquals(expected, stored.salt());
                        assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
                    }
                }
            }
        }
    }

    /** Both native layouts must leave expected tags and the caller's password unchanged. */
    @Test
    void comparesWithoutConsumingTheStoredTag() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            for (int size : new int[]{16, 32, 64}) {
                var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64))
                        .parallelism(1).iterations(1).outputLength(size).build();
                for (int length : new int[]{0, 47, 48, 257}) {
                    var password = new byte[length];
                    var original = engine.hashParsed(password, new byte[16]);
                    var snapshot = original.tag();
                    for (var stored : List.of(original, PasswordHash.parse(original.encode()))) {
                        stored.tag()[0] ^= 1;
                        assertTrue(engine.verify(password, stored));
                        assertFalse(engine.verify(new byte[]{1}, stored));
                        assertTrue(engine.verify(password, stored));
                        assertArrayEquals(snapshot, stored.tag());
                    }
                    assertArrayEquals(new byte[length], password);
                }
            }
        }
    }

    /** Verification cannot retain buffers even when staging the expected tag fails. */
    @Test
    void disposesPartialNativeVerification() {
        var input = MemorySegment.ofArray(new byte[160]);
        MemorySegment candidate;
        MemorySegment reference;
        try (var buffers = new Buffers(null, input, input, Argon2Parameters.builder().build().associatedData(), 65)) {
            var password = buffers.stage(input);
            var salt = buffers.stage(input);
            candidate = buffers.candidate(65);
            reference = buffers.reference(65);
            assertEquals(password.address() + 160, salt.address());
            assertEquals(salt.address() + 160, candidate.address());
            assertEquals(candidate.address() + 65, reference.address());
            candidate.fill((byte) 42);
            assertThrows(IndexOutOfBoundsException.class, () -> reference.copyFrom(input));
        }
        assertFalse(candidate.scope().isAlive());
        assertFalse(reference.scope().isAlive());
    }

    @Test
    void keyedAndLegacyBranchesPreservePolicyAndBorrowOnlyRequiredKeys() {
        var handle = new AtomicReference<@Nullable Secret>();
        var id = KeyId.of(new byte[]{1});
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() { return id; }
            @Override public Optional<Secret> open(KeyId requested) {
                assertEquals(id, requested);
                var key = Secret.copyOf(new byte[32]);
                handle.set(key);
                return Optional.of(key);
            }
        };
        try (var rt = Argon2Runtime.builder().workerThreads(1).build()) {
            var policy = VerificationPolicy.builder().acceptUnpeppered(true).maxPasswordSize(MemorySize.ofBytes(2)).build();
            var plain = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).iterations(1).verificationPolicy(policy).build();
            var keyed = plain.withKeyring(keys);
            assertSame(policy, keyed.toBuilder().build().verificationPolicy());
            var password = new byte[]{42};
            var legacy = plain.hashParsed(password, new byte[16]);
            assertTrue(keyed.verify(password, legacy));
            assertNull(handle.get());
            var stored = keyed.hashParsed(password, new byte[16]);
            assertTrue(Objects.requireNonNull(handle.get()).isClosed());
            handle.set(null);
            assertEquals(VerificationStatus.DISALLOWED, keyed.verifyDetailed(new byte[3], stored).status());
            assertNull(handle.get());
            assertTrue(keyed.verify(password, stored));
            assertTrue(Objects.requireNonNull(handle.get()).isClosed());
            var unavailable = keyed.withKeyring(new PepperKeyring() {
                @Override public KeyId currentKeyId() { return id; }
                @Override public Optional<Secret> open(KeyId requested) { return Optional.empty(); }
            });
            assertEquals(VerificationStatus.UNKNOWN_KEY_ID, unavailable.verifyDetailed(password, stored).status());
        }
    }
}
