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

package com.smushytaco.argonlane.config;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordProfile;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Checks key labels and input validation before engine admission. */
@NullMarked
class EngineConfigurationTest {
    private static final Argon2 ENGINE = Argon2.builder().memory(MemorySize.ofKiB(64)).parallelism(1).build();
    private final byte[] salt = new byte[16];
    private final byte[] password = {1, 2, 3};

    /** Import and engine-only settings can reuse validated parameters without sharing mutable state. */
    @Test
    void immutableParametersAreSharedUntilAnAlgorithmSettingChanges() {
        var initial = ENGINE.parameters().toBuilder().version(Version.V10).outputLength(16)
                .keyId(KeyId.of(password)).associatedData(AssociatedData.of(salt)).build();
        var builder = Argon2.builder().parameters(initial);
        var first = builder.build();
        assertSame(initial, first.parameters());
        assertSame(initial, Argon2.of(initial).parameters());
        assertSame(initial, first.toBuilder().saltLength(24).build().parameters());
        assertSame(initial, builder.saltLength(20).build().parameters());

        var modified = builder.iterations(5).clearKeyId().build();
        assertEquals(initial.toBuilder().iterations(5).clearKeyId().build(), modified.parameters());
        assertSame(modified.parameters(), builder.build().parameters());
        var independent = modified.toBuilder().clearAssociatedData().variableOutputLength().build();
        assertTrue(independent.parameters().associatedData().isEmpty());
        assertTrue(independent.parameters().outputLength().isEmpty());
        assertEquals(16, modified.parameters().outputLength().orElseThrow());
        assertEquals(AssociatedData.of(salt), modified.parameters().associatedData());
        assertSame(initial, first.parameters());
        assertEquals(KeyId.of(password), first.parameters().keyId());
    }

    /** New settings supersede all pending overrides, even after a failed cost validation. */
    @Test
    void parameterImportsReplacePendingEditsAndPreserveBuilderRecovery() {
        var initial = ENGINE.parameters();
        var builder = Argon2.builder().parameters(initial).iterations(0);
        assertThrows(IllegalArgumentException.class, builder::build);
        var corrected = builder.iterations(2).build();
        assertEquals(2, corrected.parameters().iterations());
        var profile = new PasswordProfile(initial, 24);
        var reset = builder.parallelism(0).profile(profile).build();
        assertSame(profile.parameters(), reset.parameters());
        assertEquals(24, reset.saltLength());
        var replaced = builder.keyId(KeyId.of(password)).parameters(initial).build();
        assertSame(initial, replaced.parameters());
        assertEquals(24, replaced.saltLength());
        assertTrue(replaced.parameters().outputLength().isEmpty());
        assertEquals(2, corrected.parameters().iterations());
    }

    /** Every parameter mutator must copy the imported values before changing them. */
    @Test
    void parameterOverridesRetainUneditedMetadataAndCosts() {
        var initial = ENGINE.parameters().toBuilder().version(Version.V10).iterations(2).build();
        var key = KeyId.of(password);
        var data = AssociatedData.of(salt);
        var memory = MemorySize.ofKiB(128);
        var expected = initial.toBuilder().algorithm(Algorithm.ARGON2I).version(Version.V13)
                .memory(memory).parallelism(2).outputLength(24).keyId(key).associatedData(data).build();
        var actual = Argon2.builder().parameters(initial).algorithm(Algorithm.ARGON2I).version(Version.V13)
                .memory(memory).parallelism(2).outputLength(24).keyId(key).associatedData(data).build();
        assertEquals(expected, actual.parameters());
        assertEquals(Version.V10, initial.version());
        assertTrue(initial.keyId().isEmpty());
        assertTrue(initial.associatedData().isEmpty());
    }

    @Test
    void verificationBuilderSnapshotsAllowlistsOnAssignment() {
        var algorithms = EnumSet.of(Algorithm.ARGON2ID);
        var versions = EnumSet.of(Version.V13);
        var builder = VerificationPolicy.builder().allowedAlgorithms(algorithms).allowedVersions(versions);
        algorithms.add(Algorithm.ARGON2I);
        versions.add(Version.V10);

        var first = builder.build();
        assertEquals(Set.of(Algorithm.ARGON2ID), first.allowedAlgorithms());
        assertEquals(Set.of(Version.V13), first.allowedVersions());

        builder.allowedAlgorithms(algorithms).allowedVersions(versions);
        algorithms.clear();
        versions.clear();
        var second = builder.build();
        assertEquals(Set.of(Algorithm.ARGON2ID, Algorithm.ARGON2I), second.allowedAlgorithms());
        assertEquals(Set.of(Version.V13, Version.V10), second.allowedVersions());
        assertEquals(first.allowedAlgorithms(), first.toBuilder().build().allowedAlgorithms());
        assertEquals(first.allowedVersions(), first.toBuilder().build().allowedVersions());
    }

    @Test
    @SuppressWarnings("resource")
    void invalidCallsPreserveOutputAndAvoidAdmission() {
        var out = new byte[32];
        Arrays.fill(out, (byte) 71);
        var saved = out.clone();
        var smallSalt = new byte[7];
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var engine = ENGINE.toBuilder().runtime(runtime).outputLength(16).build();
            var raw = engine.lowLevel();
            assertThrows(IllegalArgumentException.class, () -> raw.hashPasswordInto(password, salt, out));
            assertThrows(IllegalArgumentException.class, () -> engine.deriveSecret(password, smallSalt, 16));
            var chars = new char[] {'a'};
            assertThrows(IllegalArgumentException.class, () -> engine.deriveKey(chars, salt, 32));
            var segment = MemorySegment.ofArray(out);
            var input = MemorySegment.ofArray(password);
            var saltSegment = MemorySegment.ofArray(salt);
            var flexible = engine.toBuilder().variableOutputLength().build();
            assertThrows(IllegalArgumentException.class,
                    () -> flexible.deriveKeyInto(segment, saltSegment, segment));
            var readOnly = segment.asReadOnly();
            assertThrows(IllegalArgumentException.class,
                    () -> flexible.deriveKeyInto(input, saltSegment, readOnly));
            assertArrayEquals(saved, out);
            assertEquals(0, runtime.statistics().completedOperations());
            assertEquals(0, runtime.statistics().failedOperations());
            assertEquals(0, runtime.statistics().rejectedOperations());
        }
    }

    @Test
    @SuppressWarnings("resource")
    void closedDependenciesDoNotValidateOrTouchOutput() {
        var secret = Secret.copyOf(password);
        var engine = ENGINE.withSecret(secret);
        secret.close();
        var output = new byte[16];
        Arrays.fill(output, (byte) 17);
        var saved = output.clone();
        assertThrows(IllegalStateException.class, engine::validatePasswordHashing);
        assertThrows(IllegalStateException.class, () -> engine.deriveKeyInto(password, salt, output));
        assertArrayEquals(saved, output);
        var runtime = Argon2Runtime.builder().build();
        var scoped = ENGINE.toBuilder().runtime(runtime).build();
        runtime.close();
        assertThrows(IllegalStateException.class, scoped::validatePasswordHashing);
        assertThrows(IllegalStateException.class, () -> scoped.deriveSecret(password, salt, 16));
    }

    @Test
    void identifiersAndKeyLabelsAreStable() {
        assertEquals(0, Algorithm.ARGON2D.id());
        assertEquals(1, Algorithm.ARGON2I.id());
        assertEquals(2, Algorithm.ARGON2ID.id());
        for (var algorithm : Algorithm.values()) assertSame(algorithm, Algorithm.fromId(algorithm.id()));
        var params = ENGINE.parameters().toBuilder().keyId(KeyId.of(password))
                .associatedData(AssociatedData.of(password)).build();
        assertEquals(ENGINE.parameters(), params.toBuilder().clearKeyId().clearAssociatedData().build());
        for (var label : new String[] {" ", "AES", "AESWrap", "ChaCha20", "DES", "DESede"})
            assertThrows(IllegalArgumentException.class,
                    () -> ENGINE.deriveSecretKey(password, salt, label, 17));
        assertEquals(32, ENGINE.deriveSecretKey(password, salt, "ChaCha20", 32).getEncoded().length);
        assertEquals("VendorKey", ENGINE.deriveSecretKey(password, salt, "VendorKey", 17).getAlgorithm());
    }
}
