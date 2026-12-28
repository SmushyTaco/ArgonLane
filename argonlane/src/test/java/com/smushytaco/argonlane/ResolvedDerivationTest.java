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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.internal.Passwords;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.RehashReason;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/** Checks the password paths that bind immutable parameters directly. */
@NullMarked
class ResolvedDerivationTest {
    private static Argon2 engine(Argon2Runtime runtime) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).parallelism(1).build();
    }

    /** A reusable profile contains only configuration. Each record still supplies its own salt and tag. */
    @Test
    void equivalentRecordsReuseOnlyTheExactProfile() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var policy = VerificationPolicy.builder().versionlessAs(Version.V13).build();
            var variable = engine(runtime).toBuilder().verificationPolicy(policy).build();
            var fixed = variable.toBuilder().outputLength(32).build();
            var first = variable.hashParsed(new byte[]{1}, new byte[16]);
            var salt = new byte[16];
            salt[0] = 1;
            var second = fixed.hashParsed(new byte[]{2}, salt);
            var legacy = PasswordHash.parse(first.encode().replace("$v=19$", "$"));
            assertFalse(legacy.hasExplicitVersion());
            var checks = new Passwords(variable);
            var resolved = checks.checkSource(first).parameters();
            assertEquals(first.parameters(), resolved);
            assertSame(resolved, checks.checkSource(legacy).parameters());
            assertSame(resolved, checks.checkSource(PasswordHash.parse(second.encode())).parameters());
            assertSame(fixed.parameters(), new Passwords(fixed).checkSource(first).parameters());
            assertSame(fixed, fixed.forDerivation(first.parameters(), null));
            assertTrue(variable.parameters().outputLength().isEmpty());
            assertTrue(variable.verify(new byte[]{1}, legacy));
            assertTrue(variable.verify(new byte[]{2}, second.encode()));
            assertFalse(variable.verify(new byte[]{1}, second));
            assertFalse(fixed.verify(new byte[]{2}, first));
            assertEquals(PasswordPolicyViolation.MISSING_VERSION, new Passwords(engine(runtime)).checkSource(legacy).violation());
        }
    }

    /** A transient engine must use its own profile and leave its parent reusable. */
    @Test
    void transientDerivationHasIndependentPasswordOperations() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var parent = engine(runtime).toBuilder().iterations(2).outputLength(32).build();
            var old = engine(runtime).toBuilder().outputLength(16).build();
            var child = parent.forDerivation(old.parameters(), null);
            var bytes = new byte[]{1, 2, 3};
            var salt = new byte[16];
            var stored = child.hashParsed(bytes, salt);
            assertEquals(old.hashParsed(bytes, salt).encode(), stored.encode());
            assertFalse(child.verifyAndAssess(bytes, stored).needsRehash());
            assertTrue(parent.verifyAndAssess(bytes, stored).needsRehash());
            assertFalse(parent.verify(new byte[]{1, 2, 4}, stored));
            var replacement = parent.verifyAndRehash(bytes, stored).replacement().orElseThrow();
            assertTrue(parent.verify(bytes, replacement));
            assertEquals(parent.parameters(), replacement.parameters());
            assertTrue(child.verify(bytes, stored));
        }
    }

    /** Explicit revisions take precedence over the fallback even if only the revision differs. */
    @Test
    void explicitRevisionWinsForEqualAndDifferentFields() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var policy = VerificationPolicy.builder().allowedVersions(Version.V10, Version.V13)
                    .versionlessAs(Version.V13).build();
            var verifier = engine(runtime).toBuilder().verificationPolicy(policy).build();
            var checks = new Passwords(verifier);
            var strict = engine(runtime);
            var strictChecks = new Passwords(strict);
            var input = new byte[]{3, 4};
            for (int length : new int[]{32, 24}) {
                var writer = verifier.toBuilder().version(Version.V10).outputLength(length).build();
                var passwordHash = writer.hashParsed(input, new byte[16]);
                assertEquals(writer.parameters(), checks.checkSource(passwordHash).parameters());
                assertTrue(verifier.verify(input, passwordHash.encode()));
                assertTrue(verifier.assessRehash(passwordHash).reasons().contains(RehashReason.VERSION));
                assertEquals(PasswordPolicyViolation.VERSION, strictChecks.checkSource(passwordHash).violation());
                assertEquals(VerificationStatus.DISALLOWED, strict.verifyDetailed(input, passwordHash).status());
            }
        }
    }

    /** A missing revision requires an explicit policy even when the tag length already differs. */
    @Test
    void omittedRevisionIsNeverInferredFromTheActiveProfile() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var strict = engine(runtime);
            var policy = VerificationPolicy.builder().allowedVersions(Version.V10, Version.V13)
                    .versionlessAs(Version.V10).build();
            var verifier = strict.toBuilder().verificationPolicy(policy).build();
            var wrongRevision = strict.toBuilder().verificationPolicy(
                    VerificationPolicy.builder().versionlessAs(Version.V13).build()).build();
            var checks = new Passwords(verifier);
            var strictChecks = new Passwords(strict);
            var input = new byte[]{5, 6};
            for (int length : new int[]{32, 24}) {
                var writer = verifier.toBuilder().version(Version.V10).outputLength(length).build();
                var explicit = writer.hashParsed(input, new byte[16]);
                var legacy = PasswordHash.parse(explicit.encode().replace("$v=16$", "$"));
                assertFalse(legacy.hasExplicitVersion());
                assertEquals(PasswordPolicyViolation.MISSING_VERSION, strictChecks.checkSource(legacy).violation());
                assertEquals(VerificationStatus.DISALLOWED, strict.verifyDetailed(input, legacy).status());
                assertThrows(IllegalArgumentException.class, () -> strict.assessRehash(legacy));
                assertEquals(writer.parameters(), checks.checkSource(legacy).parameters());
                assertEquals(verifier.assessRehash(explicit), verifier.assessRehash(legacy));
                assertTrue(verifier.verify(input, legacy));
                assertEquals(VerificationStatus.MISMATCH, wrongRevision.verifyDetailed(input, legacy).status());
            }
        }
    }

    /** Alter each stored field independently so no part of the source profile can be ignored. */
    @Test
    void differingFieldsKeepTheirStoredValuesAndPolicyChecks() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var policy = VerificationPolicy.builder().allowedAlgorithms(Algorithm.ARGON2ID, Algorithm.ARGON2I)
                    .allowedVersions(Version.V10, Version.V13).build();
            var base = engine(runtime).toBuilder().outputLength(32).verificationPolicy(policy).build();
            var checks = new Passwords(base);
            var p = base.parameters();
            var input = new byte[]{1, 2};
            var salt = new byte[16];
            for (var source : List.of(
                    p.toBuilder().algorithm(Algorithm.ARGON2I).build(),
                    p.toBuilder().version(Version.V10).build(),
                    p.toBuilder().memory(MemorySize.ofKiB(65)).build(),
                    p.toBuilder().iterations(2).build(),
                    p.toBuilder().parallelism(2).build(),
                    p.toBuilder().outputLength(24).build(),
                    p.toBuilder().keyId(KeyId.of(new byte[]{1})).build())) {
                var stored = base.toBuilder().parameters(source).build().hashParsed(input, salt);
                assertEquals(source, checks.checkSource(stored).parameters());
                assertTrue(base.verify(input, stored));
            }
            var other = base.toBuilder().associatedData(AssociatedData.of(new byte[]{1})).build();
            var foreign = other.hashParsed(input, salt);
            assertEquals(PasswordPolicyViolation.ASSOCIATED_DATA, checks.checkSource(foreign).violation());
            assertEquals(VerificationStatus.DISALLOWED, base.verifyDetailed(input, foreign).status());
        }
    }

    /** Equivalent parameters cannot override the selected key or silently remove a fixed secret. */
    @Test
    void engineReuseRequiresTheSameSecretHandle() {
        try (var rt = Argon2Runtime.builder().workerThreads(1).build();
                var first = Secret.copyOf(new byte[]{1});
                var second = Secret.copyOf(new byte[]{1})) {
            var fixed = engine(rt).toBuilder().secret(first).build();
            var copy = fixed.parameters().toBuilder().build();
            assertNotSame(copy, fixed.parameters());
            assertSame(fixed, fixed.forDerivation(copy, first));
            assertNotSame(fixed, fixed.forDerivation(copy, second));
            assertNotSame(fixed, fixed.forDerivation(copy, null));
        }
    }

    @Test
    void customAndHistoricalProfilesKeepTheSecretAndResolveVersionAndLength() {
        try (var rt = Argon2Runtime.builder().workerThreads(1).build();
                var key = Secret.copyOf(new byte[]{1, 2, 3, 4})) {
            var policy = VerificationPolicy.builder().allowedVersions(Version.V10, Version.V13)
                    .versionlessAs(Version.V10).build();
            var context = AssociatedData.of(new byte[]{9});
            var base = engine(rt).toBuilder().verificationPolicy(policy).associatedData(context)
                    .outputLength(48).secret(key).build();
            var prior = base.toBuilder().memory(MemorySize.ofKiB(96)).version(Version.V10).iterations(2).outputLength(24).build();
            byte[] input = {7, 8};
            var salt = new byte[16];
            var stored = base.hashCustom(input, salt, prior.parameters());
            assertArrayEquals(prior.deriveKey(input, salt, 24), stored.tag());
            assertEquals(24, stored.tagLength());
            assertTrue(base.verify(input, stored));
            String versionless = stored.encode().replace("$v=16$", "$");
            assertNotEquals(stored.encode(), versionless);
            assertTrue(base.verify(input, versionless));
            assertTrue(base.toBuilder().variableOutputLength().build().verify(input, stored));
            assertFalse(base.toBuilder().withoutSecret().build().verify(input, stored));
            var other = base.toBuilder().clearAssociatedData().build();
            assertEquals(VerificationStatus.DISALLOWED, other.verifyDetailed(input, stored).status());
            assertEquals(48, base.hashParsed(input, salt).tagLength());
            assertFalse(key.isClosed());
        }
    }

    @Test
    void rotatedKeysRemainCallScopedAndDoNotLeakIntoLegacyReads() {
        var opened = new ArrayList<Secret>();
        var oldId = KeyId.of(new byte[]{1});
        var newId = KeyId.of(new byte[]{2});
        var ring = new PepperKeyring() {
            private KeyId current = oldId;
            @Override public KeyId currentKeyId() { return current; }
            @Override public Optional<Secret> open(KeyId id) {
                var handle = Secret.copyOf(id.bytes());
                opened.add(handle);
                return Optional.of(handle);
            }
        };
        try (var rt = Argon2Runtime.builder().workerThreads(1).build()) {
            var plain = engine(rt);
            var keyed = plain.toBuilder().keyring(ring)
                    .verificationPolicy(VerificationPolicy.builder().acceptUnpeppered(true).build()).build();
            var salt = new byte[16];
            byte[] input = {17};
            assertNotSame(keyed, keyed.forDerivation(keyed.parameters(), null));
            var first = keyed.hashParsed(input, salt);
            ring.current = newId;
            var second = keyed.hashParsed(input, salt);
            assertEquals(oldId, first.keyId());
            assertEquals(newId, second.keyId());
            assertFalse(Arrays.equals(first.tag(), second.tag()));
            assertTrue(keyed.verify(input, first));
            assertFalse(keyed.verify(new byte[]{18}, second));
            assertTrue(keyed.verify(input, plain.hashParsed(input, salt)));
            assertEquals(4, opened.size());
            assertTrue(opened.stream().allMatch(Secret::isClosed));
            assertTrue(keyed.usesPepper());
        }
    }
}
