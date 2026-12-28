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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

/** Ensures callback activity cannot separate the encoded salt from the derivation input. */
@NullMarked
class SaltSnapshotTest {
    /** A custom random source may keep the buffer passed to it long after a write completes. */
    @Test
    void generatedRecordsOwnTheirSaltAndTagAcrossLaterWrites() {
        var retained = new AtomicReference<byte[]>();
        var random = new SecureRandom() {
            @Override public void nextBytes(byte[] bytes) {
                Arrays.fill(bytes, (byte) 5);
                retained.set(bytes);
            }
        };
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).secureRandom(random).build();
        byte[] password = {1, 2};
        var first = engine.hashParsed(password);
        var encoded = first.encode();
        Objects.requireNonNull(retained.get())[0]++;
        first.salt()[0]++;
        first.tag()[0]++;
        var replacement = engine.writeAfterAuthentication(password).replacement().orElseThrow();
        assertEquals(encoded, replacement);
        assertEquals(encoded, first.encode());
        assertTrue(engine.verify(password, first));
        assertEquals(PasswordHash.parse(encoded), first);
    }

    @Test
    @SuppressWarnings("ExtractMethodRecommender")
    void everyExplicitSaltOverloadPinsTheSaltAcrossCompletionCallbacks() {
        var salt = new byte[16];
        var observer = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) {
                salt[0]++;
            }
        };
        try (var runtime = Argon2Runtime.builder().listener(observer).build()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).build();
            var reader = Argon2.of(engine.parameters());
            byte[] bytes = {97, 98};
            char[] chars = {'a', 'b'};
            var operations = List.<Supplier<PasswordHash>>of(
                    () -> PasswordHash.parse(engine.hash(bytes, salt)),
                    () -> PasswordHash.parse(engine.hash(chars, salt)),
                    () -> engine.hashParsed(bytes, salt),
                    () -> engine.hashParsed(chars, salt),
                    () -> engine.hashCustom(bytes, salt, engine.parameters()),
                    () -> engine.hashCustom(chars, salt, engine.parameters()));
            for (var operation : operations) {
                var before = salt.clone();
                var result = operation.get();
                assertEquals(before[0] + 1, salt[0]);
                assertArrayEquals(before, result.salt());
                assertTrue(reader.verify(bytes, result));
            }
        }
    }

    @Test
    void saltIsCapturedBeforeKeySelectionAndInvalidSaltsAreRejectedFirst() {
        var salt = new byte[16];
        var original = salt.clone();
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                salt[0]++;
                return KeyId.of(new byte[] {1});
            }

            @Override public Optional<Secret> open(KeyId id) {
                salt[1]++;
                return Optional.of(Secret.copyOf(id.bytes()));
            }
        };
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).keyring(keys).build();
        var password = new byte[] {3};
        var invalid = new byte[Argon2Limits.MAX_PHC_SALT_LENGTH + 1];
        var failure = assertThrows(PasswordPolicyException.class, () -> engine.hashParsed(password, invalid));
        assertEquals(PasswordPolicyViolation.SALT_LENGTH, failure.violation());
        assertArrayEquals(original, salt);
        var hash = engine.hashParsed(password, salt);
        assertEquals(1, salt[0]);
        assertEquals(1, salt[1]);
        assertArrayEquals(original, hash.salt());
        var encoded = hash.encode();
        salt[2]++;
        hash.salt()[0]++;
        hash.tag()[0]++;
        assertTrue(engine.verify(password, hash));
        assertEquals(encoded, hash.encode());
        assertEquals(hash, PasswordHash.parse(encoded));
    }
}
