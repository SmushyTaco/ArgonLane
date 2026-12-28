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
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.RehashReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks key rotation, verification ceilings and invalid inputs before native work. */
@NullMarked
@Timeout(30)
class VerificationGuardTest {
    private static final byte[] SALT = new byte[16];
    private static final byte[] PASSWORD = {0, 1, -1};

    @Test
    void rotationIsAuthenticatedAndContextBound() {
        var current = new AtomicInteger(1);
        var keys =
                new PepperKeyring() {
                    public KeyId currentKeyId() {
                        return KeyId.of(new byte[] {(byte) current.get()});
                    }

                    public Optional<Secret> open(KeyId id) {
                        if (id.bytes()[0] < 0) return Optional.empty();
                        return Optional.of(Secret.copyOf(id.bytes()));
                    }
                };
        var engine =
                Argon2.builder()
                        .memory(MemorySize.ofKiB(64))
                        .associatedData(AssociatedData.of(new byte[] {5}))
                        .build()
                        .withKeyring(keys);
        var old = engine.hash(PASSWORD);
        current.set(2);
        assertTrue(engine.verifyAndRehash(new byte[0], old).replacement().isEmpty());
        var upgrade = engine.verifyAndRehash(PASSWORD, old);
        assertEquals(Set.of(RehashReason.KEY_ROTATION), upgrade.verification().reasons());
        var replacement = upgrade.replacement().orElseThrow();
        assertEquals(keys.currentKeyId(), replacement.parameters().keyId());
        assertTrue(engine.verify(PASSWORD, replacement));
        assertEquals(
                VerificationStatus.UNKNOWN_KEY_ID,
                engine.verifyDetailed(PASSWORD, old.replace("keyid=AQ", "keyid=/w")).status());
        var wrongContext = engine.toBuilder().associatedData(AssociatedData.empty()).build();
        assertEquals(
                VerificationStatus.DISALLOWED, wrongContext.verifyDetailed(PASSWORD, old).status());
    }

    @Test
    void verificationCeilingsAndFailuresPrecedeNativeWork() {
        try (var rt = Argon2Runtime.builder().build()) {
            var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
            var encoded = engine.hash(PASSWORD);
            for (String disallowed :
                    List.of(
                            encoded.replace("m=64", "m=2147483648"),
                            encoded.replace("t=3", "t=200"),
                            encoded.replace("p=4", "p=8")
                                    .replace("m=64", "m=128")
                                    .replace("v=19", "v=16"))) {
                assertEquals(
                        VerificationStatus.DISALLOWED,
                        engine.verifyDetailed(PASSWORD, disallowed).status());
            }
            assertEquals(1, rt.statistics().completedOperations());
            assertEquals(0, rt.statistics().rejectedOperations());
            assertThrows(IllegalArgumentException.class, () -> engine.deriveKey(PASSWORD, SALT, 3));
            assertThrows(IllegalArgumentException.class, () -> engine.hash(PASSWORD, new byte[49]));
            assertThrows(IllegalArgumentException.class, () -> engine.hash(PASSWORD, new byte[7]));
            assertEquals(1, rt.statistics().completedOperations());
        }
    }

    @Test
    void malformedAndExtremeInputs() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        assertThrows(IllegalArgumentException.class, () -> engine.hash(new char[] {'x', '\ud800'}));
        var hash = engine.hash(PASSWORD);
        for (var bad :
                List.of(
                        "m=0",
                        "m=-1",
                        "m=4294967296",
                        "m=064",
                        "m=64,data=A",
                        "m=64,extension=1")) {
            assertEquals(
                    VerificationStatus.MALFORMED,
                    engine.verifyDetailed(PASSWORD, hash.replace("m=64", bad)).status());
        }
        assertThrows(
                IllegalArgumentException.class, () -> engine.deriveKey(PASSWORD, new byte[7], 32));
        assertThrows(IllegalArgumentException.class, () -> engine.deriveKey(PASSWORD, SALT, 3));
        assertEquals(4, engine.deriveKey(PASSWORD, SALT, 4).length);
        var alias = new byte[32];
        assertThrows(
                IllegalArgumentException.class, () -> engine.deriveKeyInto(alias, SALT, alias));
    }
}
