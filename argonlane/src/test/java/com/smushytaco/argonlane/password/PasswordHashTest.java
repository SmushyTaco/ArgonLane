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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks stored hash identity and key selection for custom profiles. */
@NullMarked
class PasswordHashTest {
    private static final Argon2 ENGINE = Argon2.builder().memory(MemorySize.ofKiB(64)).parallelism(1).build();
    private final byte[] salt = new byte[16];
    private final byte[] password = {1, 2, 3};

    /** Public callers keep ownership of both arrays when the supplied profile rejects the tag. */
    @Test
    void failedPublicConstructionLeavesCallerBytesIntact() {
        var fixed = ENGINE.parameters().toBuilder().outputLength(32).build();
        var tag = new byte[31];
        salt[0] = 9;
        tag[0] = 7;
        var originalSalt = salt.clone();
        var originalTag = tag.clone();
        assertThrows(IllegalArgumentException.class, () -> PasswordHash.of(fixed, salt, tag));
        assertArrayEquals(originalSalt, salt);
        assertArrayEquals(originalTag, tag);
    }

    @Test
    void profileExposesNormalizedAndExplicitTagLengths() {
        var variable = ENGINE.parameters().toBuilder().variableOutputLength().build();
        assertEquals(Argon2Parameters.DEFAULT_OUTPUT_LENGTH, new PasswordProfile(variable, 16).tagLength());
        assertTrue(variable.outputLength().isEmpty());
        for (int length : new int[] {Argon2Limits.MIN_PHC_OUTPUT_LENGTH, Argon2Limits.MAX_PHC_OUTPUT_LENGTH}) {
            var fixed = variable.toBuilder().outputLength(length).build();
            var profile = new PasswordProfile(fixed, 16);
            assertEquals(length, profile.tagLength());
            var stored = PasswordHash.of(fixed, salt, new byte[length]);
            assertEquals(stored.tagLength(), PasswordProfile.from(stored).tagLength());
        }
    }

    @Test
    void standaloneFieldsRoundTripOnlyTheStoredValuesAndRequireExplicitResolution() {
        var fields = new Argon2ParameterFields(MemorySize.ofKiB(67), 2, 2, KeyId.of(new byte[] {1}), AssociatedData.of(new byte[] {2}));
        var parsed = Argon2ParameterFields.parse("p=2,data=Ag,t=2,keyid=AQ,m=67");
        assertEquals(fields, parsed);
        assertEquals("m=67,t=2,p=2,keyid=AQ,data=Ag", parsed.encode());
        for (var algorithm : Algorithm.values()) {
            for (var version : Version.values()) {
                var builder = Argon2Parameters.builder().algorithm(algorithm).version(version).memory(MemorySize.ofKiB(67))
                        .iterations(2).parallelism(2).keyId(parsed.keyId()).associatedData(parsed.associatedData());
                for (var parameters : List.of(builder.build(), builder.outputLength(24).build())) {
                    assertEquals(fields, parameters.fields());
                    assertEquals(parsed, Argon2ParameterFields.parse(parameters.encodeParams()));
                    assertEquals(parameters, parsed.resolve(algorithm, version, parameters.outputLength()));
                }
            }
        }
    }

    @Test
    void standaloneFieldsRejectMalformedAndIncompleteInputs() {
        for (var text : List.of("", "m=64,t=1", "m=64,t=1,p=2,p=1", "m=64,t=1,p=1,v=19",
                "m=8,t=1,p=2", "m=064,t=2,p=1", "m=64,t=1,p=1,data=Ag==", "m=64,t=1,p=1,keyid="))
            assertThrows(IllegalArgumentException.class, () -> Argon2ParameterFields.parse(text));
    }

    @Test
    void resolvingARevisionNeverChangesTheOriginalRecord() {
        var id = KeyId.of(new byte[] {7});
        for (var version : Version.values()) {
            var engine = ENGINE.toBuilder().version(version).keyId(id).build();
            var explicit = engine.hashParsed(password, salt);
            var text = explicit.encode().replace("$v=" + version.number(), "");
            var parsed = PasswordHash.parse(text);
            assertTrue(parsed.explicitVersion().isEmpty());
            assertEquals(id, parsed.keyId());
            assertEquals(explicit.fields(), parsed.fields());
            assertThrows(IllegalArgumentException.class, parsed::parameters);
            var resolved = parsed.parameters(version);
            assertEquals(explicit.parameters(), resolved);
            assertEquals(PasswordProfile.from(explicit), PasswordProfile.from(parsed, version));
            assertEquals(explicit, PasswordHash.of(resolved, parsed.salt(), parsed.tag()));
            assertEquals(text, parsed.encode());
            assertFalse(parsed.hasExplicitVersion());
            assertEquals(parsed, PasswordHash.parse(text));
            assertFalse(engine.verify(password, parsed));
            var reader = engine.toBuilder().verificationPolicy(
                    VerificationPolicy.builder().versionlessAs(version).build()).build();
            assertTrue(reader.verify(password, parsed));
            var conflict = version == Version.V10 ? Version.V13 : Version.V10;
            assertThrows(IllegalArgumentException.class, () -> explicit.parameters(conflict));
            assertEquals(explicit.parameters(), explicit.parameters(version));
        }
    }

    @Test
    void metadataDoesNotRequireARevisionOrExposeRoundedWorkspaceSizes() {
        var data = AssociatedData.of(new byte[] {2, 4});
        var engine = ENGINE.toBuilder().algorithm(Algorithm.ARGON2I).memory(MemorySize.ofKiB(67)).iterations(2)
                .parallelism(2).associatedData(data).outputLength(24).build();
        var hash = engine.hashParsed(password, salt);
        var legacy = PasswordHash.parse(hash.encode().replace("$v=19", ""));
        for (var parsed : new PasswordHash[] {hash, legacy}) {
            assertEquals(Algorithm.ARGON2I, parsed.algorithm());
            assertEquals(67, parsed.memory().toKiBExact());
            assertEquals(2, parsed.iterations());
            assertEquals(2, parsed.parallelism());
            assertEquals(data, parsed.associatedData());
            assertEquals(salt.length, parsed.saltLength());
            assertEquals(24, parsed.tagLength());
        }
        assertFalse(legacy.hasExplicitVersion());
        assertThrows(IllegalArgumentException.class, legacy::parameters);
    }

    @Test
    void versionlessRecordsStillValidateCostsAndMetadataAtParseTime() {
        var text = ENGINE.hash(password).replace("$v=19", "");
        assertTrue(PasswordHash.tryParse(text.replace("m=64", "m=1")).isEmpty());
        assertTrue(PasswordHash.tryParse(text.replace("p=1", "p=1,p=2")).isEmpty());
        assertTrue(PasswordHash.tryParse(text.replace("t=3", "t=0")).isEmpty());
    }

    @Test
    void hashesCompareAllStoredFieldsIncludingVersionPresence() {
        var params = ENGINE.parameters().toBuilder().version(Version.V10).build();
        var tag = new byte[16];
        var hash = PasswordHash.of(params, salt, tag);
        var parsed = PasswordHash.parse(hash.encode());
        assertEquals(hash, parsed);
        assertEquals(hash.hashCode(), parsed.hashCode());
        assertEquals(1, new HashSet<>(List.of(hash, parsed)).size());
        assertNotEquals(hash, PasswordHash.parse(hash.encode().replace("$v=16", "")));
        assertNotEquals(hash, PasswordHash.of(ENGINE.parameters(), salt, tag));
        tag[0] = 1;
        assertNotEquals(hash, PasswordHash.of(params, salt, tag));
        tag[0] = 0;
        salt[0] = 1;
        assertNotEquals(hash, PasswordHash.of(params, salt, tag));
        assertEquals("PasswordHash[redacted]", hash.toString());
        for (var version : Version.values()) assertSame(version, Version.fromNumber(version.number()));
    }

    @Test
    void rotatingEnginesRejectStaticIdsInEitherOrderAndReadHistoricalRecords() {
        var current = KeyId.of(new byte[] {1});
        var old = KeyId.of(new byte[] {2});
        var selections = new AtomicInteger();
        var opens = new AtomicInteger();
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                selections.incrementAndGet();
                return current;
            }

            @Override public Optional<Secret> open(KeyId id) {
                opens.incrementAndGet();
                return Optional.of(Secret.copyOf(id.bytes()));
            }
        };
        var labelled = ENGINE.toBuilder().keyId(old).build();
        var profile = PasswordProfile.from(labelled);
        var copied = ENGINE.toBuilder().keyring(keys).profile(profile);
        var matching = ENGINE.toBuilder().keyId(current).keyring(keys);
        var imported = ENGINE.toBuilder().parameters(labelled.parameters()).keyring(keys);
        assertThrows(IllegalArgumentException.class, () -> labelled.withKeyring(keys));
        assertThrows(IllegalArgumentException.class, copied::build);
        assertThrows(IllegalArgumentException.class, matching::build);
        assertThrows(IllegalArgumentException.class, imported::build);
        assertEquals(old, imported.withoutSecret().build().parameters().keyId());
        var rotating = copied.clearKeyId().build();
        assertTrue(rotating.parameters().keyId().isEmpty());
        assertEquals(0, selections.get());
        assertEquals(0, opens.get());
        try (var secret = Secret.copyOf(old.bytes())) {
            var historical = labelled.withSecret(secret).hashParsed(password, salt);
            assertTrue(rotating.verify(password, historical));
            assertEquals(0, selections.get());
            assertEquals(1, opens.get());
            var replacement = rotating.verifyAndRehash(password, historical).replacement().orElseThrow();
            assertEquals(current, replacement.keyId());
            assertEquals(1, selections.get());
            assertEquals(3, opens.get());
            assertTrue(rotating.verify(password, replacement));
            assertFalse(secret.isClosed());
        }
    }

    @Test
    void customKeySelectionChecksTheSameSnapshotBeforeOpeningSecrets() {
        var calls = new AtomicInteger();
        var opens = new AtomicInteger();
        var current = KeyId.of(new byte[] {1});
        var previous = KeyId.of(new byte[] {2});
        var engine = ENGINE.withKeyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                calls.incrementAndGet();
                return current;
            }

            @Override public Optional<Secret> open(KeyId id) {
                opens.incrementAndGet();
                return Optional.of(Secret.copyOf(id.bytes()));
            }
        });
        assertTrue(engine.usesPepper());
        assertFalse(ENGINE.usesPepper());
        var other = engine.parameters().toBuilder().keyId(previous).build();
        var chars = "test".toCharArray();
        assertThrows(IllegalArgumentException.class, () -> engine.hashCustom(password, salt, other));
        assertThrows(IllegalArgumentException.class, () -> engine.hashCustom(chars, salt, other));
        assertEquals(0, opens.get());
        var selected = other.toBuilder().keyId(current).build();
        assertEquals(current, engine.hashCustom(password, salt, selected).parameters().keyId());
        assertEquals(current, engine.hashCustom(chars, salt, engine.parameters()).parameters().keyId());
        var builder = engine.toBuilder().keyId(previous);
        assertThrows(IllegalArgumentException.class, builder::build);
        assertEquals(current, builder.clearKeyId().build().hashParsed(password).keyId());
        assertEquals(5, calls.get());
        assertEquals(3, opens.get());
        assertEquals(previous, ENGINE.hashCustom(password, salt, other).parameters().keyId());
    }
}
