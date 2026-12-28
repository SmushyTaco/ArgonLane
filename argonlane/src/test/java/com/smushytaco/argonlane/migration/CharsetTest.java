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

package com.smushytaco.argonlane.migration;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.lang.reflect.Modifier;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static java.nio.charset.StandardCharsets.*;
import static org.junit.jupiter.api.Assertions.*;

/** Public character input coverage and authenticated encoding transitions. */
@NullMarked
class CharsetTest {
    private final Argon2 engine = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();
    private final char[] text = {0xe9, 'a'};
    private final byte[] salt = new byte[16];

    /** The two cross-engine factories enforce identity and preserve the requested encodings. */
    @Test
    void betweenChecksIdentityIndependentlyOfEncoding() {
        var plain = assertThrows(IllegalArgumentException.class, () -> PasswordMigration.between(engine, engine));
        var encoded = assertThrows(IllegalArgumentException.class,
                () -> PasswordMigration.between(engine, ISO_8859_1, engine, UTF_8));
        assertEquals(plain.getMessage(), encoded.getMessage());

        var destination = engine.toBuilder().build();
        var defaults = PasswordMigration.between(engine, destination);
        var explicit = PasswordMigration.between(engine, UTF_8, destination, UTF_8);
        var transcode = PasswordMigration.between(engine, ISO_8859_1, destination, UTF_8);
        var stored = engine.hashParsed(text, salt);
        var assessment = defaults.planRehash(stored).assessment().orElseThrow();
        assertEquals(UTF_8, defaults.sourceCharset());
        assertEquals(UTF_8, defaults.destinationCharset());
        assertTrue(assessment.engineChanged());
        assertFalse(assessment.charsetChanged());
        assertEquals(assessment, explicit.planRehash(stored).assessment().orElseThrow());
        assertEquals(ISO_8859_1, transcode.sourceCharset());
        assertEquals(UTF_8, transcode.destinationCharset());
        var legacy = engine.hashParsed(text, ISO_8859_1, salt);
        var changed = transcode.planRehash(legacy).assessment().orElseThrow();
        assertTrue(changed.engineChanged());
        assertTrue(changed.charsetChanged());
    }

    @Test
    void everyCharacterOperationHasAMatchingCharsetOverload() throws ReflectiveOperationException {
        for (var owner : new Class<?>[]{Argon2.class, PasswordMigration.class, RehashPlan.class}) {
            for (var method : owner.getDeclaredMethods()) {
                var types = new ArrayList<>(Arrays.asList(method.getParameterTypes()));
                if (!Modifier.isPublic(method.getModifiers()) || types.isEmpty()
                        || types.getFirst() != char[].class || types.contains(Charset.class)) continue;
                types.add(1, Charset.class);
                var overload = owner.getMethod(method.getName(), types.toArray(Class<?>[]::new));
                assertEquals(method.getReturnType(), overload.getReturnType());
            }
        }
    }

    @Test
    void scopedOutputsAndOwnedKeysUseTheOriginalBytes() {
        var bytes = new byte[]{(byte) 0xe9, 'a'};
        var expected = engine.deriveKey(bytes, salt, 16);
        var out = new byte[16];
        var segment = MemorySegment.ofArray(out);
        try (var memory = Argon2Workspace.allocate(engine.parameters());
                var secret = engine.deriveSecret(text, ISO_8859_1, salt, 16)) {
            secret.copyTo(segment);
            assertArrayEquals(expected, out);
            Arrays.fill(out, (byte) 0);
            engine.deriveKeyInto(text, ISO_8859_1, salt, segment, memory);
            assertArrayEquals(expected, out);
            var padded = new byte[18];
            engine.deriveKeyInto(text, ISO_8859_1, salt, padded, 1, 16, memory);
            assertArrayEquals(expected, Arrays.copyOfRange(padded, 1, 17));
            assertEquals(0, padded[0]);
            assertEquals(0, padded[17]);
        }
        assertArrayEquals(expected, engine.deriveSecretKey(text, ISO_8859_1, salt, "AES", 16).getEncoded());
    }

    @Test
    void singleEncodingOperationsPreserveTheEncodingOnRehash() {
        var parsed = engine.hashParsed(text, ISO_8859_1, salt);
        assertEquals(parsed, engine.hashCustom(text, ISO_8859_1, salt, engine.parameters()));
        var stronger = engine.toBuilder().iterations(2).build();
        assertTrue(stronger.verifyDetailed(text, ISO_8859_1, parsed.encode()).matches());
        assertTrue(stronger.verifyAndAssess(text, ISO_8859_1, parsed).needsRehash());
        var result = stronger.verifyAndRehash(text, ISO_8859_1, parsed.encode());
        var replacement = result.replacement().orElseThrow();
        assertTrue(stronger.verify(text, ISO_8859_1, replacement));
        assertFalse(stronger.verify(text, replacement));
        var write = engine.writeAfterAuthentication(text, ISO_8859_1);
        assertTrue(engine.verify(text, ISO_8859_1, write.replacement().orElseThrow()));
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                engine.writeAfterAuthentication(text, US_ASCII).deferralReason().orElseThrow());
    }

    @Test
    @SuppressWarnings("CharsetObjectCanBeUsed")
    void identicalProfileAndEvenIdenticalBytesStillMigrateOnce() {
        var migration = PasswordMigration.within(engine, ISO_8859_1, UTF_8);
        var ascii = new char[]{'x'};
        var passwordHash = engine.hashParsed(ascii, ISO_8859_1);
        var plan = migration.planRehash(passwordHash).plan().orElseThrow();
        assertTrue(plan.assessment().reasons().contains(RehashReason.CHARSET_CHANGE));
        assertFalse(migration.canUpgradeAutomatically(passwordHash.encode()));
        var result = migration.verifyAndMigrate(ascii, passwordHash);
        var replacement = result.replacement().orElseThrow();
        assertNotEquals(passwordHash.encode(), replacement);
        assertEquals(MigrationStatus.CURRENT, PasswordMigration.within(engine)
                .verifyAndMigrate(ascii, replacement).status());
        var binary = new byte[]{'x'};
        assertThrows(IllegalStateException.class, () -> migration.verifyAndMigrate(binary, passwordHash));
        var alias = PasswordMigration.within(engine, Charset.forName("UTF8"), UTF_8);
        assertEquals(MigrationStatus.CURRENT, alias.verifyAndMigrate(ascii, passwordHash).status());
    }

    @Test
    void keepsAPrivateCharacterSnapshotAcrossPolicyCallbacks() {
        var original = text.clone();
        var context = new AtomicReference<@Nullable RehashContext>();
        var policy = VerificationPolicy.builder().rehashPolicy(c -> {
            context.set(c);
            Arrays.fill(text, 'x');
            return c.charsetChanged();
        }).build();
        var target = engine.toBuilder().verificationPolicy(policy).build();
        var migration = PasswordMigration.between(engine, ISO_8859_1, target, UTF_8);
        var stored = engine.hash(original, ISO_8859_1);
        assertFalse(migration.verifyAndMigrate(new char[]{'x'}, stored).authenticated());
        assertNull(context.get());
        var result = migration.verifyAndMigrate(text, stored);
        var observed = context.getAndSet(null);
        assertNotNull(observed);
        assertEquals(ISO_8859_1, observed.sourceCharset().orElseThrow());
        assertEquals(UTF_8, observed.destinationCharset().orElseThrow());
        assertTrue(observed.migrationRequested());
        String replacement = result.replacement().orElseThrow();
        assertTrue(target.verify(original, replacement));
        assertFalse(target.verify(text, replacement));
        assertFalse(target.verify(original, ISO_8859_1, replacement));
    }

    @Test
    void sourceRefusalsFailAndDestinationRefusalsPreserveAuthentication() {
        var stored = engine.hashParsed(text, ISO_8859_1);
        var migration = PasswordMigration.within(engine, ISO_8859_1, US_ASCII);
        assertFalse(migration.verifyAndMigrate(text, US_ASCII, stored).authenticated());
        var deferred = migration.verifyAndMigrate(text, stored);
        assertTrue(deferred.authenticated());
        assertTrue(deferred.replacement().isEmpty());
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED, deferred.deferralReason().orElseThrow());
        var constrained = engine.toBuilder().verificationPolicy(
                VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(2)).build()).build();
        var limited = PasswordMigration.within(constrained).verifyAndMigrate(text, ISO_8859_1, stored.encode());
        assertTrue(limited.authenticated());
        assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, limited.deferralReason().orElseThrow());
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, limited.violation().orElseThrow());
    }

    @Test
    void plansUseTheDestinationEncodingAndHonorPolicyAndCostProtections() {
        var stored = engine.hashParsed(text);
        var migration = PasswordMigration.within(engine, UTF_8, ISO_8859_1);
        var plan = migration.planRehash(stored).plan().orElseThrow();
        assertEquals(ISO_8859_1, plan.destinationCharset().orElseThrow());
        assertTrue(engine.verify(text, ISO_8859_1, plan.hashIfRecommended(text).orElseThrow()));
        assertThrows(IllegalArgumentException.class, () -> plan.hashAfterApproval(text, UTF_16BE));
        var higher = engine.toBuilder().iterations(2).build().hashParsed(text);
        assertEquals(MigrationDeferralReason.COST_REDUCTION, migration.verifyAndMigrate(text, higher).deferralReason().orElseThrow());
        var veto = engine.toBuilder().verificationPolicy(
                VerificationPolicy.builder().rehashPolicy(c -> !c.charsetChanged()).build()).build();
        var refused = PasswordMigration.within(veto, UTF_8, ISO_8859_1).verifyAndMigrate(text, stored);
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, refused.deferralReason().orElseThrow());
    }

    @Test
    void singleEncodingMetadataMatchesThePolicyUsedAtLogin() {
        var policy = VerificationPolicy.builder().rehashPolicy(context ->
                context.sourceEncoding().equals(PasswordEncoding.text(ISO_8859_1)) && !context.charsetChanged()).build();
        var custom = engine.toBuilder().verificationPolicy(policy).build();
        var stored = custom.hashParsed(text, ISO_8859_1);
        var encoded = stored.encode();
        assertFalse(custom.needsRehash(stored));
        assertTrue(custom.verifyAndAssess(text, ISO_8859_1, stored).needsRehash());
        assertTrue(custom.needsRehash(stored, ISO_8859_1));
        assertTrue(custom.needsRehash(encoded, ISO_8859_1));
        assertTrue(custom.assessRehash(stored, ISO_8859_1).recommended());
        assertTrue(custom.assessRehash(encoded, ISO_8859_1).recommended());
        assertTrue(custom.assessRehash(stored, engine.parameters().version(), ISO_8859_1).recommended());
    }

    @Test
    void perRecordPlanningKeepsTheDestinationAndCopiesPreservePermissionsAndRouteIntent() {
        var original = PasswordMigration.within(engine);
        var stored = engine.hashParsed(text, ISO_8859_1);
        var encoded = stored.encode();
        assertEquals(MigrationDecision.Status.CURRENT, original.planRehash(stored).status());
        var decision = original.planRehash(stored, ISO_8859_1);
        assertEquals(MigrationDecision.Status.RECOMMENDED, decision.status());
        assertEquals(UTF_8, decision.plan().orElseThrow().destinationCharset().orElseThrow());
        assertFalse(original.canUpgradeAutomatically(encoded, ISO_8859_1));
        assertFalse(original.canUpgradeAutomatically(stored, ISO_8859_1));
        assertTrue(original.verifyAndMigrate(text, ISO_8859_1, stored).replacement().isPresent());
        var tagged = original.toBuilder().routeChanged(true).sourceCharset(ISO_8859_1)
                .destinationCharset(ISO_8859_1).build().toBuilder().build();
        assertTrue(tagged.canUpgradeAutomatically(encoded, ISO_8859_1));
        assertTrue(tagged.canUpgradeAutomatically(stored, ISO_8859_1));
        assertFalse(tagged.canUpgradeAutomatically(encoded, UTF_8));
        assertFalse(tagged.canUpgradeAutomatically(stored, UTF_8));
        assertEquals(UTF_8, original.sourceCharset());
        assertEquals(UTF_8, original.destinationCharset());
        var higher = engine.toBuilder().iterations(2).build();
        var costly = higher.hashParsed(text, ISO_8859_1);
        var policy = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        var copy = PasswordMigration.between(higher, engine).toBuilder().policy(policy).build().toBuilder().build();
        assertEquals(MigrationDecision.Status.RECOMMENDED, copy.planRehash(costly, ISO_8859_1).status());
    }

    @Test
    void decodeOnlyCharsetsFailEvenWhenVerificationWouldShortCircuit() {
        var decoder = Charset.forName("ISO-2022-CN");
        var migration = PasswordMigration.within(engine);
        var builder = migration.toBuilder();
        var stored = engine.hashParsed(text);
        var plan = migration.planRehash(stored).plan().orElseThrow();
        assertThrows(IllegalArgumentException.class, () -> builder.sourceCharset(decoder));
        assertThrows(IllegalArgumentException.class, () -> builder.destinationCharset(decoder));
        assertThrows(IllegalArgumentException.class, () -> migration.verifyAndMigrate(text, decoder, "invalid"));
        assertThrows(IllegalArgumentException.class, () -> migration.planRehash(stored, decoder));
        assertThrows(IllegalArgumentException.class, () -> migration.canUpgradeAutomatically("invalid", decoder));
        assertThrows(IllegalArgumentException.class, () -> engine.hash(text, decoder));
        assertThrows(IllegalArgumentException.class, () -> engine.deriveKey(text, decoder, salt, 16));
        assertThrows(IllegalArgumentException.class, () -> engine.needsRehash(stored, decoder));
        assertThrows(IllegalArgumentException.class, () -> engine.verify(text, decoder, "invalid"));
        assertThrows(IllegalArgumentException.class, () -> engine.verifyDetailed(text, decoder, "invalid"));
        assertThrows(IllegalArgumentException.class, () -> engine.verifyAndAssess(text, decoder, "invalid"));
        assertThrows(IllegalArgumentException.class, () -> engine.verifyAndRehash(text, decoder, "invalid"));
        assertThrows(IllegalArgumentException.class, () -> plan.hashIfRecommended(text, decoder));
    }

    /** A plan may consume verified bytes only when no character conversion is needed. */
    @Test
    @SuppressWarnings("CharsetObjectCanBeUsed")
    void transitionPinsBothEncodingsBeforeAnyReplacement() {
        var latin = new byte[]{(byte) 0xe9, 'a'};
        var stored = engine.hashParsed(latin);
        var route = PasswordMigration.within(engine, ISO_8859_1, UTF_8);
        var plan = route.planRehash(stored).plan().orElseThrow();
        assertTrue(engine.verify(latin, stored));
        assertTrue(plan.charsetChanged());
        assertEquals(ISO_8859_1, plan.sourceCharset().orElseThrow());
        assertEquals(UTF_8, plan.destinationCharset().orElseThrow());
        assertThrows(IllegalStateException.class, () -> plan.hashIfRecommended(latin));
        assertThrows(IllegalStateException.class, () -> plan.hashAfterApproval(latin));
        assertThrows(IllegalArgumentException.class, () -> plan.hashIfRecommended(text, ISO_8859_1));
        assertThrows(IllegalArgumentException.class, () -> plan.hashAfterApproval(text, UTF_16BE));
        var actual = plan.hashIfRecommended(text, Charset.forName("UTF8")).orElseThrow();
        assertTrue(engine.verify(text, actual));
        assertFalse(engine.verify(latin, actual));
        assertTrue(engine.verify(text, plan.hashAfterApproval(text)));
        var binary = PasswordEncoding.binary();
        assertThrows(IllegalStateException.class, () -> route.planRehash(stored, binary));
        assertFalse(route.canUpgradeAutomatically(stored.encode(), binary));
        assertFalse(route.canUpgradeAutomatically(stored, binary));
    }

    /** Binary authentication, metadata assessments and migration all agree on the policy input. */
    @Test
    @SuppressWarnings("java:S5961")
    void binaryCredentialsHaveNoImplicitCharset() {
        var seen = new AtomicReference<@Nullable RehashContext>();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            seen.set(context);
            return context.sourceEncoding().isBinary();
        }).build();
        var custom = engine.toBuilder().verificationPolicy(policy).build();
        var opaque = new byte[]{(byte) 0xe9, 'a'};
        var stored = custom.hashParsed(opaque);
        var encoded = stored.encode();
        var binary = PasswordEncoding.binary();
        var version = stored.parameters().version();
        assertTrue(custom.verifyAndAssess(opaque, stored).needsRehash());
        var context = seen.getAndSet(null);
        assertNotNull(context);
        assertSame(binary, context.sourceEncoding());
        assertSame(binary, context.destinationEncoding());
        assertTrue(context.sourceCharset().isEmpty());
        assertTrue(context.destinationCharset().isEmpty());
        assertFalse(context.charsetChanged());
        assertTrue(custom.needsRehash(encoded, binary));
        assertTrue(custom.needsRehash(stored, binary));
        assertTrue(custom.assessRehash(encoded, binary).recommended());
        assertTrue(custom.assessRehash(stored, version, binary).recommended());
        assertFalse(custom.needsRehash(stored));
        seen.set(null);
        assertFalse(custom.verifyAndAssess(text, ISO_8859_1, stored).needsRehash());
        var textContext = seen.getAndSet(null);
        assertNotNull(textContext);
        assertEquals(PasswordEncoding.text(ISO_8859_1), textContext.sourceEncoding());
        assertTrue(custom.verify(opaque, custom.verifyAndRehash(opaque, encoded).replacement().orElseThrow()));
        var route = PasswordMigration.within(custom);
        assertTrue(route.canUpgradeAutomatically(encoded, binary));
        assertTrue(route.canUpgradeAutomatically(stored, binary));
        assertFalse(route.canUpgradeAutomatically(encoded));
        assertFalse(route.canUpgradeAutomatically(stored));
        var plan = route.planRehash(stored, binary).plan().orElseThrow();
        assertTrue(plan.sourceCharset().isEmpty());
        assertTrue(plan.destinationCharset().isEmpty());
        assertFalse(plan.charsetChanged());
        assertTrue(custom.verify(opaque, plan.hashIfRecommended(opaque).orElseThrow()));
        assertThrows(IllegalStateException.class, () -> plan.hashIfRecommended(text));
        assertThrows(IllegalStateException.class, () -> plan.hashAfterApproval(text, ISO_8859_1));
        seen.set(null);
        var migrated = route.verifyAndMigrate(opaque, stored);
        var migrationContext = seen.getAndSet(null);
        assertNotNull(migrationContext);
        assertSame(binary, migrationContext.sourceEncoding());
        assertTrue(custom.verify(opaque, migrated.replacement().orElseThrow()));
        assertFalse(custom.verifyAndRehash(text, ISO_8859_1, encoded).replacement().isPresent());
    }

    /** A binary marker cannot authorize implicit decoding in either direction. */
    @Test
    void mixedPolicyContextsAreRejected() {
        var stored = engine.hashParsed(text);
        var parameters = stored.parameters();
        var binary = PasswordEncoding.binary();
        var utf8 = PasswordEncoding.UTF_8;
        assertThrows(IllegalArgumentException.class, () -> new RehashContext(stored, parameters, parameters,
                16, false, MigrationIntent.NONE, binary, utf8));
        assertThrows(IllegalArgumentException.class, () -> new RehashContext(stored, parameters, parameters,
                16, false, MigrationIntent.NONE, utf8, binary));
    }

    @Test
    void unmappableInputIsARefusalBeforeAssessmentOrDerivation() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var reader = engine.toBuilder().runtime(runtime).verificationPolicy(VerificationPolicy.builder()
                    .rehashPolicy(_ -> fail("An unmappable password cannot be assessed")).build()).build();
            var stored = engine.hashParsed(new char[]{'a'}, US_ASCII, salt);
            var encoded = stored.encode();
            var expected = stored.tag();
            var before = runtime.statistics();
            assertFalse(reader.verify(text, US_ASCII, stored));
            assertFalse(reader.verify(text, US_ASCII, encoded));
            assertFalse(reader.verifyRaw(text, US_ASCII, salt, expected));
            assertEquals(VerificationStatus.UNMAPPABLE, reader.verifyDetailed(text, US_ASCII, stored).status());
            assertEquals(VerificationStatus.UNMAPPABLE, reader.verifyDetailed(text, US_ASCII, encoded).status());
            for (var check : List.of(reader.verifyAndAssess(text, US_ASCII, stored),
                    reader.verifyAndAssess(text, US_ASCII, encoded))) {
                assertEquals(VerificationStatus.UNMAPPABLE, check.status());
                assertTrue(check.assessment().isEmpty());
            }
            for (var upgrade : List.of(reader.verifyAndRehash(text, US_ASCII, stored),
                    reader.verifyAndRehash(text, US_ASCII, encoded))) {
                assertEquals(VerificationStatus.UNMAPPABLE, upgrade.verification().status());
                assertTrue(upgrade.replacement().isEmpty());
            }
            assertEquals(MigrationStatus.AUTHENTICATION_FAILED,
                    PasswordMigration.within(reader, US_ASCII, UTF_8).verifyAndMigrate(text, stored).status());
            assertEquals(before, runtime.statistics());
        }
    }

    @Test
    void malformedTextInvalidRecordsAndStrictWritesRemainDistinct() {
        char[] malformed = {'\ud800'};
        var stored = engine.hashParsed(new char[]{'a'}, US_ASCII, salt);
        var tag = stored.tag();
        assertEquals(VerificationStatus.MALFORMED, engine.verifyDetailed(text, US_ASCII, "invalid").status());
        assertEquals(VerificationStatus.MISMATCH, engine.verifyDetailed(new char[]{'b'}, US_ASCII, stored).status());
        assertThrows(MalformedPasswordException.class, () -> engine.verify(malformed, US_ASCII, stored));
        assertThrows(MalformedPasswordException.class, () -> engine.verifyRaw(malformed, US_ASCII, salt, tag));
        assertThrows(MalformedPasswordException.class, () -> engine.verifyAndRehash(malformed, US_ASCII, stored));
        assertThrows(MalformedPasswordException.class, () -> engine.hash(text, US_ASCII));
        assertThrows(MalformedPasswordException.class, () -> engine.deriveKey(text, US_ASCII, salt, 32));
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                engine.writeAfterAuthentication(text, US_ASCII).deferralReason().orElseThrow());
    }
}
