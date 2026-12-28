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

package com.smushytaco.argonlane.spring;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashContext;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.io.Serial;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static java.nio.charset.StandardCharsets.*;
import static org.junit.jupiter.api.Assertions.*;

/** Credentials select exactly one encoding, including after the route is rewritten. */
@NullMarked
class CharsetRouteTest {
    private final Argon2 engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
    private final String input = "café";

    /** Reversible test charset that packs two decimal digits into one byte. */
    @SuppressWarnings("java:S6665")
    private static final class PackedDigits extends Charset {
        private int capabilityChecks;
        private final AtomicReference<char @Nullable []> snapshot = new AtomicReference<>();

        @Override public boolean canEncode() {
            capabilityChecks++;
            return true;
        }

        PackedDigits() { super("X-TestPackedDigits", new String[0]); }

        @Override public boolean contains(Charset other) { return other instanceof PackedDigits; }

        @Override public CharsetEncoder newEncoder() {
            return new CharsetEncoder(this, 0.5f, 1f) {
                @Override protected CoderResult encodeLoop(CharBuffer input, ByteBuffer output) {
                    if (input.hasArray()) snapshot.set(input.array());
                    while (input.remaining() >= 2) {
                        int index = input.position();
                        int first = input.get(index) - '0';
                        int second = input.get(index + 1) - '0';
                        if (first < 0 || first > 9 || second < 0 || second > 9)
                            return CoderResult.unmappableForLength(2);
                        if (!output.hasRemaining()) return CoderResult.OVERFLOW;
                        output.put((byte) (10 * first + second));
                        input.position(index + 2);
                    }
                    return CoderResult.UNDERFLOW;
                }
            };
        }

        @Override public CharsetDecoder newDecoder() {
            return new CharsetDecoder(this, 2f, 2f) {
                @Override protected CoderResult decodeLoop(ByteBuffer input, CharBuffer output) {
                    while (input.hasRemaining()) {
                        if (output.remaining() < 2) return CoderResult.OVERFLOW;
                        int pair = Byte.toUnsignedInt(input.get(input.position()));
                        if (pair > 99) return CoderResult.unmappableForLength(1);
                        output.put((char) ('0' + pair / 10)).put((char) ('0' + pair % 10));
                        input.position(input.position() + 1);
                    }
                    return CoderResult.UNDERFLOW;
                }
            };
        }
    }

    @Test
    void validatedEncodingsSurviveBuilderCopiesAndSpringRouteBinding() {
        var packed = new PackedDigits();
        var migration = PasswordMigration.builder().source(engine).destination(engine).sourceCharset(packed);
        assertEquals(1, packed.capabilityChecks);
        var copy = migration.build().toBuilder().build();
        assertSame(packed, copy.sourceCharset());
        assertEquals(1, packed.capabilityChecks);

        var writer = ArgonLanePasswordEncoder.of(engine, packed);
        assertEquals(2, packed.capabilityChecks);
        var configured = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).charset(packed);
        assertEquals(3, packed.capabilityChecks);
        var router = ArgonLaneEncoders.delegating(writer).register("old", configured.build())
                .acceptBareArgon2().build();
        assertNotNull(router);
        assertEquals(3, packed.capabilityChecks);
    }

    @Test
    void upgradeChecksReuseTheValidatedRouteEncodings() {
        var packed = new PackedDigits();
        var reader = ArgonLanePasswordVerifier.of(engine, packed);
        var bare = engine.hashParsed("1234".toCharArray(), packed).encode();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                .register("compact", reader).acceptBareArgon2(reader).build();
        int checksAtBuild = packed.capabilityChecks;
        assertTrue(checksAtBuild > 0);
        assertFalse(router.upgradeEncoding(bare));
        assertFalse(router.upgradeEncoding("{compact}" + bare));
        assertEquals(checksAtBuild, packed.capabilityChecks);
    }

    @Test
    void compactEncodingUsesTheSameByteLimitForCoreAndSpring() {
        var packed = new PackedDigits();
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(2)).build();
        var source = engine.toBuilder().verificationPolicy(policy).build();
        var direct = ArgonLanePasswordEncoder.of(source, packed);
        var verifier = ArgonLanePasswordVerifier.of(source, packed);
        var text = "1234".toCharArray();
        var stored = source.hashParsed(text, packed);
        var encoded = stored.encode();
        assertTrue(source.verify(text, packed, stored));
        assertTrue(source.verifyAndRehash(text, packed, stored).verification().matches());
        var within = PasswordMigration.within(source, packed, packed);
        assertEquals(MigrationStatus.CURRENT, within.verifyAndMigrate(text, encoded).status());
        assertEquals(MigrationStatus.CURRENT, within.verifyAndMigrate(text, stored).status());
        assertTrue(direct.matches("1234", direct.encode("1234")));
        assertTrue(verifier.matches("1234", encoded));
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                .register("compact", verifier).acceptBareArgon2(verifier).build();
        for (var passwordHash : new String[]{encoded, "{compact}" + encoded}) {
            assertTrue(router.matches("1234", passwordHash));
            var result = router.verifyAndMigrate("1234", passwordHash);
            assertEquals(MigrationStatus.MIGRATED, result.status());
            assertTrue(router.matches("1234", result.replacement().orElseThrow()));
            assertFalse(router.verifyAndMigrate("123456", passwordHash).authenticated());
        }
        var tooLong = assertThrows(PasswordPolicyException.class, () -> direct.encode("123456"));
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, tooLong.violation());
        assertFalse(verifier.matches("123456", encoded));
        assertThrows(MalformedPasswordException.class, () -> direct.encode("123x"));
        assertFalse(verifier.matches("123x", encoded));
        assertFalse(within.verifyAndMigrate("123456".toCharArray(), stored).authenticated());
    }

    @Test
    void taggedAndBareRoutesRewriteOnceAndNeverGuessAnotherEncoding() {
        var old = ArgonLanePasswordVerifier.of(engine, ISO_8859_1);
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine, UTF_8))
                .writeId("utf").register("latin", old).acceptBareArgon2(old).build();
        String bare = engine.hash(input.toCharArray(), ISO_8859_1);
        assertFalse(router.matches(input, "{utf}" + bare));
        for (String stored : new String[]{bare, "{latin}" + bare}) {
            assertTrue(router.matches(input, stored));
            assertFalse(router.upgradeEncoding(stored));
            assertFalse(router.verifyAndMigrate("wrong", stored).authenticated());
            var rewrite = router.verifyAndMigrate(input, stored);
            String next = rewrite.replacement().orElseThrow();
            assertTrue(next.startsWith("{utf}"));
            assertTrue(router.matches(input, next));
            assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate(input, next).status());
        }
    }

    @Test
    void writeIdCannotHideADifferentCharsetAndUnrepresentableInputDefers() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).charset(US_ASCII).build();
        var original = ArgonLanePasswordVerifier.of(engine, UTF_8);
        var conflict = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                .register("argonlane", ArgonLanePasswordVerifier.of(engine, ISO_8859_1));
        assertThrows(IllegalArgumentException.class, conflict::build);
        var router = ArgonLaneEncoders.delegating(writer).register("old", original).build();
        var result = router.verifyAndMigrate(input, "{old}" + engine.hash(input.toCharArray()));
        assertTrue(result.authenticated());
        assertTrue(result.replacement().isEmpty());
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED, result.deferralReason().orElseThrow());
    }

    @Test
    void actualSpringRecordsReadAsUtf8AndReplacementsUseTheWriterCharset() {
        var spring = new Argon2PasswordEncoder(16, 32, 1, 64, 1);
        var payload = Objects.requireNonNull(spring.encode(input));
        var writer = ArgonLanePasswordEncoder.of(engine, ISO_8859_1);
        var router = ArgonLaneEncoders.delegating(writer).springArgon2Aliases().build();
        var latin = ArgonLaneEncoders.delegating(writer).springArgon2Aliases(ISO_8859_1).build();
        for (var prefix : new String[]{"{argon2}", "{argon2@SpringSecurity_v5_8}"}) {
            var stored = prefix + payload;
            assertTrue(router.matches(input, stored));
            assertFalse(latin.matches(input, stored));
            assertTrue(latin.matches(input, prefix + engine.hash(input.toCharArray(), ISO_8859_1)));
            assertFalse(router.upgradeEncoding(stored));
            var next = router.verifyAndMigrate(input, stored).replacement().orElseThrow();
            assertTrue(router.matches(input, next));
            assertTrue(engine.verify(input.toCharArray(), ISO_8859_1, next.substring("{argonlane}".length())));
        }
    }

    @Test
    void invalidAliasCharsetLeavesBothIdsFree() {
        var decoder = Charset.forName("ISO-2022-CN");
        var encoder = ArgonLanePasswordEncoder.builder();
        var routes = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine));
        assertThrows(IllegalArgumentException.class, () -> encoder.charset(decoder));
        assertThrows(IllegalArgumentException.class, () -> ArgonLanePasswordVerifier.of(engine, decoder));
        assertThrows(IllegalArgumentException.class, () -> routes.springArgon2Aliases(decoder));
        routes.springArgon2Aliases().build();
    }

    /** Both alias planning and login must expose the configured text route to policy. */
    @Test
    void springAliasesPreserveThePolicyEncodings() {
        var seen = new AtomicReference<@Nullable RehashContext>();
        var policy = engine.verificationPolicy().toBuilder().rehashPolicy(context -> {
            seen.set(context);
            return context.charsetChanged();
        }).build();
        var custom = engine.toBuilder().verificationPolicy(policy).build();
        var writer = ArgonLanePasswordEncoder.of(custom, ISO_8859_1);
        var reader = ArgonLanePasswordVerifier.of(custom);
        var router = ArgonLaneEncoders.delegating(writer).springArgon2Aliases().build();
        var old = "{argon2}" + custom.hash(input.toCharArray());
        var next = router.verifyAndMigrate(input, old).replacement().orElseThrow();
        var migrationContext = Objects.requireNonNull(seen.get(), "Missing migration policy context");
        assertEquals(reader.encoding(), migrationContext.sourceEncoding());
        assertEquals(writer.encoding(), migrationContext.destinationEncoding());
        assertTrue(router.matches(input, next));
        seen.set(null);
        assertFalse(router.upgradeEncoding(next));
        var upgradeContext = Objects.requireNonNull(seen.get(), "Missing upgrade policy context");
        assertEquals(writer.encoding(), upgradeContext.sourceEncoding());
        assertFalse(upgradeContext.charsetChanged());
    }

    @Test
    void unmappablePasswordsFailAcrossDirectAndTaggedSpringVerification() {
        var writer = ArgonLanePasswordEncoder.of(engine, US_ASCII);
        var verifier = ArgonLanePasswordVerifier.of(engine, US_ASCII);
        var router = ArgonLaneEncoders.delegating(writer).build();
        var stored = engine.hash("sample".toCharArray(), US_ASCII);
        var tagged = "{argonlane}" + stored;
        assertTrue(router.matches("sample", tagged));
        assertFalse(writer.matches(input, stored));
        assertFalse(verifier.matches(input, stored));
        assertFalse(router.matches(input, tagged));
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate(input, tagged).status());
    }

    private static PasswordEncoder legacyVerifier() {
        // This test verifier accepts exact UTF-16 sequences without converting them to bytes.
        return new PasswordEncoder() {
            @Override
            public String encode(@Nullable CharSequence raw) {
                throw new UnsupportedOperationException("Verification only");
            }

            @Override
            public boolean matches(@Nullable CharSequence raw, @Nullable String stored) {
                return raw != null && stored != null && stored.contentEquals(raw);
            }
        };
    }

    @Test
    void compactDestinationAcceptsAnAuthenticatedLegacyCredentialThatFits() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).charset(new PackedDigits())
                .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(2)).build()).build();
        var router = ArgonLaneEncoders.delegating(writer).register("legacy", legacyVerifier()).build();
        var migrated = router.verifyAndMigrate("1234", "{legacy}1234");
        assertEquals(MigrationStatus.MIGRATED, migrated.status());
        assertTrue(router.matches("1234", migrated.replacement().orElseThrow()));
        assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG,
                router.verifyAndMigrate("123456", "{legacy}123456").deferralReason().orElseThrow());
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                router.verifyAndMigrate("123x", "{legacy}123x").deferralReason().orElseThrow());
    }

    /** Core encoding rejects invalid text, while each authenticated route keeps its own failure semantics. */
    @Test
    @SuppressWarnings("UnnecessaryUnicodeEscape")
    void sharedUnicodeValidationPreservesRouteOutcomes() {
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                .writeId("target").register("external", legacyVerifier()).build();
        for (var valid : new String[]{"\u007f\u0080\u07ff\u0800", "\ud800\udc00", "a\udbff\udfffz"}) {
            var result = router.verifyAndMigrate(valid, "{external}" + valid);
            var replacement = result.replacement().orElseThrow();
            assertTrue(replacement.startsWith("{target}$argon2"));
            assertTrue(result.assessment().isEmpty());
            assertTrue(result.reductions().isEmpty());
            assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate(valid, replacement).status());
        }
        var stored = router.encode("valid");
        for (var invalid : new String[]{"\ud800", "\udc00", "x\ud800y", "\ud800\ud800", "\udc00\ud800"}) {
            assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate(invalid, stored).status());
            var deferred = router.verifyAndMigrate(invalid, "{external}" + invalid);
            assertEquals(MigrationDeferralReason.INVALID_TEXT, deferred.deferralReason().orElseThrow());
            assertTrue(deferred.replacement().isEmpty());
            assertThrows(MalformedPasswordException.class, () -> router.encode(invalid));
        }
    }

    @Test
    void incompleteCustomEncodingIsDistinctFromMalformedUtf16() {
        // An odd digit count leaves a valid UTF-16 character at the end of the encoder's input.
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var writer = engine.toBuilder().runtime(runtime).build();
                var packed = ArgonLanePasswordEncoder.of(writer, new PackedDigits());
                var router = ArgonLaneEncoders.delegating(packed).register("legacy", legacyVerifier()).build();
                var tagged = router.encode("12");
                assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("1", tagged).status());
                assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                        router.verifyAndMigrate("1", "{legacy}1").deferralReason().orElseThrow());
                assertEquals(MigrationDeferralReason.INVALID_TEXT,
                        router.verifyAndMigrate("\udc00", "{legacy}\udc00").deferralReason().orElseThrow());
                assertThrows(MalformedPasswordException.class, () -> packed.encode("1"));
            }
        }
    }

    @Test
    void routedSnapshotsRespectEncodedByteLimitsAndRejectInvalidTextBeforePolicy() {
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var calls = new AtomicInteger();
                var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(5))
                        .rehashPolicy(_ -> { calls.incrementAndGet(); return false; }).build();
                var writer = engine.toBuilder().verificationPolicy(policy).runtime(runtime).build();
                var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer)).acceptBareArgon2().build();
                String limit = "x\ud83d\ude03";
                String stored = engine.hash(limit.toCharArray());
                assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate(limit, stored).status());
                assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate(limit, "{argonlane}" + stored).status());
                String over = "xx\ud83d\ude03";
                assertEquals(MigrationStatus.AUTHENTICATION_FAILED,
                        router.verifyAndMigrate(over, engine.hash(over.toCharArray())).status());
                assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("x\ud83d", stored).status());
                assertEquals(2, calls.get());
                var raw = PasswordMigration.within(writer);
                char[] malformed = {'x', '\ud83d'};
                assertThrows(MalformedPasswordException.class, () -> raw.verifyAndMigrate(malformed, stored));
            }
        }
    }

    @Test
    void borrowedCharactersAreWipedEvenWhenPolicyThrowsDuringTranscoding() {
        var packed = new PackedDigits();
        String stored = engine.hash("1234".toCharArray(), packed);
        var failure = new MalformedPasswordException();
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var reader = engine.toBuilder().runtime(runtime).build();
                var policy = VerificationPolicy.builder().rehashPolicy(_ -> { throw failure; }).build();
                var writer = engine.toBuilder().verificationPolicy(policy).build();
                var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                        .acceptBareArgon2(ArgonLanePasswordVerifier.of(reader, packed)).build();
                packed.snapshot.set(null);
                assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("\ud800", stored).status());
                assertNull(packed.snapshot.get());
                assertSame(failure, assertThrows(MalformedPasswordException.class,
                        () -> router.verifyAndMigrate("1234", stored)));
                assertArrayEquals(new char[4], packed.snapshot.getAndSet(null));
                assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("1235", stored).status());
                assertArrayEquals(new char[4], packed.snapshot.getAndSet(null));
            }
        }
    }

    @Test
    void rehashCallbackFailureIsNotABadPassword() {
        var failure = new MalformedPasswordException();
        var policy = VerificationPolicy.builder().rehashPolicy(_ -> { throw failure; }).build();
        var writer = engine.toBuilder().verificationPolicy(policy).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .acceptBareArgon2(ArgonLanePasswordVerifier.of(engine)).build();
        var stored = engine.hash(input.toCharArray());
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("\ud800", stored).status());
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("\ud800x", stored).status());
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("wrong", stored).status());
        assertSame(failure, assertThrows(MalformedPasswordException.class,
                () -> router.verifyAndMigrate(input, stored)));
    }

    @Test
    void saltFailurePropagatesAfterArgon2AndLegacyAuthentication() {
        var failure = new MalformedPasswordException();
        var random = new SecureRandom() {
            @Serial private static final long serialVersionUID = 1L;

            @Override public void nextBytes(byte[] bytes) { throw failure; }
        };
        var writer = engine.toBuilder().secureRandom(random).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .register("old", ArgonLanePasswordVerifier.of(engine))
                .register("legacy", legacyVerifier()).build();
        var tagged = "{old}" + engine.hash(input.toCharArray());
        var external = "{legacy}" + input;
        assertAll(
                () -> assertSame(failure, assertThrows(MalformedPasswordException.class,
                        () -> router.verifyAndMigrate(input, tagged))),
                () -> assertSame(failure, assertThrows(MalformedPasswordException.class,
                        () -> router.verifyAndMigrate(input, external))));
    }

    @Test
    void authenticatedLegacyTextDistinguishesMalformedAndUnmappableInput() {
        var writer = ArgonLanePasswordEncoder.of(engine, US_ASCII);
        var router = ArgonLaneEncoders.delegating(writer).register("legacy", legacyVerifier()).build();
        var invalid = router.verifyAndMigrate("\ud800", "{legacy}\ud800");
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("\ud800", "{legacy}x").status());
        var unsupported = router.verifyAndMigrate(input, "{legacy}" + input);
        assertEquals(MigrationStatus.DEFERRED, invalid.status());
        assertEquals(MigrationDeferralReason.INVALID_TEXT, invalid.deferralReason().orElseThrow());
        assertTrue(invalid.replacement().isEmpty());
        assertEquals(MigrationStatus.DEFERRED, unsupported.status());
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED, unsupported.deferralReason().orElseThrow());
        assertTrue(unsupported.replacement().isEmpty());
        var supplementary = "\ud83d\ude03";
        assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                router.verifyAndMigrate(supplementary, "{legacy}" + supplementary).deferralReason().orElseThrow());
    }
}
