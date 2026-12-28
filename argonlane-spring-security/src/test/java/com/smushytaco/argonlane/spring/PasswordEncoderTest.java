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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.password.PepperKeyring;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/** Checks encoder input handling, verification-only mode and timing profiles. */
@NullMarked
class PasswordEncoderTest {
    /** Only the borrowed character sequence survives a successful or failed operation. */
    @Test
    void temporaryCopyIsErasedOnAllExits() {
        var input = new StringBuilder("example");
        var captured = new AtomicReference<char[]>();
        var failure = new AssertionError("callback");
        int length = input.length();
        var result = ArgonLanePasswordVerifier.withCopy(input, length, chars -> {
            captured.set(chars);
            return chars[0];
        });
        assertEquals('e', result.charValue());
        assertArrayEquals(new char[length], captured.get());
        Function<char[], Boolean> throwing = chars -> {
            assertEquals('e', chars[0]);
            captured.set(chars);
            throw failure;
        };
        assertSame(failure, assertThrows(AssertionError.class,
                () -> ArgonLanePasswordVerifier.withCopy(input, length, throwing)));
        assertArrayEquals(new char[length], captured.get());
        assertEquals("example", input.toString());
    }

    /** The read-only view shares the exact engine and encoding, including borrowed resources. */
    @Test
    void encoderReusesItsConfiguredVerifier() {
        try (var runtime = Argon2Runtime.builder().build();
             var pepper = Secret.copyOf(new byte[16])) {
            var engine = Argon2.builder().runtime(runtime).secret(pepper).memory(MemorySize.ofKiB(64))
                    .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(4)).build())
                    .build();
            var encoder = ArgonLanePasswordEncoder.of(engine, StandardCharsets.ISO_8859_1);
            var verifier = encoder.verifier();
            assertSame(verifier, encoder.verifier());
            assertSame(engine, verifier.engine());
            assertSame(encoder.encoding(), verifier.encoding());
            var password = "café";
            var stored = Objects.requireNonNull(encoder.encode(password));
            assertTrue(verifier.matches(password, stored));
            assertFalse(verifier.matches("cafe", stored));
            var longer = password + "!";
            var writer = engine.toBuilder().verificationPolicy(VerificationPolicy.defaults()).build();
            var longerHash = writer.hash(longer.toCharArray(), encoder.charset());
            assertFalse(verifier.matches(longer, longerHash));
        }
    }

    @Test
    void encoderPreservesRequestedMemoryInPhc() {
        var builder = ArgonLanePasswordEncoder.builder();
        var decimalMegabyte = MemorySize.ofMB(1);
        assertThrows(ArithmeticException.class, () -> builder.memory(decimalMegabyte));
        var requested = MemorySize.ofKiB(1025);
        var encoder = builder.memory(requested).iterations(1).parallelism(4).build();
        var encoded = Objects.requireNonNull(encoder.encode("example"));
        assertEquals(requested, PasswordHash.parse(encoded).memory());
        assertTrue(encoder.matches("example", encoded));
    }

    @Test
    void encoderRejectsStaticIdsBeforeValidatingTheWriteKey() {
        var calls = new AtomicInteger();
        var id = KeyId.of(new byte[] {1});
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                calls.incrementAndGet();
                return id;
            }

            @Override public Optional<Secret> open(KeyId requested) {
                return Optional.of(Secret.copyOf(requested.bytes()));
            }
        };
        var profile = PasswordProfile.from(Argon2.builder().memory(MemorySize.ofKiB(64)).keyId(id).build());
        var direct = ArgonLanePasswordEncoder.builder().keyId(id).keyring(keys);
        var copied = ArgonLanePasswordEncoder.builder().keyring(keys).profile(profile);
        assertThrows(IllegalArgumentException.class, direct::build);
        assertThrows(IllegalArgumentException.class, copied::build);
        assertEquals(0, calls.get());
        var encoder = copied.clearKeyId().build();
        assertEquals(1, calls.get());
        var stored = encoder.encode("sample");
        assertNotNull(stored);
        assertEquals(id, PasswordHash.parse(stored).keyId());
        assertTrue(encoder.matches("sample", stored));
        assertTrue(encoder.verifier().matches("sample", stored));
        assertEquals(2, calls.get());
    }

    @Test
    @SuppressWarnings("ConstantValue")
    void checksSizeBeforeCopyingAndSeparatesVerificationFromWriting() {
        var oversized = new CharSequence() {
            @Override public int length() { return 5; }
            @Override public char charAt(int index) { throw new AssertionError("Copied input"); }
            @Override public CharSequence subSequence(int start, int end) { throw new AssertionError(); }
        };
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64))
                .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(4)).build()).build();
        var encoder = ArgonLanePasswordEncoder.of(engine);
        var stored = encoder.encode("test");
        assertThrows(IllegalArgumentException.class, () -> encoder.encode(oversized));
        assertFalse(encoder.matches(oversized, stored));
        assertFalse(encoder.matches("ééé", stored));
        var verifier = ArgonLanePasswordVerifier.of(engine);
        assertTrue(verifier.matches("test", stored));
        assertFalse(verifier.matches(oversized, stored));
        assertFalse(verifier.matches(String.valueOf((char) 0xd800), stored));
        assertFalse(verifier.matches(String.valueOf((char) 0xdc00), stored));
        assertTrue(verifier.matches("🧪", encoder.encode("🧪")));
        assertFalse(PasswordEncoder.class
                .isAssignableFrom(ArgonLanePasswordVerifier.class));
    }

    @Test
    void verificationOnlyProviderChecksUsersAndDoesMissingUserWorkWithoutWriteKeys() {
        var keyId = KeyId.of(new byte[] {7});
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(4)).maxMemory(MemorySize.ofKiB(64)).build();
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() { throw new AssertionError("Write access requested"); }
            @Override public Optional<Secret> open(KeyId id) {
                return Optional.of(Secret.copyOf(id.bytes()));
            }
        };
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build();
                var secret = Secret.copyOf(keyId.bytes())) {
            var engine = Argon2.builder().runtime(runtime).keyring(keys).verificationPolicy(policy).build();
            var params = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).keyId(keyId).build();
            var hash = Argon2.of(params).withSecret(secret).hash("test".toCharArray());
            UserDetailsService users = name -> {
                if ("missing".equals(name)) throw new UsernameNotFoundException("Missing");
                return User.withUsername(name).password(hash).roles("USER")
                        .disabled("disabled".equals(name)).build();
            };
            var provider = ArgonLanePasswordVerifier.of(engine).authenticationProvider(users, PasswordProfile.from(PasswordHash.parse(hash)));
            var valid = UsernamePasswordAuthenticationToken.unauthenticated("user", "test");
            var wrong = UsernamePasswordAuthenticationToken.unauthenticated("user", "no");
            var missing = UsernamePasswordAuthenticationToken.unauthenticated("missing", "test");
            var disabled = UsernamePasswordAuthenticationToken.unauthenticated("disabled", "test");
            assertTrue(Objects.requireNonNull(provider.authenticate(valid)).isAuthenticated());
            assertThrows(BadCredentialsException.class, () -> provider.authenticate(wrong));
            assertEquals(2, runtime.statistics().completedOperations());
            assertThrows(BadCredentialsException.class, () -> provider.authenticate(missing));
            assertEquals(3, runtime.statistics().completedOperations());
            assertThrows(DisabledException.class, () -> provider.authenticate(disabled));
        }
    }

    @Test
    void ordinaryProfileSupportsVerificationProviderWithShortInputCeiling() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64))
                .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(4)).build()).build();
        var hash = engine.hash("test".toCharArray());
        var provider = ArgonLanePasswordVerifier.of(engine).authenticationProvider(
                name -> User.withUsername(name).password(hash).roles("USER").build());
        assertTrue(Objects.requireNonNull(provider.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated("user", "test"))).isAuthenticated());
    }

    @Test
    void explicitTimingProfilePreservesTheReadableSaltLength() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var writer = Argon2.builder().saltLength(8).memory(MemorySize.ofKiB(64)).build();
            var stored = writer.hashParsed("test".toCharArray());
            var reader = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64))
                    .verificationPolicy(VerificationPolicy.builder().maxSaltLength(8).build()).build();
            var verifier = ArgonLanePasswordVerifier.of(reader);
            UserDetailsService users = name -> {
                if ("missing".equals(name)) throw new UsernameNotFoundException(name);
                return User.withUsername(name).roles("USER").password(stored.encode()).build();
            };
            var provider = verifier.authenticationProvider(users, PasswordProfile.from(stored));
            assertTrue(Objects.requireNonNull(provider.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated("user", "test"))).isAuthenticated());
            var missing = UsernamePasswordAuthenticationToken.unauthenticated("missing", "test");
            assertThrows(BadCredentialsException.class, () -> provider.authenticate(missing));
            assertEquals(2, runtime.statistics().completedOperations());
        }
    }

    @Test
    void thirdPartyLimitsApplyBeforeVerificationAndMigration() {
        var calls = new AtomicInteger();
        var legacy = new PasswordEncoder() {
            @Override public String encode(@Nullable CharSequence input) { throw new AssertionError(); }
            @Override public boolean matches(@Nullable CharSequence input, @Nullable String encoded) {
                calls.incrementAndGet();
                return true;
            }
        };
        var builder = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build());
        assertThrows(IllegalArgumentException.class, () -> builder.register("old", legacy, 0, 1));
        var router = builder.register("old", legacy, 3, 4).build();
        assertFalse(router.matches("abcd", "{old}hash"));
        assertFalse(router.matches("abc", "{old}hash!"));
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("abcd", "{old}hash").status());
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("abc", "{old}hash!").status());
        assertEquals(0, calls.get());
        assertTrue(router.matches("abc", "{old}hash"));
        assertEquals(1, calls.get());
    }
}
