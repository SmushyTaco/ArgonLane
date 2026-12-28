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
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordProfile;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.dao.AbstractUserDetailsAuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Verification-only adapter for bare PHC hashes. It never selects a write key, encodes a password
 * or requests migration. The borrowed engine and its runtime remain caller-owned.
 */
public final class ArgonLanePasswordVerifier {
    private final Argon2 engine;

    private final PasswordEncoding.Text encoding;

    /**
     * Returns the encoding used for this credential route.
     * @return trusted password encoding
     */
    public Charset charset() { return encoding().value(); }

    /**
     * Describes this character route for typed rehash and migration checks.
     * @return the trusted text encoding used for this adapter
     */
    public PasswordEncoding.Text encoding() { return encoding; }

    /** Borrows an engine and an already validated route encoding. */
    ArgonLanePasswordVerifier(Argon2 engine, PasswordEncoding.Text encoding) {
        this.encoding = Objects.requireNonNull(encoding);
        this.engine = Objects.requireNonNull(engine);
    }

    /**
     * Borrows an engine without requiring a usable write profile.
     *
     * @param engine verification engine
     * @return a thread-safe verifier
     */
    public static ArgonLanePasswordVerifier of(Argon2 engine) {
        return of(engine, StandardCharsets.UTF_8);
    }

    /**
     * Creates an adapter for one trusted credential encoding.
     * @param engine borrowed engine
     * @param charset original password encoding for this route
     * @return the configured adapter
     */
    public static ArgonLanePasswordVerifier of(Argon2 engine, Charset charset) {
        return new ArgonLanePasswordVerifier(engine, PasswordEncoding.text(charset));
    }

    Argon2 engine() {
        return engine;
    }

    /**
     * Bounds the character copy before allocating it. A compact encoding can fit more
     * UTF-16 units than the byte ceiling. Probe only that case, with bounded output.
     * Core operations always recheck the stable copy with the actual encoder.
     * @return underflow when copying can proceed, overflow for excess bytes, or an encoding error
     */
    CoderResult checkCopySize(CharSequence input, int length) {
        long limit = engine.verificationPolicy().maxPasswordSize().toBytes();
        if (length <= limit) return CoderResult.UNDERFLOW;
        var charset = charset();
        if (charset == StandardCharsets.UTF_8 || charset == StandardCharsets.US_ASCII
                || charset == StandardCharsets.ISO_8859_1 || charset == StandardCharsets.UTF_16
                || charset == StandardCharsets.UTF_16LE || charset == StandardCharsets.UTF_16BE)
            return CoderResult.OVERFLOW;
        var encoder = charset.newEncoder();
        var scratch = new byte[Math.toIntExact(limit)];
        try {
            var out = ByteBuffer.wrap(scratch);
            var result = encoder.encode(CharBuffer.wrap(input, 0, length), out, true);
            return result.isUnderflow() ? encoder.flush(out) : result;
        } finally {
            PasswordBuffers.wipe(scratch);
        }
    }

    /**
     * Copies the preflighted input once and erases even a partial copy on failure.
     * @param input borrowed password
     * @param length previously checked character count
     * @param action synchronous operation that must not retain the temporary characters
     * @param <T> operation result type
     * @return the operation result
     */
    static <T> T withCopy(CharSequence input, int length, Function<char[], T> action) {
        char[] chars = new char[length];
        try {
            for (int i = 0; i < length; i++) chars[i] = input.charAt(i);
            return action.apply(chars);
        } finally {
            PasswordBuffers.wipe(chars);
        }
    }

    /**
     * Checks an existing record without invoking a write policy.
     * The password limit applies to bytes in the selected encoding.
     *
     * @param raw candidate credential
     * @param stored bare PHC record
     * @return false for missing, empty, malformed or disallowed credentials
     */
    public boolean matches(@Nullable CharSequence raw, @Nullable String stored) {
        if (raw == null || stored == null || stored.isEmpty()
                || stored.length() > engine.verificationPolicy().maxEncodedLength()) return false;
        int length = raw.length();
        if (length == 0 || !checkCopySize(raw, length).isUnderflow()) return false;
        return withCopy(raw, length, chars -> {
            try {
                return engine.verify(chars, charset(), stored);
            } catch (MalformedPasswordException _) {
                return false;
            }
        });
    }

    /**
     * Creates a verification-only Spring provider using the engine profile for missing-user work.
     * For a read-only engine whose write settings exceed its limits, supply an explicit profile.
     *
     * @param users user lookup service
     * @return provider that preserves Spring account checks and never updates credentials
     */
    public AuthenticationProvider authenticationProvider(UserDetailsService users) {
        return authenticationProvider(users, PasswordProfile.from(engine));
    }

    /**
     * Creates a verification-only Spring provider. Missing users trigger a synthetic verification
     * using the same runtime and input limits without opening a pepper. Choose a trusted profile
     * representative of existing records. Different stored costs can still have different timings.
     *
     * @param users user lookup service
     * @param timingProfile representative parameters and salt length for missing-user work
     * @return a provider for username and password authentication
     */
    public AuthenticationProvider authenticationProvider(
            UserDetailsService users, PasswordProfile timingProfile) {
        return new Provider(users, missingUserCheck(timingProfile)) {
            @Override
            protected void additionalAuthenticationChecks(UserDetails user,
                    UsernamePasswordAuthenticationToken token) {
                if (!matches(credential(token), user.getPassword()))
                    throw new BadCredentialsException("Bad credentials");
            }
        };
    }

    Consumer<@Nullable CharSequence> missingUserCheck(PasswordProfile timingProfile) {
        var synthetic = engine.toBuilder().profile(timingProfile).withoutSecret().clearKeyId().build();
        synthetic.validatePasswordHashing();
        int length = timingProfile.tagLength();
        var dummy = PasswordHash.of(synthetic.parameters(), synthetic.generateSalt(), new byte[length]);
        var verifier = new ArgonLanePasswordVerifier(synthetic, encoding);
        var stored = dummy.encode();
        return input -> verifier.matches(input, stored);
    }

    abstract static class Provider extends AbstractUserDetailsAuthenticationProvider {
        private final UserDetailsService users;
        private final Consumer<@Nullable CharSequence> missingUserCheck;

        Provider(UserDetailsService users, Consumer<@Nullable CharSequence> missingUserCheck) {
            this.users = Objects.requireNonNull(users);
            this.missingUserCheck = missingUserCheck;
        }

        @Override
        @SuppressWarnings({"ConstantValue", "java:S5804"})
        protected UserDetails retrieveUser(String name, UsernamePasswordAuthenticationToken token) {
            try {
                var user = users.loadUserByUsername(name);
                if (user == null)
                    throw new InternalAuthenticationServiceException("User lookup returned null");
                return user;
            } catch (UsernameNotFoundException missing) {
                missingUserCheck.accept(credential(token));
                throw missing;
            }
        }

        static @Nullable CharSequence credential(UsernamePasswordAuthenticationToken token) {
            return token.getCredentials() instanceof CharSequence value ? value : null;
        }
    }
}
