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
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.password.PepperKeyring;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Objects;

/** Spring Security adapter for bare PHC hashes. Existing costs are read from the stored value. */
public final class ArgonLanePasswordEncoder implements PasswordEncoder {
    private final PasswordMigration migration;
    private final Argon2 engine;

    private final ArgonLanePasswordVerifier verifier;

    /**
     * Returns the encoding used for this credential route.
     * @return trusted password encoding
     */
    public Charset charset() { return encoding().value(); }

    /**
     * Describes this character route for typed rehash and migration checks.
     * @return the trusted text encoding used for this adapter
     */
    public PasswordEncoding.Text encoding() { return verifier.encoding(); }

    private ArgonLanePasswordEncoder(Argon2 engine, PasswordEncoding.Text encoding) {
        this.engine = Objects.requireNonNull(engine);
        engine.validatePasswordHashing();
        verifier = new ArgonLanePasswordVerifier(engine, encoding);
        migration = PasswordMigration.builder().source(engine).destination(engine)
                .sourceEncoding(encoding).destinationEncoding(encoding).build();
    }

    /**
     * Uses the default 64 MiB profile.
     *
     * @return the default Argon2id encoder
     */
    public static ArgonLanePasswordEncoder defaults() {
        return of(Argon2.id());
    }

    /**
     * Borrows the supplied thread-safe engine.
     *
     * @param engine configured Argon2 engine
     * @return a new instance with the supplied data
     */
    public static ArgonLanePasswordEncoder of(Argon2 engine) {
        return of(engine, StandardCharsets.UTF_8);
    }

    /**
     * Creates an adapter for one trusted credential encoding.
     * @param engine borrowed engine
     * @param charset original password encoding for this route
     * @return the configured adapter
     */
    public static ArgonLanePasswordEncoder of(Argon2 engine, Charset charset) {
        return new ArgonLanePasswordEncoder(engine, PasswordEncoding.text(charset));
    }

    /**
     * Reproduces Spring Security 5.2 write parameters for compatibility.
     *
     * @return an encoder with the historical Spring Security 5.2 costs
     */
    @SuppressWarnings("unused")
    public static ArgonLanePasswordEncoder springSecurity52() {
        return builder().memory(MemorySize.ofMiB(4)).iterations(3).parallelism(1).build();
    }

    /**
     * Reproduces Spring Security 5.8 write parameters for compatibility.
     *
     * @return an encoder with the historical Spring Security 5.8 costs
     */
    @SuppressWarnings("unused")
    public static ArgonLanePasswordEncoder springSecurity58() {
        return builder().memory(MemorySize.ofMiB(16)).iterations(2).parallelism(1).build();
    }

    /**
     * Encodes a password with a fresh salt. A missing credential stays null.
     * @param raw password to encode
     * @return bare PHC text, or null for a missing credential
     * @throws PasswordPolicyException if the encoded bytes exceed policy or the write profile is disallowed
     * @throws MalformedPasswordException if strict encoding fails
     */
    @Override
    public @Nullable String encode(@Nullable CharSequence raw) {
        if (raw == null) return null;
        int length = raw.length();
        var check = verifier.checkCopySize(raw, length);
        if (check.isOverflow()) throw new PasswordPolicyException(PasswordPolicyViolation.PASSWORD_LENGTH);
        if (check.isError()) throw new MalformedPasswordException();
        return ArgonLanePasswordVerifier.withCopy(raw, length, chars -> engine.hash(chars, charset()));
    }

    /** Rejects missing, empty, invalid and out-of-policy records. */
    @Override
    public boolean matches(@Nullable CharSequence raw, @Nullable String stored) {
        return verifier.matches(raw, stored);
    }

    /**
     * Checks whether the current target can be written after successful login.
     * Returns false when a write key cannot be selected, policy or the workspace
     * budget would reject the target, or rotation requires retained parameters.
     * Availability can still change between this check and the write.
     */
    @Override
    public boolean upgradeEncoding(@Nullable String stored) {
        return stored != null && migration.canUpgradeAutomatically(stored);
    }

    /**
     * Returns the verification-only adapter used by {@link #matches(CharSequence, String)}.
     * It shares this encoder's engine, password encoding, verification policy, pepper
     * configuration and runtime. The caller retains ownership of borrowed resources.
     *
     * @return the same thread-safe verifier on every call
     */
    public ArgonLanePasswordVerifier verifier() {
        return verifier;
    }

    /**
     * Creates an encoder builder.
     *
     * @return a new configurable builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Spring-specific engine configuration. */
    public static final class Builder {
        private final Argon2.Builder b = Argon2.builder();
        private PasswordEncoding.Text encoding = PasswordEncoding.UTF_8;

        /**
         * Selects one encoding for both writes and verification. Defaults to UTF-8.
         * @param value trusted character encoding
         * @return this builder
         */
        public Builder charset(Charset value) {
            encoding = PasswordEncoding.text(value);
            return this;
        }

        private Builder() {}

        /**
         * Replaces the parameters and generated salt length together.
         *
         * @param value password-hashing profile
         * @return this builder
         */
        public Builder profile(PasswordProfile value) {
            b.profile(value);
            return this;
        }

        /**
         * Clears the public key identifier.
         *
         * @return this builder
         */
        public Builder clearKeyId() {
            b.clearKeyId();
            return this;
        }

        /**
         * Removes the public context bytes.
         *
         * @return this builder
         */
        public Builder clearAssociatedData() {
            b.clearAssociatedData();
            return this;
        }

        /**
         * Borrows a fixed pepper through the encoder's lifetime.
         *
         * @param value caller-owned secret
         * @return this builder
         */
        public Builder secret(Secret value) {
            b.secret(value);
            return this;
        }

        /**
         * Removes the fixed secret or rotating keyring without closing it.
         *
         * @return this builder
         */
        public Builder withoutSecret() {
            b.withoutSecret();
            return this;
        }

        /**
         * Selects the variant.
         *
         * @param value algorithm setting
         * @return this builder
         */
        public Builder algorithm(Algorithm value) {
            b.algorithm(value);
            return this;
        }

        /**
         * Selects the Argon2 revision.
         *
         * @param value version setting
         * @return this builder
         */
        public Builder version(Version value) {
            b.version(value);
            return this;
        }

        /**
         * Sets the number of passes.
         *
         * @param value iterations setting
         * @return this builder
         */
        public Builder iterations(long value) {
            b.iterations(value);
            return this;
        }

        /**
         * Sets logical lanes, independent of workers.
         *
         * @param value parallelism setting
         * @return this builder
         */
        public Builder parallelism(int value) {
            b.parallelism(value);
            return this;
        }

        /**
         * Fixes the output length in bytes.
         *
         * @param value output length setting
         * @return this builder
         */
        public Builder outputLength(long value) {
            b.outputLength(value);
            return this;
        }

        /**
         * Sets public key selection metadata.
         *
         * @param value key id setting
         * @return this builder
         */
        public Builder keyId(KeyId value) {
            b.keyId(value);
            return this;
        }

        /**
         * Sets public context included in the computation.
         *
         * @param value associated data setting
         * @return this builder
         */
        public Builder associatedData(AssociatedData value) {
            b.associatedData(value);
            return this;
        }

        /**
         * Sets the total requested memory across all lanes in whole KiB.
         *
         * @param value requested size
         * @return this builder
         * @throws ArithmeticException if the size is not a whole number of KiB
         */
        public Builder memory(MemorySize value) {
            b.memory(value);
            return this;
        }

        /**
         * Sets generated salt bytes.
         *
         * @param value salt length setting
         * @return this builder
         */
        public Builder saltLength(int value) {
            b.saltLength(value);
            return this;
        }

        /**
         * Sets the salt generator.
         *
         * @param value secure random setting
         * @return this builder
         */
        public Builder secureRandom(SecureRandom value) {
            b.secureRandom(value);
            return this;
        }

        /**
         * Borrows an execution pool.
         *
         * @param value runtime setting
         * @return this builder
         */
        public Builder runtime(Argon2Runtime value) {
            b.runtime(value);
            return this;
        }

        /**
         * Sets maximum verification costs.
         *
         * @param value verification policy setting
         * @return this builder
         */
        public Builder verificationPolicy(VerificationPolicy value) {
            b.verificationPolicy(value);
            return this;
        }

        /**
         * Replaces algorithm settings.
         *
         * @param value parameters setting
         * @return this builder
         */
        public Builder parameters(Argon2Parameters value) {
            b.parameters(value);
            return this;
        }

        /**
         * Uses current and historical peppers. Call {@link #clearKeyId()} after
         * copying settings that specify a static key ID.
         *
         * @param value keyring setting
         * @return this builder
         */
        public Builder keyring(PepperKeyring value) {
            b.keyring(value);
            return this;
        }

        /**
         * Uses caller-selected raw lengths and the default 32-byte PHC tag.
         *
         * @return this builder
         */
        @SuppressWarnings("unused")
        public Builder variableOutputLength() {
            b.variableOutputLength();
            return this;
        }

        /**
         * Creates the encoder with independent configuration.
         *
         * @return the configured instance
         * @throws IllegalArgumentException if both a nonempty static key ID and a keyring are configured
         */
        public ArgonLanePasswordEncoder build() {
            return new ArgonLanePasswordEncoder(b.build(), encoding);
        }
    }
}
