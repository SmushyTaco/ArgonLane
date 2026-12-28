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

package com.smushytaco.argonlane.jca;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.Nullable;

import javax.crypto.SecretKey;
import javax.security.auth.Destroyable;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.KeySpec;
import java.util.Objects;

/**
 * Password-bearing specification. Close to clear owned copies. The optional pepper and pool are
 * borrowed.
 */
public final class Argon2KeySpec implements KeySpec, AlgorithmParameterSpec, AutoCloseable, Destroyable {
    private final Argon2 engine;
    private final Charset charset;
    private final byte[] salt;
    private final int length;
    private final byte @Nullable [] binary;
    private final char @Nullable [] text;
    private boolean closed;

    private Argon2KeySpec(Builder b, byte @Nullable [] bytes, char @Nullable [] chars, Charset charset) {
        this.charset = PasswordBuffers.requireEncodable(charset);
        var params = b.parameters;
        if (b.salt == null) throw new IllegalStateException("Configure a salt before building an Argon2KeySpec");
        if (b.salt.length < Argon2Limits.MIN_SALT_LENGTH)
            throw new IllegalArgumentException("Salt too short");
        long requested = b.length == null
                ? params.outputLength().orElse(Argon2Parameters.DEFAULT_OUTPUT_LENGTH) : b.length;
        if (requested < Argon2Limits.MIN_OUTPUT_LENGTH || requested > Integer.MAX_VALUE
                || params.outputLength().orElse(requested) != requested)
            throw new IllegalArgumentException("Invalid output length");
        var builder = Argon2.builder().parameters(params);
        if (b.runtime != null) builder.runtime(b.runtime);
        if (b.secret != null) builder.secret(b.secret);
        engine = builder.build();
        salt = Objects.requireNonNull(b.salt, "salt").clone();
        length = (int) requested;
        text = chars == null ? null : chars.clone();
        binary = bytes == null ? null : bytes.clone();
    }

    /**
     * Copies a character password and salt. Length is in bytes.
     *
     * @param pwd password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param parameters Argon2 parameters
     * @param length requested number of bytes
     * @return a new instance with the supplied data
     */
    public static Argon2KeySpec of(
            char[] pwd, byte[] salt, Argon2Parameters parameters, int length) {
        return builder().salt(salt).parameters(parameters).length(length).build(pwd);
    }

    /**
     * Copies a character password and salt with an explicit encoding.
     * @param pwd borrowed password characters
     * @param charset trusted encoding used during derivation
     * @param salt caller-owned salt
     * @param parameters immutable Argon2 settings
     * @param length requested output bytes
     * @return a destroyable specification
     */
    public static Argon2KeySpec of(
            char[] pwd, Charset charset, byte[] salt, Argon2Parameters parameters, int length) {
        return builder().salt(salt).parameters(parameters).length(length).build(pwd, charset);
    }

    /**
     * Copies a binary password and salt. Length is in bytes.
     *
     * @param pwd password input, borrowed for the call
     * @param salt salt bytes
     * @param parameters Argon2 parameters
     * @param length requested number of bytes
     * @return a new instance with the supplied data
     */
    public static Argon2KeySpec of(
            byte[] pwd, byte[] salt, Argon2Parameters parameters, int length) {
        return builder().salt(salt).parameters(parameters).length(length).build(pwd);
    }

    /**
     * Returns the algorithm used to validate provider selection.
     *
     * @return the algorithm used to validate provider selection
     */
    public Algorithm algorithm() {
        return engine.parameters().algorithm();
    }

    /**
     * Returns the immutable algorithm settings without password material.
     *
     * @return algorithm parameters
     */
    public Argon2Parameters parameters() {
        return engine.parameters();
    }

    /**
     * Reports the effective output size.
     *
     * @return key length in bytes
     */
    public int length() {
        return length;
    }

    /**
     * Checks whether the owned copies have been erased.
     *
     * @return true after close or destroy
     */
    public synchronized boolean isClosed() {
        return closed;
    }

    /** Wipes owned copies while leaving borrowed resources open. */
    @Override
    public void destroy() {
        close();
    }

    /** Reports whether the specification has been closed. */
    @Override
    public boolean isDestroyed() {
        return isClosed();
    }

    synchronized byte[] derive() {
        if (closed) throw new IllegalStateException("Spec closed");
        return text != null
                ? engine.deriveKey(text, charset, salt, length)
                : engine.deriveKey(Objects.requireNonNull(binary), salt, length);
    }

    synchronized SecretKey derive(String name) {
        if (closed) throw new IllegalStateException("Spec closed");
        return text != null
                ? engine.deriveSecretKey(text, charset, salt, name, length)
                : engine.deriveSecretKey(Objects.requireNonNull(binary), salt, name, length);
    }

    /** Wipes all owned inputs. */
    @Override
    public synchronized void close() {
        if (text != null) PasswordBuffers.wipe(text);
        if (binary != null) PasswordBuffers.wipe(binary);
        PasswordBuffers.wipe(salt);
        closed = true;
    }

    /**
     * Starts a new configuration.
     *
     * @return a new configurable builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Reusable configuration. The builder never holds a password between calls. */
    public static final class Builder {
        private Builder() {}

        /**
         * Clears the explicit key size, using the fixed profile length or the library default.
         *
         * @return this builder
         */
        public Builder defaultLength() {
            length = null;
            return this;
        }

        private Argon2Parameters parameters = Argon2Parameters.builder().build();
        private @Nullable Argon2Runtime runtime;
        private @Nullable Integer length;

        /**
         * Sets algorithm parameters.
         *
         * @param value parameters setting
         * @return this builder
         */
        public Builder parameters(Argon2Parameters value) {
            parameters = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Borrows a pool.
         *
         * @param value runtime setting
         * @return this builder
         */
        public Builder runtime(Argon2Runtime value) {
            runtime = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Sets key length in bytes. By default, the fixed parameter length is used, or 32 bytes
         * for a variable-length profile.
         *
         * @param value length setting
         * @return this builder
         */
        public Builder length(int value) {
            length = value;
            return this;
        }

        private byte @Nullable [] salt;
        private @Nullable Secret secret;

        /**
         * Removes the borrowed secret without closing it or changing existing specifications.
         *
         * @return this builder
         */
        public Builder withoutSecret() {
            secret = null;
            return this;
        }

        /**
         * Supplies the salt, copied at build time.
         *
         * @param value salt setting
         * @return this builder
         */
        public Builder salt(byte[] value) {
            salt = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Borrows a secret that must remain open through derivation.
         *
         * @param value secret setting
         * @return this builder
         */
        public Builder secret(Secret value) {
            secret = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Creates a specification that owns a copy of the binary password.
         *
         * @param password caller-owned bytes, copied during this call
         * @return a specification to close after derivation
         * @throws IllegalStateException if no salt has been configured
         */
        public Argon2KeySpec build(byte[] password) {
            return new Argon2KeySpec(this, Objects.requireNonNull(password), null, StandardCharsets.UTF_8);
        }

        /**
         * Creates a specification that owns a copy of the password characters.
         * Derivation uses strict UTF-8.
         *
         * @param password caller-owned characters, copied during this call
         * @return a specification to close after derivation
         * @throws IllegalStateException if no salt has been configured
         */
        public Argon2KeySpec build(char[] password) {
            return build(password, StandardCharsets.UTF_8);
        }

        /**
         * Copies the characters now and encodes them strictly at derivation time.
         * @param password caller-owned characters
         * @param charset trusted character encoding
         * @return an independently destroyable specification
         */
        public Argon2KeySpec build(char[] password, Charset charset) {
            return new Argon2KeySpec(this, null, Objects.requireNonNull(password), charset);
        }
    }
}
