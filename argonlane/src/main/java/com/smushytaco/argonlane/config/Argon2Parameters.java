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

package com.smushytaco.argonlane.config;

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.Phc;
import com.smushytaco.argonlane.memory.MemorySize;

import java.util.Objects;
import java.util.OptionalLong;

/**
 * Validated algorithm inputs. Raw output length is variable when absent.
 *
 * @param algorithm variant
 * @param version algorithm revision
 * @param memory requested total memory in whole KiB
 * @param iterations passes
 * @param parallelism logical lanes
 * @param outputLength fixed bytes or empty
 * @param keyId public key identifier
 * @param associatedData public context
 */
public record Argon2Parameters(
        Algorithm algorithm,
        Version version,
        MemorySize memory,
        long iterations,
        int parallelism,
        OptionalLong outputLength,
        KeyId keyId,
        AssociatedData associatedData) {
    /**
     * Checks all unsigned and algorithm-specific bounds.
     *
     * @param algorithm requested algorithm
     * @param version version
     * @param memory total memory in whole KiB
     * @param iterations iterations
     * @param parallelism parallelism
     * @param outputLength output length
     * @param keyId public key identifier
     * @param associatedData associated data
     * @throws ArithmeticException if the memory cost is not a whole number of KiB
     * @throws IllegalArgumentException if the costs or output length are outside Argon2 bounds
     */
    public Argon2Parameters {
        Objects.requireNonNull(algorithm);
        Objects.requireNonNull(version);
        Objects.requireNonNull(keyId);
        Objects.requireNonNull(associatedData);
        Phc.checkCosts(memory.toKiBExact(), iterations, parallelism);
        outputLength.ifPresent(Buffers::checkOutputLength);
    }

    /** Default requested memory for the ArgonLane engine. */
    public static final MemorySize DEFAULT_MEMORY = MemorySize.ofMiB(64);
    /** Default pass count for the ArgonLane engine. */
    public static final long DEFAULT_ITERATIONS = 3L;
    /** Default number of lanes for the ArgonLane engine. */
    public static final int DEFAULT_PARALLELISM = 4;
    /** Default PHC tag length in bytes, shared with RustCrypto. */
    public static final long DEFAULT_OUTPUT_LENGTH = 32L;
    /** Default memory for the pinned RustCrypto crate. */
    public static final MemorySize RUST_CRYPTO_DEFAULT_MEMORY = MemorySize.ofMiB(19);
    /** Default number of passes for RustCrypto. */
    public static final long RUST_CRYPTO_DEFAULT_ITERATIONS = 2L;
    /** Default number of lanes for RustCrypto. */
    public static final int RUST_CRYPTO_DEFAULT_PARALLELISM = 1;

    /**
     * Uses RustCrypto 0.6 defaults.
     *
     * @return the RustCrypto profile with variable raw output length
     */
    @SuppressWarnings("unused")
    public static Argon2Parameters rustCryptoDefaults() {
        return builder().memory(RUST_CRYPTO_DEFAULT_MEMORY)
                .parallelism(RUST_CRYPTO_DEFAULT_PARALLELISM)
                .iterations(RUST_CRYPTO_DEFAULT_ITERATIONS).build();
    }

    /**
     * Returns the 64 MiB RFC 9106 profile.
     *
     * @return the 64 MiB RFC 9106 profile
     */
    public static Argon2Parameters rfc9106LowMemory() {
        return builder().outputLength(DEFAULT_OUTPUT_LENGTH).build();
    }

    /**
     * Returns the 2 GiB RFC 9106 profile. For an internally allocated workspace,
     * include alignment in the budget using
     * {@link Argon2Runtime#workspaceCharge(Argon2Parameters)}.
     * For PHC use also set {@link VerificationPolicy.Builder#maxMemory(MemorySize)} to at least
     * 2097152 KiB.
     *
     * @return the 2 GiB RFC 9106 profile
     */
    public static Argon2Parameters rfc9106HighMemory() {
        return builder().memory(MemorySize.ofMiB(2048)).iterations(1).outputLength(DEFAULT_OUTPUT_LENGTH).build();
    }

    /**
     * Returns the logical size of the aligned blocks, excluding allocation overhead.
     *
     * @return the logical size of the aligned blocks, excluding allocation overhead
     * @see Argon2Runtime#workspaceCharge(Argon2Parameters)
     */
    public MemorySize workspaceSize() {
        long bytes = Access.workspaceBytes(this);
        return bytes == memory.toBytes() ? memory : MemorySize.ofBytes(bytes);
    }

    /**
     * Returns the effective number of blocks after segment alignment.
     *
     * @return the effective number of blocks after segment alignment
     */
    public long blockCount() {
        return memory.toKiB() / (4L * parallelism) * (4L * parallelism);
    }

    /**
     * Extracts the public cost and metadata fields. To reconstruct the full parameters,
     * supply {@code algorithm()}, {@code version()} and {@code outputLength()} to
     * {@link Argon2ParameterFields#resolve(Algorithm, Version, OptionalLong)}.
     *
     * @return the fields carried by the parameter portion of a PHC record
     */
    public Argon2ParameterFields fields() {
        return new Argon2ParameterFields(memory, iterations, parallelism, keyId, associatedData);
    }

    /**
     * Formats the cost and metadata fields for {@link Argon2ParameterFields#parse(String)}.
     *
     * @return canonical PHC parameter fields without algorithm, version, output length, salt or tag
     */
    public String encodeParams() {
        return fields().encode();
    }

    /**
     * Starts a new configuration.
     *
     * @return a new configurable builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Copies the current settings for independent modification.
     *
     * @return a new configurable builder
     */
    public Builder toBuilder() {
        Builder b = builder();
        b.algorithm = algorithm;
        b.version = version;
        b.memory = memory;
        b.iterations = iterations;
        b.parallelism = parallelism;
        b.outputLength = outputLength.orElse(0);
        b.keyId = keyId;
        b.associatedData = associatedData;
        return b;
    }

    /** Mutable configuration for Argon2Parameters. */
    public static final class Builder {
        private Builder() {}

        /**
         * Removes the optional public key selector.
         *
         * @return this builder
         */
        public Builder clearKeyId() {
            return keyId(KeyId.empty());
        }

        /**
         * Removes the optional public context.
         *
         * @return this builder
         */
        public Builder clearAssociatedData() {
            return associatedData(AssociatedData.empty());
        }

        private Algorithm algorithm = Algorithm.ARGON2ID;
        private Version version = Version.V13;
        private MemorySize memory = DEFAULT_MEMORY;
        private long iterations = DEFAULT_ITERATIONS;
        private int parallelism = DEFAULT_PARALLELISM;
        private long outputLength = 0;
        private KeyId keyId = KeyId.empty();
        private AssociatedData associatedData = AssociatedData.empty();

        /**
         * Selects the variant.
         *
         * @param value algorithm setting
         * @return this builder
         */
        public Builder algorithm(Algorithm value) {
            algorithm = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Selects the Argon2 revision.
         *
         * @param value version setting
         * @return this builder
         */
        public Builder version(Version value) {
            version = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Sets the number of passes.
         *
         * @param value iterations setting
         * @return this builder
         */
        public Builder iterations(long value) {
            iterations = value;
            return this;
        }

        /**
         * Sets logical lanes, independent of workers.
         *
         * @param value parallelism setting
         * @return this builder
         */
        public Builder parallelism(int value) {
            parallelism = value;
            return this;
        }

        /**
         * Fixes the output length in bytes.
         *
         * @param value output length setting
         * @return this builder
         */
        public Builder outputLength(long value) {
            Buffers.checkOutputLength(value);
            outputLength = value;
            return this;
        }

        /**
         * Sets public key selection metadata.
         *
         * @param value key id setting
         * @return this builder
         */
        public Builder keyId(KeyId value) {
            keyId = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Sets public context included in the computation.
         *
         * @param value associated data setting
         * @return this builder
         */
        public Builder associatedData(AssociatedData value) {
            associatedData = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Allows the destination length to determine the derived size.
         *
         * @return this builder
         */
        @SuppressWarnings("UnusedReturnValue")
        public Builder variableOutputLength() {
            outputLength = 0;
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
            value.toKiBExact();
            memory = value;
            return this;
        }

        /**
         * Validates the settings and creates a new instance.
         *
         * @return the configured instance
         */
        public Argon2Parameters build() {
            return new Argon2Parameters(
                    algorithm,
                    version,
                    memory,
                    iterations,
                    parallelism,
                    outputLength == 0 ? OptionalLong.empty() : OptionalLong.of(outputLength),
                    keyId,
                    associatedData);
        }
    }
}
