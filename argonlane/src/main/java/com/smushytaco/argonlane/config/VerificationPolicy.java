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

import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.RehashPolicy;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import org.jspecify.annotations.Nullable;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** Independent ceilings applied before verifying a stored PHC value. */
public final class VerificationPolicy {
    private final Set<Algorithm> allowedAlgorithms;
    private final Set<Version> allowedVersions;
    private final int maxEncodedLength;
    private final MemorySize maxMemory;
    private final long maxIterations;
    private final int maxParallelism;
    private final int maxSaltLength;
    private final int maxTagLength;
    private final MemorySize maxPasswordSize;
    private final @Nullable Version versionlessAs;
    private final @Nullable RehashPolicy rehashPolicy;
    private final boolean acceptUnpeppered;

    private VerificationPolicy(Builder b) {
        allowedAlgorithms = b.allowedAlgorithms;
        allowedVersions = b.allowedVersions;
        maxEncodedLength = b.maxEncodedLength;
        maxMemory = b.maxMemory;
        maxIterations = b.maxIterations;
        maxParallelism = b.maxParallelism;
        maxSaltLength = b.maxSaltLength;
        maxTagLength = b.maxTagLength;
        maxPasswordSize = b.maxPasswordSize;
        versionlessAs = b.versionlessAs;
        rehashPolicy = b.rehashPolicy;
        acceptUnpeppered = b.acceptUnpeppered;
        if (maxMemory.isLessThan(Argon2Limits.MIN_MEMORY_PER_LANE)
                || maxIterations < 1
                || maxParallelism < 1
                || maxSaltLength < Argon2Limits.MIN_SALT_LENGTH
                || maxTagLength < Argon2Limits.MIN_PHC_OUTPUT_LENGTH
                || maxEncodedLength < 1
                || maxPasswordSize.isZero())
            throw new IllegalArgumentException("Invalid verification limits");
    }

    /**
     * Returns conservative ceilings restricted to the engine's algorithm and version.
     *
     * @return conservative ceilings restricted to the engine's algorithm and version
     */
    public static VerificationPolicy defaults() {
        return builder().build();
    }

    /**
     * Returns the configured approved algorithms, or an empty set for the engine algorithm.
     *
     * @return approved algorithms, or an empty set for the engine algorithm
     */
    public Set<Algorithm> allowedAlgorithms() {
        return allowedAlgorithms;
    }

    /**
     * Returns the configured approved versions, or an empty set for the engine version.
     *
     * @return approved versions, or an empty set for the engine version
     */
    public Set<Version> allowedVersions() {
        return allowedVersions;
    }

    /**
     * Returns the inclusive PHC text length ceiling. Verification checks this
     * before parsing text or processing the password, including for parsed records.
     *
     * @return PHC text length ceiling
     */
    public int maxEncodedLength() {
        return maxEncodedLength;
    }

    /**
     * Returns the inclusive limit on requested Argon2 memory.
     *
     * @return the inclusive limit on requested Argon2 memory
     */
    public MemorySize maxMemory() {
        return maxMemory;
    }

    /**
     * Returns the configured pass count ceiling.
     *
     * @return pass count ceiling
     */
    public long maxIterations() {
        return maxIterations;
    }

    /**
     * Returns the configured lane count ceiling.
     *
     * @return lane count ceiling
     */
    public int maxParallelism() {
        return maxParallelism;
    }

    /**
     * Returns the configured salt length ceiling in bytes.
     *
     * @return salt length ceiling in bytes
     */
    public int maxSaltLength() {
        return maxSaltLength;
    }

    /**
     * Returns the configured tag length ceiling in bytes.
     *
     * @return tag length ceiling in bytes
     */
    public int maxTagLength() {
        return maxTagLength;
    }

    /**
     * Returns the inclusive limit on encoded password bytes for PHC operations.
     * <p>
     * Character inputs use the selected charset. Raw key derivation has separate limits.
     * @return the inclusive limit on encoded password bytes for PHC operations
     */
    public MemorySize maxPasswordSize() {
        return maxPasswordSize;
    }

    /**
     * Returns the configured explicit compatibility version, or empty to reject versionless records.
     *
     * @return explicit compatibility version, or empty to reject versionless records
     */
    public Optional<Version> versionlessAs() {
        return Optional.ofNullable(versionlessAs);
    }

    /**
     * Returns the configured custom migration rule, if supplied.
     *
     * @return custom migration rule, if supplied
     */
    public Optional<RehashPolicy> rehashPolicy() {
        return Optional.ofNullable(rehashPolicy);
    }

    /**
     * Reports whether a keyring may verify records without a key identifier.
     *
     * @return whether a keyring may verify records without a key identifier
     */
    public boolean acceptUnpeppered() {
        return acceptUnpeppered;
    }

    /**
     * Copies every limit, accepted set and migration setting.
     *
     * @return independent builder initialized from this policy
     */
    public Builder toBuilder() {
        var b = builder();
        b.allowedAlgorithms = allowedAlgorithms;
        b.allowedVersions = allowedVersions;
        b.maxEncodedLength = maxEncodedLength;
        b.maxMemory = maxMemory;
        b.maxIterations = maxIterations;
        b.maxParallelism = maxParallelism;
        b.maxSaltLength = maxSaltLength;
        b.maxTagLength = maxTagLength;
        b.maxPasswordSize = maxPasswordSize;
        b.versionlessAs = versionlessAs;
        b.rehashPolicy = rehashPolicy;
        b.acceptUnpeppered = acceptUnpeppered;
        return b;
    }

    /**
     * Checks a candidate byte length before allocating or writing. For character
     * input, supply the byte count in the selected charset.
     *
     * @param bytes candidate size in bytes
     * @throws IllegalArgumentException for a negative size
     * @throws PasswordPolicyException when the configured ceiling is exceeded
     */
    public void checkPasswordLength(long bytes) {
        if (bytes < 0) throw new IllegalArgumentException("Negative password length");
        if (bytes > maxPasswordSize.toBytes()) throw new PasswordPolicyException(PasswordPolicyViolation.PASSWORD_LENGTH);
    }

    /**
     * Starts a new configuration.
     *
     * @return a new configurable builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Mutable configuration for VerificationPolicy. */
    public static final class Builder {
        private Builder() {}

        /**
         * Restores rejection of records without an explicit revision.
         *
         * @return this builder
         */
        public Builder rejectVersionless() {
            versionlessAs = null;
            return this;
        }

        /**
         * Restores the built-in migration rules.
         *
         * @return this builder
         */
        public Builder defaultRehashPolicy() {
            rehashPolicy = null;
            return this;
        }

        private Set<Algorithm> allowedAlgorithms = Set.of();
        private Set<Version> allowedVersions = Set.of();
        private int maxEncodedLength = Argon2Limits.MAX_PHC_LENGTH;
        private MemorySize maxMemory = Argon2Limits.DEFAULT_MAX_MEMORY;
        private long maxIterations = Argon2Limits.DEFAULT_MAX_ITERATIONS;
        private int maxParallelism = Argon2Limits.DEFAULT_MAX_PARALLELISM;
        private int maxSaltLength = Argon2Limits.MAX_PHC_SALT_LENGTH;
        private int maxTagLength = Argon2Limits.MAX_PHC_OUTPUT_LENGTH;
        private MemorySize maxPasswordSize = Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE;
        private @Nullable Version versionlessAs = null;
        private @Nullable RehashPolicy rehashPolicy = null;
        private boolean acceptUnpeppered = false;

        /**
         * Snapshots the allowed variants immediately. Later changes to the supplied
         * set do not affect this builder or any policies built from it.
         *
         * @param value allowed algorithms, or an empty set to inherit the engine's algorithm
         * @return this builder
         */
        public Builder allowedAlgorithms(Set<Algorithm> value) {
            allowedAlgorithms = Set.copyOf(value);
            return this;
        }

        /**
         * Snapshots the allowed revisions immediately. Later changes to the supplied
         * set do not affect this builder or any policies built from it.
         *
         * @param value allowed versions, or an empty set to inherit the engine's version
         * @return this builder
         */
        public Builder allowedVersions(Set<Version> value) {
            allowedVersions = Set.copyOf(value);
            return this;
        }

        /**
         * Bounds PHC text.
         *
         * @param value max encoded length setting
         * @return this builder
         */
        public Builder maxEncodedLength(int value) {
            maxEncodedLength = value;
            return this;
        }

        /**
         * Limits verification memory to the supplied number of whole KiB.
         *
         * @param value requested size
         * @return this builder
         * @throws ArithmeticException if the size is not a whole number of KiB
         */
        public Builder maxMemory(MemorySize value) {
            value.toKiBExact();
            maxMemory = value;
            return this;
        }

        /**
         * Bounds pass count.
         *
         * @param value max iterations setting
         * @return this builder
         */
        public Builder maxIterations(long value) {
            maxIterations = value;
            return this;
        }

        /**
         * Bounds logical lanes.
         *
         * @param value max parallelism setting
         * @return this builder
         */
        public Builder maxParallelism(int value) {
            maxParallelism = value;
            return this;
        }

        /**
         * Bounds salt bytes.
         *
         * @param value max salt length setting
         * @return this builder
         */
        public Builder maxSaltLength(int value) {
            maxSaltLength = value;
            return this;
        }

        /**
         * Bounds hash bytes.
         *
         * @param value max tag length setting
         * @return this builder
         */
        public Builder maxTagLength(int value) {
            maxTagLength = value;
            return this;
        }

        /**
         * Limits PHC password input after character encoding, or directly for byte arrays.
         *
         * @param value requested size
         * @return this builder
         */
        public Builder maxPasswordSize(MemorySize value) {
            maxPasswordSize = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Assigns a known revision to records that omit it. The effective revision must
         * still be permitted by {@link #allowedVersions(Version...)} or the engine default.
         * For example, a v1.3 engine migrating versionless v1.0 hashes must allow both
         * {@link Version#V10} and {@link Version#V13}. Explicit revisions are never overridden.
         *
         * @param value revision used by the original writer
         * @return this builder
         */
        public Builder versionlessAs(Version value) {
            versionlessAs = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Sets a custom replacement rule.
         *
         * @param value rehash policy setting
         * @return this builder
         */
        public Builder rehashPolicy(RehashPolicy value) {
            rehashPolicy = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Allows migration of unpeppered hashes with no key identifier.
         *
         * @param value accept unpeppered setting
         * @return this builder
         */
        public Builder acceptUnpeppered(boolean value) {
            acceptUnpeppered = value;
            return this;
        }

        /**
         * Sets allowed variants.
         *
         * @param values allowed algorithms setting
         * @return this builder
         */
        public Builder allowedAlgorithms(Algorithm... values) {
            return allowedAlgorithms(Set.of(values));
        }

        /**
         * Sets allowed revisions.
         *
         * @param values allowed versions setting
         * @return this builder
         */
        public Builder allowedVersions(Version... values) {
            return allowedVersions(Set.of(values));
        }

        /**
         * Validates the settings and creates a new instance.
         *
         * @return the configured instance
         */
        public VerificationPolicy build() {
            return new VerificationPolicy(this);
        }
    }
}
