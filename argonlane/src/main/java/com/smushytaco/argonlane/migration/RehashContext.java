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

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.internal.Phc;
import com.smushytaco.argonlane.internal.migration.ProfileComparison;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordProfile;
import org.jspecify.annotations.Nullable;

import java.nio.charset.Charset;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable input to a migration decision. The stored metadata can be unauthenticated.
 * No password, pepper or derived secret is supplied to the callback.
 * The policy and the final assessment share the same pre-decision observations.
 */
@SuppressWarnings("ClassCanBeRecord")
public final class RehashContext implements RehashEncoding, CostComparison {
    private final PasswordHash stored;
    private final Argon2Parameters effectiveParameters;
    private final Argon2Parameters target;
    private final int targetSaltLength;
    private final boolean requiresKeyRotation;
    private final MigrationIntent migrationIntent;
    private final PasswordEncoding sourceEncoding;
    private final PasswordEncoding destinationEncoding;
    private final Set<RehashReason> reasons;
    private final Set<CostReduction> reductions;

    /**
     * Validates the profiles and computes both immutable observation sets once.
     *
     * @param stored original parsed record, preserving an absent version
     * @param effectiveParameters stored parameters with the configured version interpretation
     * @param target proposed write parameters including the selected public key identifier and resolved PHC output length
     * @param targetSaltLength proposed salt length in bytes
     * @param requiresKeyRotation whether a keyring selected a different, nonempty write identifier
     * @param sourceEncoding verified input type or trusted metadata for planning
     * @param destinationEncoding intended replacement encoding, binary exactly when the source is binary
     * @param migrationIntent requested engine or route change, independent of profile differences
     * @throws IllegalArgumentException if the profile, rotation or encoding is inconsistent
     */
    public RehashContext(
            PasswordHash stored,
            Argon2Parameters effectiveParameters,
            Argon2Parameters target,
            int targetSaltLength,
            boolean requiresKeyRotation,
            MigrationIntent migrationIntent,
            PasswordEncoding sourceEncoding,
            PasswordEncoding destinationEncoding) {
        target = Phc.normalizeOutputLength(target);
        Objects.requireNonNull(migrationIntent);
        if (sourceEncoding.isBinary() != destinationEncoding.isBinary())
            throw new IllegalArgumentException("Binary input cannot be converted to or from text");
        if (Phc.invalidSaltLength(targetSaltLength))
            throw new IllegalArgumentException("Invalid migration context");
        if (requiresKeyRotation && (target.keyId().isEmpty() || target.keyId().equals(stored.keyId())))
            throw new IllegalArgumentException("Rotation requires a different nonempty write key ID");
        Phc.checkVersion(stored.explicitVersion().orElse(null), effectiveParameters.version());
        if (!Phc.matchesProfile(stored, effectiveParameters))
            throw new IllegalArgumentException("Inconsistent stored parameters");
        this.stored = stored;
        this.effectiveParameters = effectiveParameters;
        this.target = target;
        this.targetSaltLength = targetSaltLength;
        this.requiresKeyRotation = requiresKeyRotation;
        this.migrationIntent = migrationIntent;
        this.sourceEncoding = sourceEncoding;
        this.destinationEncoding = destinationEncoding;
        var comparison = ProfileComparison.compare(stored, effectiveParameters, target, targetSaltLength,
                charsetChanged(), requiresKeyRotation);
        reasons = comparison.reasons();
        reductions = comparison.reductions();
    }

    /**
     * Returns the password hash supplied for assessment.
     *
     * @return original parsed record, preserving an absent version
     */
    public PasswordHash stored() { return stored; }

    /**
     * Returns the parameters used to interpret the stored hash.
     *
     * @return stored parameters with the configured version interpretation
     */
    public Argon2Parameters effectiveParameters() { return effectiveParameters; }

    /**
     * Returns the parameters selected for the proposed replacement.
     *
     * @return proposed write parameters including the selected public key identifier and resolved PHC output length
     */
    public Argon2Parameters target() { return target; }

    /**
     * Returns the salt length selected for the proposed replacement.
     *
     * @return proposed salt length in bytes
     */
    public int targetSaltLength() { return targetSaltLength; }

    /**
     * Indicates whether the verified key needs rotation.
     *
     * @return whether a keyring selected a different, nonempty write identifier
     */
    public boolean requiresKeyRotation() { return requiresKeyRotation; }

    /**
     * Returns the migration intent supplied to the rehash policy.
     *
     * @return requested engine or route change, independent of profile differences
     */
    public MigrationIntent migrationIntent() { return migrationIntent; }

    /**
     * Describes how the original password was encoded.
     *
     * @return verified input type or trusted metadata for planning
     */
    @Override
    public PasswordEncoding sourceEncoding() { return sourceEncoding; }

    /**
     * Describes how the replacement password will be encoded.
     *
     * @return intended replacement encoding, binary exactly when the source is binary
     */
    @Override
    public PasswordEncoding destinationEncoding() { return destinationEncoding; }

    /**
     * Constructs an ordinary UTF-8 policy context.
     * @param stored parsed source record
     * @param effectiveParameters resolved source parameters
     * @param target destination parameters
     * @param targetSaltLength destination salt length in bytes
     * @param requiresKeyRotation whether the write key must change
     * @param migrationIntent engine or route change requested by the caller
     */
    public RehashContext(PasswordHash stored, Argon2Parameters effectiveParameters, Argon2Parameters target,
            int targetSaltLength, boolean requiresKeyRotation, MigrationIntent migrationIntent) {
        this(stored, effectiveParameters, target, targetSaltLength, requiresKeyRotation, migrationIntent,
                PasswordEncoding.UTF_8, PasswordEncoding.UTF_8);
    }

    /**
     * Describes a migration between two known character encodings.
     * @param stored parsed source record
     * @param effectiveParameters resolved source parameters
     * @param target destination parameters
     * @param targetSaltLength destination salt length in bytes
     * @param requiresKeyRotation whether the write key must change
     * @param migrationIntent engine or route change requested by the caller
     * @param sourceCharset trusted original charset
     * @param destinationCharset trusted replacement charset
     */
    public RehashContext(PasswordHash stored, Argon2Parameters effectiveParameters, Argon2Parameters target,
            int targetSaltLength, boolean requiresKeyRotation, MigrationIntent migrationIntent,
            Charset sourceCharset, Charset destinationCharset) {
        this(stored, effectiveParameters, target, targetSaltLength, requiresKeyRotation, migrationIntent,
                PasswordEncoding.text(sourceCharset), PasswordEncoding.text(destinationCharset));
    }

    /**
     * Derives the reasons to rewrite from the same profiles used for {@link #reductions()}.
     * A missing or changed version is a reason even if the proposed revision is earlier.
     * Custom approval, engine changes and route changes appear only in the final assessment.
     *
     * @return immutable observations before the custom policy decision
     */
    public Set<RehashReason> reasons() {
        return reasons;
    }

    /**
     * Compares the effective source with the proposed target before any profile retention.
     * Lane count alone has no ordering. Raw-only output lengths remain inspectable here.
     *
     * @return immutable set of protected settings that would decrease
     */
    @Override
    public Set<CostReduction> reductions() {
        return reductions;
    }

    /**
     * Reports whether a rewrite was requested independently of the stored profile.
     * This does not imply permission to reduce costs or change protections.
     *
     * @return whether an engine, route or charset change was requested
     */
    public boolean migrationRequested() {
        return migrationIntent.requestsMigration(charsetChanged());
    }

    /**
     * Returns the stored password profile with the effective source revision.
     *
     * @return source parameters and stored salt length
     */
    public PasswordProfile sourceProfile() {
        return new PasswordProfile(effectiveParameters, stored.saltLength());
    }

    /**
     * Returns the proposed profile before retention or policy decisions.
     * The engine's variable output setting resolves to the default PHC tag length.
     *
     * @return proposed parameters and salt length
     * @throws PasswordPolicyException if the proposed output length is outside PHC bounds
     */
    public PasswordProfile targetProfile() {
        return new PasswordProfile(target, targetSaltLength);
    }

    /** Compares all input components, excluding their derived observations. */
    @Override
    public boolean equals(@Nullable Object other) {
        return this == other || other instanceof RehashContext that
                && targetSaltLength == that.targetSaltLength
                && requiresKeyRotation == that.requiresKeyRotation
                && migrationIntent == that.migrationIntent
                && stored.equals(that.stored)
                && effectiveParameters.equals(that.effectiveParameters)
                && target.equals(that.target)
                && sourceEncoding.equals(that.sourceEncoding)
                && destinationEncoding.equals(that.destinationEncoding);
    }

    /** Returns the hash of the input components in constructor order. */
    @Override
    public int hashCode() {
        int hash = stored.hashCode();
        hash = 31 * hash + effectiveParameters.hashCode();
        hash = 31 * hash + target.hashCode();
        hash = 31 * hash + Integer.hashCode(targetSaltLength);
        hash = 31 * hash + Boolean.hashCode(requiresKeyRotation);
        hash = 31 * hash + migrationIntent.hashCode();
        hash = 31 * hash + sourceEncoding.hashCode();
        return 31 * hash + destinationEncoding.hashCode();
    }

    /** Describes the comparison without the stored credential or key identifiers. */
    @Override
    public String toString() {
        return "RehashContext[reasons=" + reasons + ", reductions=" + reductions
                + ", migrationIntent=" + migrationIntent + "]";
    }
}
