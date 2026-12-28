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

import com.smushytaco.argonlane.internal.migration.MigrationValidator;
import com.smushytaco.argonlane.migration.CostOutcome;
import com.smushytaco.argonlane.migration.CostReduction;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.migration.RehashReason;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Authentication outcome and optional freshly salted replacement. The assessment
 * describes the configured target. The generated replacement may preserve the
 * source settings during key rotation. This result does not imply persistence.
 *
 * @param verification authenticated assessment or rejection
 * @param replacement fresh hash exactly when the assessment recommends an upgrade,
 *                    with an explicit version and, for key rotation, a nonempty key ID
 * @param retainedProfile whether key rotation kept different source settings in the replacement
 */
public record UpgradeResult(
        AssessedVerification verification, Optional<PasswordHash> replacement, boolean retainedProfile)
        implements CostOutcome, VerificationOutcome {
    /**
     * Checks that the replacement and retention decision agree with the assessment.
     * Every replacement requires an explicit version, even for a versionless source.
     * A key rotation also requires a nonempty key ID regardless of target approval or retention.
     * A mandatory key rotation must retain the source profile if the configured target
     * lowers any protected setting and {@link RehashReason#CUSTOM_POLICY} is absent.
     * A policy veto can also require retention when no setting would decrease.
     *
     * @throws IllegalArgumentException for an inconsistent replacement or retention decision
     */
    public UpgradeResult {
        Objects.requireNonNull(verification);
        if (replacement.isPresent() != verification.needsRehash())
            throw new IllegalArgumentException("An authenticated upgrade must have exactly one replacement");
        var assessment = verification.assessment().orElse(null);
        if (replacement.isPresent()) {
            var hash = replacement.orElseThrow();
            if (!hash.hasExplicitVersion())
                throw new IllegalArgumentException("An upgrade replacement requires an explicit version");
            if (assessment != null && assessment.requiresKeyRotation() && hash.keyId().isEmpty())
                throw new IllegalArgumentException("Key rotation requires a replacement with a key ID");
        }
        MigrationValidator.validateUpgradeRetention(assessment, retainedProfile);
    }

    /**
     * Returns the authentication status even when no replacement was needed.
     *
     * @return the underlying verification status
     */
    @Override
    public VerificationStatus status() {
        return verification.status();
    }

    /**
     * Returns the original authentication diagnostic without evaluating replacement policy.
     *
     * @return first rejected constraint, present exactly for {@link VerificationStatus#DISALLOWED}
     */
    @Override
    public Optional<PasswordPolicyViolation> violation() {
        return verification.violation();
    }

    /**
     * Reports the protected settings that the configured target would lower.
     *
     * @return immutable proposed reductions, empty if authentication failed or no setting would decrease
     */
    @Override
    public Set<CostReduction> reductions() {
        return verification.assessment().map(RehashAssessment::reductions).orElseGet(Set::of);
    }

    /**
     * Reports generation independently of whether the replacement was stored.
     *
     * @return true exactly when the {@code replacement} component contains a hash
     */
    @Override
    public boolean replacementGenerated() {
        return replacement.isPresent();
    }
}
