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

import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.migration.RehashReason;

import java.util.Optional;
import java.util.Set;

/**
 * Result of authentication followed by migration assessment on success.
 *
 * @param status authentication result
 * @param assessment complete assessment, present exactly when authentication succeeded
 * @param violation first rejected constraint, present exactly for {@link VerificationStatus#DISALLOWED}
 */
public record AssessedVerification(VerificationStatus status, Optional<RehashAssessment> assessment,
        Optional<PasswordPolicyViolation> violation) implements VerificationOutcome {
    /**
     * Creates an assessed outcome unrelated to a policy refusal.
     *
     * @param status any outcome except {@link VerificationStatus#DISALLOWED}
     * @param assessment present exactly when authentication succeeded
     * @throws IllegalArgumentException if the status requires a violation or contradicts the assessment
     */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    public AssessedVerification(VerificationStatus status, Optional<RehashAssessment> assessment) {
        this(status, assessment, Optional.empty());
    }

    /**
     * Prevents unverified records from carrying migration decisions.
     *
     * @throws IllegalArgumentException if the status, assessment and violation are inconsistent
     */
    public AssessedVerification {
        Verification.checkViolation(status, violation);
        if ((status == VerificationStatus.MATCH) != assessment.isPresent())
            throw new IllegalArgumentException("Only successful checks require an assessment");
    }

    /**
     * Reports the policy decision independently of observed differences.
     *
     * @return true when replacement is recommended
     */
    public boolean needsRehash() {
        return assessment.map(RehashAssessment::recommended).orElse(false);
    }

    /**
     * Returns all observed differences, including those for a deferred upgrade.
     *
     * @return immutable reasons, empty for unsuccessful authentication
     */
    public Set<RehashReason> reasons() {
        return assessment.map(RehashAssessment::reasons).orElseGet(Set::of);
    }
}
