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

import java.util.Objects;
import java.util.Optional;

/**
 * Authentication outcome independent of write keys and migration callbacks.
 * <p>
 * Keep the diagnostic reason internal to the application. An absent or unknown
 * pepper key is reported separately as {@link VerificationStatus#UNKNOWN_KEY_ID}.
 *
 * @param status outcome of the password check
 * @param violation first rejected constraint, present exactly for {@link VerificationStatus#DISALLOWED}
 * @see AssessedVerification
 */
public record Verification(VerificationStatus status, Optional<PasswordPolicyViolation> violation) implements VerificationOutcome {
    /**
     * Creates an outcome unrelated to a policy refusal.
     *
     * @param status any outcome except {@link VerificationStatus#DISALLOWED}
     * @throws IllegalArgumentException if a violation is required
     */
    public Verification(VerificationStatus status) {
        this(status, Optional.empty());
    }

    /**
     * Validates the relationship between the status and its diagnostic.
     *
     * @throws IllegalArgumentException if the status and violation are inconsistent
     */
    public Verification {
        checkViolation(status, violation);
    }

    /** Shares the diagnostic invariant with assessed verification results. */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    static void checkViolation(VerificationStatus status, Optional<PasswordPolicyViolation> violation) {
        Objects.requireNonNull(status);
        if ((status == VerificationStatus.DISALLOWED) != violation.isPresent())
            throw new IllegalArgumentException("Only DISALLOWED requires a policy violation");
        if (violation.orElse(null) == PasswordPolicyViolation.MISSING_KEY_ID)
            throw new IllegalArgumentException("A missing key ID is reported as UNKNOWN_KEY_ID");
    }
}
