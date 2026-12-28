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

import java.util.Optional;

/**
 * Authentication information shared by a password check, an assessed check and an upgrade.
 * A successful check can leave the credential unchanged. Keep detailed refusal reasons
 * internal to the application. A concrete {@link UpgradeResult} may contain a replacement.
 */
public sealed interface VerificationOutcome permits Verification, AssessedVerification, UpgradeResult {
    /**
     * Reports the original password check independently of any rehash decision.
     *
     * @return the authentication status
     */
    VerificationStatus status();

    /**
     * Identifies the first constraint that rejected verification.
     *
     * @return the violation exactly when {@link #status()} is {@link VerificationStatus#DISALLOWED}
     */
    Optional<PasswordPolicyViolation> violation();

    /**
     * Indicates whether the supplied password authenticated.
     *
     * @return true exactly for {@link VerificationStatus#MATCH}
     */
    default boolean matches() {
        return status() == VerificationStatus.MATCH;
    }

    /**
     * Indicates whether the chosen charset could not represent the supplied characters.
     *
     * @return true exactly for {@link VerificationStatus#UNMAPPABLE}
     */
    default boolean unmappable() {
        return status() == VerificationStatus.UNMAPPABLE;
    }
}
