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

package com.smushytaco.argonlane.exception;

import com.smushytaco.argonlane.password.PasswordPolicyViolation;

import java.io.Serial;
import java.util.Objects;

/**
 * A proposed PHC write cannot be read under the destination's verification limits
 * or cannot be represented as a password hash. Invalid raw derivation parameters
 * and failures in application callbacks are reported separately.
 */
public final class PasswordPolicyException extends IllegalArgumentException {
    @Serial private static final long serialVersionUID = 1L;

    /** The rejected constraint, independent of the human-readable message. */
    private final PasswordPolicyViolation violation;

    /**
     * Identifies the violated constraint without retaining the input.
     *
     * @param violation rejected password policy constraint
     */
    public PasswordPolicyException(PasswordPolicyViolation violation) {
        super("Password policy violation: " + violation);
        this.violation = Objects.requireNonNull(violation);
    }

    /**
     * Identifies the rejected constraint without exposing the credential.
     *
     * @return typed violation for programmatic handling
     */
    public PasswordPolicyViolation violation() {
        return violation;
    }
}
