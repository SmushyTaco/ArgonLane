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

package com.smushytaco.argonlane.kotlin

import com.smushytaco.argonlane.exception.PasswordPolicyException
import com.smushytaco.argonlane.migration.RehashAssessment
import com.smushytaco.argonlane.password.*

/**
 * A fresh hash with an explicit version, or null when authentication or the upgrade policy declined it.
 * A key rotation always includes a nonempty key ID, even when the source profile was retained.
 */
public val UpgradeResult.replacementOrNull: PasswordHash?
    get() = replacement().orElse(null)

/** Whether authentication succeeded, independently of rehash policy or replacement generation. */
public val VerificationOutcome.isMatch: Boolean
    get() = matches()

/** First rejected verification constraint for [VerificationStatus.DISALLOWED], otherwise null. */
public val VerificationOutcome.violationOrNull: PasswordPolicyViolation?
    get() = violation().orElse(null)

/** Whether the selected charset could not represent the supplied password characters. */
public val VerificationOutcome.isUnmappable: Boolean
    get() = unmappable()

/** Indicates whether upgrading an authenticated record is recommended. */
public val AssessedVerification.requiresRehash: Boolean
    get() = needsRehash()

/** Full migration assessment after a successful check, or null for a failed check. */
public val AssessedVerification.assessmentOrNull: RehashAssessment?
    get() = assessment().orElse(null)

/** The constraint responsible for a rejected password write. */
public val PasswordPolicyException.violation: PasswordPolicyViolation
    get() = violation()

/** True when the external-authentication write produced a replacement awaiting persistence. */
public val PasswordWriteResult.isWritten: Boolean
    get() = written()

/** Generated bare PHC credential, or null when deferred. Never log the credential. */
public val PasswordWriteResult.replacementOrNull: String?
    get() = replacement().orElse(null)
