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

/** Precise policy constraint on a source record or destination write. */
public enum PasswordPolicyViolation {
    /** Encoded password exceeds the byte limit. */
    PASSWORD_LENGTH,
    /** The complete PHC string exceeds the configured ceiling. */
    ENCODED_LENGTH,
    /** Requested memory exceeds the verification ceiling. */
    MEMORY_COST,
    /** Pass count exceeds the verification ceiling. */
    ITERATIONS,
    /** Lane count exceeds the verification ceiling. */
    PARALLELISM,
    /** Salt size is outside PHC bounds or the configured ceiling. */
    SALT_LENGTH,
    /** Tag size is outside PHC bounds or the configured ceiling. */
    OUTPUT_LENGTH,
    /** The selected variant is not allowed. */
    ALGORITHM,
    /** The selected Argon2 revision is not allowed. */
    VERSION,
    /** Source record omits its revision and the verifier has no versionless compatibility setting. */
    MISSING_VERSION,
    /** Source keyring requires an identifier and the record has none. No key has been opened. */
    MISSING_KEY_ID,
    /** Public associated data differs from the configured context. */
    ASSOCIATED_DATA
}
