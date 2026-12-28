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

/** Authentication outcome. Operational errors throw exceptions. */
public enum VerificationStatus {
    /** Match. */
    MATCH,
    /** Mismatch. */
    MISMATCH,
    /** The password contains valid characters that the selected charset cannot encode. */
    UNMAPPABLE,
    /** The stored PHC text is malformed. */
    MALFORMED,
    /** Verification policy rejected the input. See {@link Verification}.{@code violation()}. */
    DISALLOWED,
    /** The required key ID is absent or the keyring does not recognize it. */
    UNKNOWN_KEY_ID
}
