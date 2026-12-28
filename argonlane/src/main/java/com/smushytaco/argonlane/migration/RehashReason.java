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

/** Reasons to replace a verified hash. */
public enum RehashReason {
    /** Algorithm. */
    ALGORITHM,
    /** Version. */
    VERSION,
    /** Memory. */
    MEMORY,
    /** Iterations. */
    ITERATIONS,
    /** Salt length. */
    SALT_LENGTH,
    /** Output length. */
    OUTPUT_LENGTH,
    /** Key rotation. */
    KEY_ROTATION,
    /** Custom policy. */
    CUSTOM_POLICY,
    /** An approved migration uses a different destination engine. */
    ENGINE_CHANGE,
    /** An approved migration rewrites the credential route, even if the engine stays the same. */
    ROUTE_CHANGE,
    /** The destination uses a different password encoding. */
    CHARSET_CHANGE
}
