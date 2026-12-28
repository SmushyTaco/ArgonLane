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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.KeyId;

import java.util.Optional;

/**
 * Trusted mapping from public identifiers to per-request secret copies. ArgonLane checks
 * the engine's runtime before calling either method. Keep the runtime open throughout
 * the operation, including metadata assessment that selects a write key.
 */
public interface PepperKeyring {
    /**
     * Returns the nonempty identifier to use for new hashes. Planning and validation may
     * select public identifiers before computation admission. At most the runtime's
     * concurrency limit of selections may be in progress. Further selections fail fast
     * with the local admission reason {@code KEY_SELECTION_CAPACITY_EXCEEDED}.
     *
     * @return the nonempty identifier to use for new hashes
     */
    KeyId currentKeyId();

    /**
     * Transfers ownership of a fresh, open secret to ArgonLane. ArgonLane closes the copy
     * after use. Do not share it with other calls or close it before returning it.
     * Lookup holds one runtime admission until the copy is closed. Bound provider I/O
     * separately and avoid reentering or closing the runtime from this method.
     * Under required pepper locking the returned secret must be locked. The owning runtime's
     * {@link Argon2Runtime#copySecret(byte[])} factory applies this policy.
     * Return empty for an unknown identifier and throw on provider outages.
     * An already-closed copy is a provider failure, never an unknown identifier.
     *
     * @param id identifier to resolve
     * @return an open, independently owned secret, or empty for an unknown key
     */
    Optional<Secret> open(KeyId id);
}
