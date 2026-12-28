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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.internal.Phc;

/**
 * PHC hashing settings without a stored salt, password, tag or secret.
 * A variable output length is normalized to the default tag size. Raw derivation
 * parameters outside this profile retain their original length semantics.
 *
 * @param parameters algorithm, revision, costs and public metadata
 * @param saltLength generated salt size in bytes
 */
public record PasswordProfile(Argon2Parameters parameters, int saltLength) {
    /** Checks PHC representation limits independently of any runtime or verification policy. */
    public PasswordProfile {
        long length = Phc.effectiveOutputLength(parameters);
        if (Phc.invalidSaltLength(saltLength))
            throw new PasswordPolicyException(PasswordPolicyViolation.SALT_LENGTH);
        if (Phc.invalidTagLength(length))
            throw new PasswordPolicyException(PasswordPolicyViolation.OUTPUT_LENGTH);
        parameters = Phc.normalizeOutputLength(parameters);
    }

    /**
     * Returns the PHC tag length after normalization of variable output settings.
     *
     * @return the tag length in bytes
     */
    public int tagLength() {
        return Math.toIntExact(parameters.outputLength().orElseThrow());
    }

    /**
     * Reads configured settings without consulting a keyring.
     *
     * @param engine source engine
     * @return its configured password profile
     */
    public static PasswordProfile from(Argon2 engine) {
        return new PasswordProfile(engine.parameters(), engine.saltLength());
    }

    /**
     * Extracts settings from a trusted record with an explicit revision.
     *
     * @param stored representative hash
     * @return profile with its actual salt and tag sizes
     * @throws IllegalArgumentException if the version is absent
     */
    public static PasswordProfile from(PasswordHash stored) {
        return new PasswordProfile(stored.parameters(), stored.saltLength());
    }

    /**
     * Extracts settings with a source verifier's explicit interpretation of an omitted revision.
     *
     * @param stored trusted representative record
     * @param effectiveVersion revision used during verification
     * @return resolved profile
     * @throws IllegalArgumentException if the explicit revision conflicts with the supplied one
     */
    public static PasswordProfile from(PasswordHash stored, Version effectiveVersion) {
        return new PasswordProfile(stored.parameters(effectiveVersion), stored.saltLength());
    }

    /**
     * Returns the RFC 9106 low-memory settings.
     *
     * @return 64 MiB profile with a 16-byte salt
     */
    public static PasswordProfile rfc9106LowMemory() {
        return new PasswordProfile(Argon2Parameters.rfc9106LowMemory(), Argon2Limits.RECOMMENDED_SALT_LENGTH);
    }

    /**
     * Returns the RFC 9106 high-memory settings. Raise the runtime budget and PHC memory ceiling
     * explicitly before use.
     *
     * @return 2 GiB profile with a 16-byte salt
     */
    public static PasswordProfile rfc9106HighMemory() {
        return new PasswordProfile(Argon2Parameters.rfc9106HighMemory(), Argon2Limits.RECOMMENDED_SALT_LENGTH);
    }
}
