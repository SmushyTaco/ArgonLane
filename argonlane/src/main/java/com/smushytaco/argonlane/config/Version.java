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

package com.smushytaco.argonlane.config;

/**
 * Argon2 revision encoded in the PHC version field. The revision is part of the
 * initial hash, so upgrading requires hashing the authenticated password again.
 */
public enum Version {
    /** Legacy Argon2 v1.0 ({@code v=16}), which overwrites blocks on every pass. */
    V10(16),
    /** Default Argon2 v1.3 ({@code v=19}), which XORs in the previous block contents after the first pass. */
    V13(19);

    private final int number;

    Version(int number) {
        this.number = number;
    }

    /**
     * Returns the decimal version field.
     *
     * @return the decimal version field
     */
    public int number() {
        return number;
    }

    /**
     * Parses the decimal version field.
     *
     * @param value input value
     * @return the corresponding Argon2 revision
     */
    public static Version fromNumber(int value) {
        for (var version : values()) if (version.number == value) return version;
        throw new IllegalArgumentException("Unsupported Argon2 version");
    }
}
