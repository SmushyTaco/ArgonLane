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

import java.util.Locale;

/** Argon2 variant with numeric and PHC identifiers. */
public enum Algorithm {
    /** Argon2d. */
    ARGON2D(0),
    /** Argon2i. */
    ARGON2I(1),
    /** Argon2id. */
    ARGON2ID(2);

    private final int id;
    private final String phcName = name().toLowerCase(Locale.ROOT);

    Algorithm(int id) {
        this.id = id;
    }

    /**
     * Returns the algorithm number specified by Argon2.
     *
     * @return the numeric identifier
     */
    public int id() {
        return id;
    }

    /**
     * Returns the lowercase PHC name computed once for this variant, independently of the default locale.
     *
     * @return the lowercase PHC name
     */
    public String phcName() {
        return phcName;
    }

    /**
     * Resolves an identifier, rejecting unknown variants.
     *
     * @param id identifier to resolve
     * @return the variant for this numeric identifier
     */
    public static Algorithm fromId(int id) {
        for (var variant : values()) if (variant.id == id) return variant;
        throw new IllegalArgumentException("Unknown algorithm");
    }

    /**
     * Reads a variant by name.
     *
     * @param name registered name
     * @return the decoded value
     */
    public static Algorithm parse(String name) {
        return valueOf(name.toUpperCase(Locale.ROOT));
    }
}
