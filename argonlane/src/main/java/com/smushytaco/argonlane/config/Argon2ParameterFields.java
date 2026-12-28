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

import com.smushytaco.argonlane.internal.Phc;
import com.smushytaco.argonlane.memory.MemorySize;

import java.util.Objects;
import java.util.OptionalLong;

/**
 * PHC cost fields and public metadata, independent of the algorithm and revision.
 *
 * @param memory requested memory in KiB
 * @param iterations number of passes
 * @param parallelism logical lanes
 * @param keyId public pepper identifier
 * @param associatedData public context
 */
public record Argon2ParameterFields(MemorySize memory, long iterations, int parallelism, KeyId keyId,
        AssociatedData associatedData) {
    /**
     * Checks costs and public metadata even when a revision is absent.
     * @throws ArithmeticException if the memory cost is not a whole number of KiB
     * @throws IllegalArgumentException if the costs are outside Argon2 bounds
     */
    public Argon2ParameterFields {
        Phc.checkCosts(memory.toKiBExact(), iterations, parallelism);
        Objects.requireNonNull(keyId);
        Objects.requireNonNull(associatedData);
    }

    /**
     * Parses the comma-separated PHC cost and metadata fields without assuming
     * an algorithm, revision or tag size.
     *
     * @param text parameter text without surrounding dollar signs
     * @return the validated fields
     * @throws IllegalArgumentException for missing, duplicate, unknown or invalid fields
     */
    public static Argon2ParameterFields parse(String text) {
        return Phc.fields(text);
    }

    /**
     * Combines the fields with an explicit interpretation of the surrounding record.
     *
     * @param algorithm Argon2 variant
     * @param version effective revision
     * @param length fixed output size or empty for variable output
     * @return validated algorithm inputs
     * @throws IllegalArgumentException if a supplied output length is outside the Argon2 bounds
     */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    public Argon2Parameters resolve(Algorithm algorithm, Version version, OptionalLong length) {
        return new Argon2Parameters(algorithm, version, memory, iterations, parallelism,
                length, keyId, associatedData);
    }

    /**
     * Formats the fields in canonical order.
     *
     * @return comma-separated PHC parameters
     */
    public String encode() {
        return "m="
                + memory.toKiB()
                + ",t="
                + iterations
                + ",p="
                + parallelism
                + (keyId.isEmpty() ? "" : ",keyid=" + keyId.base64())
                + (associatedData.isEmpty() ? "" : ",data=" + associatedData.base64());
    }
}
