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

package com.smushytaco.argonlane.internal.migration;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.migration.CostReduction;
import com.smushytaco.argonlane.migration.RehashReason;
import com.smushytaco.argonlane.password.PasswordHash;

import java.util.EnumSet;
import java.util.Set;

/**
 * Observations shared by the default assessment and custom policy contexts.
 *
 * @param reasons changes that can motivate a rewrite
 * @param reductions protected settings that the destination would lower
 */
public record ProfileComparison(Set<RehashReason> reasons, Set<CostReduction> reductions) {
    /**
     * Compares two resolved profiles before policy approval.
     *
     * @param stored original record with the stored salt, tag lengths and version presence
     * @param effectiveParameters resolved source parameters
     * @param target normalized destination parameters
     * @param targetSaltLength destination salt length
     * @param charsetChanged whether the text representation changes
     * @param requiresKeyRotation whether key selection requires a rewrite
     * @return immutable reasons and reductions before the policy decision
     */
    public static ProfileComparison compare(PasswordHash stored, Argon2Parameters effectiveParameters,
            Argon2Parameters target, int targetSaltLength, boolean charsetChanged, boolean requiresKeyRotation) {
        var observed = EnumSet.noneOf(RehashReason.class);
        var reduced = EnumSet.noneOf(CostReduction.class);
        if (effectiveParameters.algorithm() != target.algorithm()) observed.add(RehashReason.ALGORITHM);

        // An omitted revision calls for an explicit version even when the effective revisions agree.
        int version = Integer.compare(effectiveParameters.version().number(), target.version().number());
        if (!stored.hasExplicitVersion() || version != 0) observed.add(RehashReason.VERSION);
        if (version > 0) reduced.add(CostReduction.VERSION);

        int memory = effectiveParameters.memory().compareTo(target.memory());
        if (memory < 0) observed.add(RehashReason.MEMORY);
        else if (memory > 0) reduced.add(CostReduction.MEMORY);
        int iterations = Long.compare(effectiveParameters.iterations(), target.iterations());
        if (iterations < 0) observed.add(RehashReason.ITERATIONS);
        else if (iterations > 0) reduced.add(CostReduction.ITERATIONS);
        int salt = Integer.compare(stored.saltLength(), targetSaltLength);
        if (salt < 0) observed.add(RehashReason.SALT_LENGTH);
        else if (salt > 0) reduced.add(CostReduction.SALT_LENGTH);
        int output = Long.compare(stored.tagLength(), target.outputLength().orElseThrow());
        if (output < 0) observed.add(RehashReason.OUTPUT_LENGTH);
        else if (output > 0) reduced.add(CostReduction.OUTPUT_LENGTH);

        if (charsetChanged) observed.add(RehashReason.CHARSET_CHANGE);
        if (requiresKeyRotation) observed.add(RehashReason.KEY_ROTATION);
        return new ProfileComparison(snapshot(observed), snapshot(reduced));
    }

    /**
     * Freezes observations without a temporary hash table for up to two changes.
     *
     * @param <E> observation type
     * @param values collected observations
     * @return immutable snapshot
     */
    private static <E extends Enum<E>> Set<E> snapshot(EnumSet<E> values) {
        if (values.isEmpty()) return Set.of();
        if (values.size() > 2) return Set.copyOf(values);
        var entries = values.iterator();
        var first = entries.next();
        return entries.hasNext() ? Set.of(first, entries.next()) : Set.of(first);
    }
}
