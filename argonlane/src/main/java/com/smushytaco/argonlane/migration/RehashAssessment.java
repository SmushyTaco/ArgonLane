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

import java.util.Objects;
import java.util.Set;

/**
 * Metadata-only upgrade assessment. Never treat this as evidence of authentication.
 * A rotation can be recommended even when writing the configured profile would lower costs.
 *
 * @param reasons observed differences and approved rewrite reasons
 * @param recommended whether to generate a replacement after successful authentication
 * @param reductions protected settings that would decrease under the configured target
 * @param migrationIntent original engine and route request, including changes declined by policy
 */
public record RehashAssessment(Set<RehashReason> reasons, boolean recommended, Set<CostReduction> reductions,
        MigrationIntent migrationIntent) implements CostComparison {
    /**
     * Infers the request from approved engine and route reasons. Use the four-argument
     * constructor to preserve a request that was declined.
     *
     * @param reasons observed differences and approved rewrite reasons
     * @param recommended whether to generate a replacement
     * @param reductions protected settings that would decrease
     * @throws IllegalArgumentException for contradictory changes or an inconsistent recommendation
     */
    public RehashAssessment(Set<RehashReason> reasons, boolean recommended, Set<CostReduction> reductions) {
        this(reasons, recommended, reductions, MigrationIntent.of(reasons.contains(RehashReason.ENGINE_CHANGE),
                reasons.contains(RehashReason.ROUTE_CHANGE)));
    }

    /**
     * Freezes the observed reasons and reductions.
     * A {@link CostReduction#VERSION} requires {@link RehashReason#VERSION} even if
     * the downgrade is approved. A version change can also be an upgrade.
     * An engine or route reason denotes an approved rewrite. Route and charset changes
     * alone never justify a recommendation that would reduce protected settings.
     *
     * @param reasons observed differences
     * @param recommended whether an upgrade is advised
     * @param reductions protected settings that would decrease
     * @param migrationIntent original request, which must match the engine and route reasons on approval
     * @throws IllegalArgumentException for contradictory changes or an inconsistent recommendation
     */
    public RehashAssessment {
        Objects.requireNonNull(migrationIntent);
        reasons = Set.copyOf(reasons);
        reductions = Set.copyOf(reductions);
        if (recommended && reasons.isEmpty())
            throw new IllegalArgumentException("An upgrade requires a reason");
        if (reductions.contains(CostReduction.VERSION) && !reasons.contains(RehashReason.VERSION))
            throw new IllegalArgumentException("A version reduction requires a version change reason");
        if ((reasons.contains(RehashReason.MEMORY) && reductions.contains(CostReduction.MEMORY))
                || (reasons.contains(RehashReason.ITERATIONS) && reductions.contains(CostReduction.ITERATIONS))
                || (reasons.contains(RehashReason.SALT_LENGTH) && reductions.contains(CostReduction.SALT_LENGTH))
                || (reasons.contains(RehashReason.OUTPUT_LENGTH) && reductions.contains(CostReduction.OUTPUT_LENGTH)))
            throw new IllegalArgumentException("A setting cannot both increase and decrease");
        boolean rotation = reasons.contains(RehashReason.KEY_ROTATION);
        boolean custom = reasons.contains(RehashReason.CUSTOM_POLICY);
        boolean engine = reasons.contains(RehashReason.ENGINE_CHANGE);
        if (engine != (recommended && migrationIntent.engineChangeRequested())
                || reasons.contains(RehashReason.ROUTE_CHANGE) != (recommended && migrationIntent.routeChangeRequested()))
            throw new IllegalArgumentException("Approved changes contradict migration intent");
        if ((!recommended && (rotation || custom))
                || (recommended && !reductions.isEmpty() && !rotation && !custom && !engine))
            throw new IllegalArgumentException("Inconsistent upgrade decision");
    }

    /**
     * Identifies an approved change of engine, even with identical profiles.
     *
     * @return whether the engine change was approved
     */
    public boolean engineChanged() {
        return reasons.contains(RehashReason.ENGINE_CHANGE);
    }

    /**
     * Identifies an approved credential route rewrite, such as retiring a legacy encoder ID.
     *
     * @return whether the route change was approved
     */
    public boolean routeChanged() {
        return reasons.contains(RehashReason.ROUTE_CHANGE);
    }

    /**
     * Compares the character encodings independently of engine and route changes.
     *
     * @return whether the destination uses a different charset
     */
    public boolean charsetChanged() {
        return reasons.contains(RehashReason.CHARSET_CHANGE);
    }

    /**
     * Checks for a migration request independently of ordinary profile differences and key rotation.
     * Includes declined requests. Consult {@code recommended()} for the write decision
     * and {@code migrationIntent()} for the original engine and route request.
     *
     * @return whether the assessment records an engine, route or charset change
     */
    public boolean migrationRequested() {
        return migrationIntent.requestsMigration(charsetChanged());
    }

    /**
     * Checks whether the current key differs from the stored selector.
     *
     * @return whether this hash needs a new pepper
     */
    public boolean requiresKeyRotation() {
        return reasons.contains(RehashReason.KEY_ROTATION);
    }
}
