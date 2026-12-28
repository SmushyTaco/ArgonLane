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

/** Explicit replacement rule for mixed-strength or custom profiles. */
@FunctionalInterface
public interface RehashPolicy {
    /**
     * Approves rewriting a record with the target, including mixed or lower costs.
     * Metadata assessment may call this before authentication. Returning false leaves
     * mandatory key rotation enabled while preserving the effective source algorithm,
     * version, costs, salt length and tag length. The destination key and permitted
     * associated data still apply. Inspect {@link RehashContext}.{@code migrationIntent()} for
     * engine and route changes or {@link RehashContext#migrationRequested()} to include
     * charset changes. The final {@link RehashReason#ENGINE_CHANGE} and
     * {@link RehashReason#ROUTE_CHANGE} reasons appear only after approval.
     * The resulting {@link RehashAssessment} retains the request in {@code migrationIntent()}
     * even when this callback declines it.
     * Exceptions thrown by this callback propagate unchanged through both migration
     * planning and execution, including admission and pepper-provider exceptions.
     *
     * @param context stored record, effective costs, proposed target and observed differences
     * @return whether the stored hash should be upgraded
     */
    boolean needsRehash(RehashContext context);
}
