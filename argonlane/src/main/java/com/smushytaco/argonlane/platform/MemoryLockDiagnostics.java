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

package com.smushytaco.argonlane.platform;

import com.smushytaco.argonlane.memory.MemorySize;

import java.util.Objects;
import java.util.Optional;

/**
 * A read-only process snapshot paired with the runtime's original request.
 * Other runtimes or the host may have changed the limits since initialization.
 *
 * @param requestedAllowance combined workspace and sensitive request after applying the runtime cap, before process aggregation, zero when skipped
 * @param adjustment outcome at construction, including any hard-limit cap
 * @param query outcome of the current process query
 * @param limits current platform bounds, empty only if the query failed
 */
public record MemoryLockDiagnostics(MemorySize requestedAllowance, MemoryLockResult adjustment,
        MemoryLockResult query, Optional<MemoryLockLimits> limits) {
    /** Rejects contradictory request and query outcomes. */
    public MemoryLockDiagnostics {
        Objects.requireNonNull(requestedAllowance);
        Objects.requireNonNull(adjustment);
        Objects.requireNonNull(query);
        Objects.requireNonNull(limits);
        if (requestedAllowance.isZero() != (adjustment.status() == MemoryLockStatus.NOT_REQUESTED)
                || query.status() == MemoryLockStatus.NOT_REQUESTED || query.succeeded() != limits.isPresent())
            throw new IllegalArgumentException("Inconsistent memory lock diagnostics");
    }
}
