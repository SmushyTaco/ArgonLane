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

package com.smushytaco.argonlane.report;

import com.smushytaco.argonlane.memory.MemorySize;

import java.util.Objects;

/**
 * Nonsecret snapshot of a runtime's private workspace cache.
 *
 * @param idleWorkspaces number of erased workspaces available for reuse
 * @param chargedMemory retained allocation bytes including alignment padding, also tracked without a byte ceiling
 * @param hits exact-size checkouts used for a derivation
 * @param misses private derivation attempts requiring fresh storage while pooling was enabled
 * @param unusedCheckouts clean checkouts never used for computation, for example after a missing key
 * @param evictions cached allocations retired under pressure or after idle expiration
 */
public record WorkspaceCacheStats(int idleWorkspaces, MemorySize chargedMemory, long hits, long misses, long unusedCheckouts, long evictions) {
    /** Validates counters and idle memory accounting. */
    public WorkspaceCacheStats {
        Objects.requireNonNull(chargedMemory);
        if (idleWorkspaces < 0 || hits < 0 || misses < 0 || unusedCheckouts < 0 || evictions < 0
                || (idleWorkspaces == 0) != (chargedMemory.isZero()))
            throw new IllegalArgumentException("Invalid workspace cache statistics");
    }
}
