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

package com.smushytaco.argonlane.memory;

/**
 * A consumer lock allowance that accepts a {@link MutableMemorySize} or
 * {@link Automatic#AUTOMATIC}. The automatic token is immutable.
 * Unlimited budgets and immutable finite sizes are excluded.
 * Use {@link #toImmutable()} to capture a {@link MemoryLockAllowance} without
 * resolving automatic selection.
 *
 * @see MemoryLockAllowanceInput
 * @see MutableMemoryBudgetSetting
 */
public sealed interface MutableMemoryLockAllowance extends MutableMemoryBudgetSetting, MemoryLockAllowanceInput
        permits MutableMemorySize, Automatic {
    /**
     * Parses a size expression or the standalone word {@code automatic}, ignoring
     * case and surrounding whitespace for the token.
     *
     * @param text allowance setting
     * @return a new accumulator or {@link MutableMemorySize#AUTOMATIC}
     * @throws IllegalArgumentException for invalid or oversized input, including {@code unlimited}
     * @see MutableMemorySize#parse(String)
     */
    static MutableMemoryLockAllowance parse(String text) {
        if (MemorySizeParser.isAutomatic(text)) return MutableMemorySize.AUTOMATIC;
        return MutableMemorySize.parse(text);
    }
}
