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
 * A consumer ceiling that accepts a {@link MutableMemorySize} or
 * {@link MutableMemorySize#UNLIMITED}. The unlimited token is immutable.
 * Automatic selection and immutable finite sizes are excluded.
 * Use {@link #toImmutable()} to capture a {@link MemoryBudget} for a runtime builder.
 *
 * @see MemoryBudgetInput
 * @see MutableMemoryBudgetSetting
 */
public sealed interface MutableMemoryBudget extends MutableMemoryBudgetSetting, MemoryBudgetInput
        permits MutableMemorySize, MemoryBudget.Unlimited {
    /**
     * Parses a size expression or the standalone word {@code unlimited}, ignoring
     * case and surrounding whitespace for the token.
     *
     * @param text budget expression
     * @return a new accumulator or {@link MutableMemorySize#UNLIMITED}
     * @throws IllegalArgumentException for invalid or oversized input, including {@code automatic}
     * @see MutableMemorySize#parse(String)
     */
    static MutableMemoryBudget parse(String text) {
        if (MemorySizeParser.isUnlimited(text)) return MutableMemorySize.UNLIMITED;
        return MutableMemorySize.parse(text);
    }
}
