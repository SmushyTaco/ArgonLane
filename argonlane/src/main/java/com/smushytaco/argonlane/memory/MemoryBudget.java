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
 * An immutable finite byte ceiling or the absence of a ceiling. Use a {@link MemorySize} for a
 * finite budget and {@link MemorySize#UNLIMITED} to disable just this limit.
 * A finite zero is distinct from unlimited. Runtime budgets require positive sizes.
 */
public sealed interface MemoryBudget extends MemoryBudgetSetting, MemoryBudgetInput
        permits MemorySize, MemoryBudget.Unlimited {
    /** Singleton representation of the unbounded case. */
    enum Unlimited implements MemoryBudget, MutableMemoryBudget {
        /** The token shared by {@link MemorySize#UNLIMITED} and {@link MutableMemorySize#UNLIMITED}. */
        INSTANCE;

        /**
         * Preserves the absence of a ceiling.
         * @return this unlimited token
         */
        @Override public Unlimited toImmutable() { return this; }

        /**
         * Preserves the unlimited setting when converting to a mutable input.
         * @return this unlimited token
         */
        @Override public Unlimited toMutable() { return this; }

        /**
         * Formats the unbounded case for configuration.
         * @return the standalone token accepted by {@link MemoryBudget#parse(String)}
         */
        @Override public String toString() { return "unlimited"; }
    }

    /**
     * Parses a finite size expression or the standalone, case-insensitive word
     * {@code unlimited}. Surrounding whitespace is permitted. The length limit
     * and arithmetic rules are those of {@link MemorySize#parse(String)}.
     *
     * @param text budget expression
     * @return a finite size or {@link MemorySize#UNLIMITED}
     * @throws IllegalArgumentException for invalid expressions
     */
    static MemoryBudget parse(String text) {
        if (MemorySizeParser.isUnlimited(text)) return MemorySize.UNLIMITED;
        return MemorySize.parse(text);
    }
}
