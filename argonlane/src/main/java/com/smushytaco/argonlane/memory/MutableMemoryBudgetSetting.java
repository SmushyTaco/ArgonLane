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
 * A consumer setting whose finite case is always a {@link MutableMemorySize}.
 * Both {@link Automatic#AUTOMATIC} and {@link MutableMemorySize#UNLIMITED} are accepted
 * as immutable alternatives. Only the accumulator supports in-place updates.
 *
 * <p>Use {@link #finiteSize()} to capture just the finite case or {@link #toImmutable()}
 * to preserve a special token as well. Snapshot the setting before passing it to an
 * ArgonLane builder. Confine mutable amounts to one thread or synchronize externally.
 *
 * @see MemoryBudgetSettingInput
 * @see MutableMemoryBudget
 * @see MutableMemoryLockAllowance
 */
public sealed interface MutableMemoryBudgetSetting extends MemoryBudgetSettingInput
        permits MutableMemoryBudget, MutableMemoryLockAllowance {
    /**
     * Parses a size expression or a standalone {@code automatic} or {@code unlimited}
     * token. Tokens ignore case and surrounding whitespace.
     *
     * @param text workspace or cache setting
     * @return a new accumulator, {@link MutableMemorySize#AUTOMATIC} or {@link MutableMemorySize#UNLIMITED}
     * @throws IllegalArgumentException for invalid or oversized input
     * @see MutableMemorySize#parse(String)
     */
    static MutableMemoryBudgetSetting parse(String text) {
        if (MemorySizeParser.isAutomatic(text)) return MutableMemorySize.AUTOMATIC;
        return MutableMemoryBudget.parse(text);
    }
}
