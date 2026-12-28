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
 * An immutable workspace or cache setting. A {@link MemoryBudget} specifies a finite ceiling
 * or no ceiling. {@link Automatic#AUTOMATIC} follows the selected runtime preset.
 * The subset represented by {@link MemoryLockAllowance} excludes unlimited.
 * Use {@link MemoryBudgetSettingInput} to accept mutable amounts in a consumer API.
 */
public sealed interface MemoryBudgetSetting extends MemoryBudgetSettingInput permits MemoryBudget, MemoryLockAllowance {
    /**
     * Parses a workspace or cache budget. The standalone tokens {@code automatic} and
     * {@code unlimited} ignore case and surrounding whitespace.
     * @param text a size expression or a standalone token
     * @return the selected setting
     * @throws IllegalArgumentException for invalid or oversized input
     * @see MemorySize#parse(String)
     */
    static MemoryBudgetSetting parse(String text) {
        if (MemorySizeParser.isAutomatic(text)) return Automatic.AUTOMATIC;
        return MemoryBudget.parse(text);
    }
}
