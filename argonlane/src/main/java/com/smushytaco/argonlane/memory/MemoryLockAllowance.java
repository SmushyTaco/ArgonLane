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
 * An immutable finite cap or {@link Automatic#AUTOMATIC} for this runtime's contribution
 * to the coordinated process lock request. This setting does not limit allocations.
 */
public sealed interface MemoryLockAllowance extends MemoryBudgetSetting, MemoryLockAllowanceInput
        permits MemorySize, Automatic {
    /**
     * Parses a finite size expression or the standalone case-insensitive word
     * {@code automatic}. Surrounding whitespace is permitted.
     * @param text allowance setting
     * @return the finite size or {@link Automatic#AUTOMATIC}
     * @throws IllegalArgumentException for invalid or oversized input, including {@code unlimited}
     * @see MemorySize#parse(String)
     */
    static MemoryLockAllowance parse(String text) {
        if (MemorySizeParser.isAutomatic(text)) return Automatic.AUTOMATIC;
        return MemorySize.parse(text);
    }
}
