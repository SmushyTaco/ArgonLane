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

import com.smushytaco.argonlane.Argon2Runtime;

/**
 * A finite amount or {@link Automatic#AUTOMATIC}. Accepts mutable accumulators and
 * excludes unlimited budgets. Use {@link #toImmutable()} before passing the value to
 * {@link Argon2Runtime.Builder#memoryLockAllowance(MemoryLockAllowance)}.
 */
public sealed interface MemoryLockAllowanceInput extends MemoryBudgetSettingInput
        permits MemoryAmount, MemoryLockAllowance, MutableMemoryLockAllowance {
    /**
     * Captures the current allowance without calculating the automatic request.
     * @return the current finite size or the unchanged automatic token
     */
    @Override MemoryLockAllowance toImmutable();

    /**
     * Copies a finite allowance into a new accumulator without resolving automatic selection.
     * @return an independent accumulator or the original automatic token
     * @see #toImmutable()
     */
    @Override MutableMemoryLockAllowance toMutable();
}
