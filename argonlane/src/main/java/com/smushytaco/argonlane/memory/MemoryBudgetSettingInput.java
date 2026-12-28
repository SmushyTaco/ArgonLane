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

import java.util.Optional;

/**
 * A finite amount, an unlimited budget or a request for automatic sizing. Use this
 * type for consumer APIs that accept an accumulator as well as immutable settings.
 * Call {@link #toImmutable()} before retaining the value or passing it to a runtime
 * builder. Snapshotting preserves special tokens without resolving a runtime preset.
 *
 * <p>Use {@link MemoryBudgetInput} to exclude automatic sizing or
 * {@link MemoryLockAllowanceInput} to exclude unlimited budgets. Only
 * {@link MemoryAmount} supports numeric conversions. For in-place calculations
 * with special tokens, use {@link MutableMemoryBudgetSetting}.
 */
public sealed interface MemoryBudgetSettingInput
        permits MemoryBudgetSetting, MutableMemoryBudgetSetting, MemoryBudgetInput, MemoryLockAllowanceInput {
    /**
     * Takes a snapshot of this setting. An immutable input returns itself.
     * @return the current finite size, automatic selection or unlimited ceiling
     */
    MemoryBudgetSetting toImmutable();

    /**
     * Copies a finite amount into a new accumulator, even when the input is already mutable.
     * Automatic and unlimited settings retain their identity.
     * @return an independent accumulator or the original special token
     * @see #toImmutable()
     */
    MutableMemoryBudgetSetting toMutable();

    /**
     * Checks whether a numeric amount is present, including zero and {@link MemorySize#MAX}.
     * @return true for immutable sizes and mutable accumulators
     */
    default boolean isFinite() {
        return this instanceof MemoryAmount;
    }

    /**
     * Checks for automatic selection without evaluating any runtime settings.
     * @return true only for {@link Automatic#AUTOMATIC}
     */
    default boolean isAutomatic() {
        return this instanceof Automatic;
    }

    /**
     * Checks for the absence of a ceiling. Even {@link MemorySize#MAX} is finite.
     * @return true only for {@link MemorySize#UNLIMITED}
     */
    default boolean isUnlimited() {
        return this instanceof MemoryBudget.Unlimited;
    }

    /**
     * Exposes the original finite amount. A mutable result reflects later changes to
     * the accumulator. Use {@link #finiteSize()} for an immutable snapshot.
     * @return the finite input, or an empty optional for automatic or unlimited
     */
    default Optional<MemoryAmount> finiteAmount() {
        return this instanceof MemoryAmount amount ? Optional.of(amount) : Optional.empty();
    }

    /**
     * Captures the current finite size. An immutable size returns itself and an
     * accumulator supplies an independent snapshot. Neither special token is resolved.
     *
     * @return the immutable size, or an empty optional for automatic or unlimited
     * @see #finiteAmount()
     * @see #toImmutable()
     */
    default Optional<MemorySize> finiteSize() {
        return this instanceof MemoryAmount amount ? Optional.of(amount.toImmutable()) : Optional.empty();
    }
}
