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
 * A finite amount or {@link MemorySize#UNLIMITED}. Accepts mutable accumulators and
 * excludes automatic sizing. Use {@link #toImmutable()} to capture a ceiling for
 * settings such as {@link Argon2Runtime.Builder#sensitiveMemoryBudget(MemoryBudget)}.
 */
public sealed interface MemoryBudgetInput extends MemoryBudgetSettingInput
        permits MemoryAmount, MemoryBudget, MutableMemoryBudget {
    /**
     * Captures the current ceiling without retaining a mutable input.
     * @return the current finite size or the unchanged unlimited token
     */
    @Override MemoryBudget toImmutable();

    /**
     * Copies a finite ceiling into a new accumulator, including an already mutable ceiling.
     * @return an independent accumulator or the original unlimited token
     * @see #toImmutable()
     */
    @Override MutableMemoryBudget toMutable();
}
