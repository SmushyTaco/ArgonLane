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
 * Requests the runtime preset's value for one setting. Each setting follows the
 * final builder configuration, including when a runtime is copied.
 *
 * <p>Use {@code import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;}
 * to write {@code builder.workerThreads(AUTOMATIC).maxCachedWorkspaces(AUTOMATIC)}.
 * {@link MemorySize#AUTOMATIC} and {@link MutableMemorySize#AUTOMATIC} alias this constant.
 */
public enum Automatic implements MemoryLockAllowance, MutableMemoryLockAllowance {
    /** Restore automatic selection for the receiving setting only. */
    AUTOMATIC;

    /**
     * Preserves automatic selection until the receiving setting resolves it.
     * @return this automatic token
     */
    @Override public Automatic toImmutable() { return this; }

    /**
     * Preserves the automatic setting when converting to a mutable input.
     * @return this automatic token
     */
    @Override public Automatic toMutable() { return this; }

    /**
     * Formats the token for configuration.
     * @return the lowercase word {@code automatic}
     */
    @Override
    public String toString() { return "automatic"; }
}
