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

package com.smushytaco.argonlane.internal.defaults;

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.memory.MemoryBudget;
import com.smushytaco.argonlane.memory.MemoryBudgetSetting;
import com.smushytaco.argonlane.memory.MemoryLock;
import org.jspecify.annotations.Nullable;

/** Resolves configuration without creating a runtime or freezing automatic settings. */
public final class RuntimeDefaults {
    private RuntimeDefaults() {}

    /**
     * @param sustained whether the sustained-load preset is active
     * @param override explicit worker count, or null for automatic sizing
     * @return the selected worker count
     */
    public static int workers(boolean sustained, @Nullable Integer override) {
        if (override != null) return override;
        return sustained ? Argon2Runtime.sustainedLoadWorkerThreads() : Argon2Runtime.defaultWorkerThreads();
    }

    /**
     * @param sustained whether the sustained-load preset is active
     * @param override explicit scheduling policy, or null for automatic selection
     * @return the selected worker policy
     */
    public static WorkerScheduling scheduling(boolean sustained, @Nullable WorkerScheduling override) {
        if (override != null) return override;
        return sustained ? WorkerScheduling.ISOLATED : WorkerScheduling.SHARED;
    }

    /**
     * @param sustained whether the sustained-load preset is active
     * @param override explicit slot count, or null for automatic sizing
     * @param workers resolved worker count
     * @return the selected concurrency limit
     */
    public static int slots(boolean sustained, @Nullable Integer override, int workers) {
        if (override != null) return override;
        return sustained ? Argon2Runtime.sustainedLoadSlots(workers) : Argon2Runtime.DEFAULT_CONCURRENCY;
    }

    /**
     * @param sustained whether the sustained-load preset is active
     * @param setting configured limit or automatic setting
     * @param lock workspace locking policy
     * @return the resolved workspace budget including any alignment overhead
     */
    public static MemoryBudget workspaceBudget(boolean sustained, MemoryBudgetSetting setting, MemoryLock lock) {
        if (setting instanceof MemoryBudget budget) return budget;
        return sustained ? Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(lock)
                : Argon2Runtime.defaultWorkspaceMemoryBudget(lock);
    }

    /**
     * @param sustained whether the sustained-load preset is active
     * @param override explicit reuse choice, or null for the preset
     * @return whether workspace reuse is enabled
     */
    public static boolean pooling(boolean sustained, @Nullable Boolean override) {
        return override != null ? override : sustained;
    }

    /**
     * @param sustained whether the sustained-load preset is active
     * @param slots resolved concurrency limit
     * @return the automatic cache entry limit
     */
    public static int cachedWorkspaces(boolean sustained, int slots) {
        return sustained ? slots : Argon2Runtime.DEFAULT_MAX_CACHED_WORKSPACES;
    }

    /**
     * @param sustained whether the sustained-load preset is active
     * @param setting configured cache limit or automatic setting
     * @param workspace configured or already resolved workspace budget
     * @param lock workspace locking policy
     * @return the cache byte ceiling before the overall workspace budget is applied
     */
    public static MemoryBudget cachedMemory(boolean sustained, MemoryBudgetSetting setting,
            MemoryBudgetSetting workspace, MemoryLock lock) {
        if (setting instanceof MemoryBudget budget) return budget;
        return sustained ? workspaceBudget(true, workspace, lock) : Argon2Runtime.defaultMaxCachedMemory(lock);
    }
}
