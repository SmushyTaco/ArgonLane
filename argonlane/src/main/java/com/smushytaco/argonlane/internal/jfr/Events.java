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

package com.smushytaco.argonlane.internal.jfr;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.Argon2Exception;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import org.jspecify.annotations.Nullable;

/**
 * Optional recording hooks. This class must link in a runtime image without jdk.jfr.
 * Only fixed classifications, algorithm costs and resource measurements cross this boundary.
 */
public final class Events {
    private static final boolean PRESENT = ModuleLayer.boot().findModule("jdk.jfr").isPresent();

    private Events() {}

    /** Records a refused best-effort lock without reporting sensitive buffer sizes. */
    public static void lockFallback() {
        if (recording()) JfrEvents.failure(FailureStage.ALLOCATE, FailureReason.MEMORY_LOCK);
    }

    /** Duration event, allocated only when its event type is enabled. */
    public interface Timer {
        /**
         * Ends timing and commits if the recording threshold was reached.
         *
         * @param success whether the operation completed successfully
         */
        void finish(boolean success);
    }

    /** Classifies transitions of owned and caller-supplied scratch storage. */
    public enum Action {
        /** Allocate owned storage. */
        ALLOCATE,
        /** Wrap caller-supplied storage. */
        WRAP,
        /** Reuse an existing workspace. */
        REUSE,
        /** Returned erased storage to the cache. */
        CACHE,
        /** Retrieved matching erased storage. */
        HIT,
        /** A clean checkout ended before computation began. */
        UNUSED,
        /** Reclaimed an idle allocation for another request. */
        EVICT,
        /** Release a workspace. */
        RELEASE
    }

    private static boolean recording() {
        return PRESENT && JfrEvents.initialized();
    }

    /**
     * Starts timing a computation through workspace release and recycling.
     * Excludes queueing, key lookup before computation and listener callbacks.
     *
     * @param parameters chosen algorithm and costs
     * @param fill whether the operation fills blocks only
     * @param charge incremental budget charge in bytes
     * @return timer or null when disabled
     */
    public static @Nullable Timer operation(Argon2Parameters parameters, boolean fill, long charge) {
        return recording() ? JfrEvents.operation(parameters, fill, charge) : null;
    }

    /**
     * Starts timing an admission wait.
     *
     * @param depth queue depth including this request
     * @return timer or null when disabled
     */
    public static @Nullable Timer queueWait(int depth) {
        return recording() ? JfrEvents.queueWait(depth) : null;
    }

    /**
     * Starts timing a bridge load or retry.
     *
     * @param platform normalized target identifier
     * @param abi expected bridge revision
     * @return timer or null when disabled
     */
    public static @Nullable Timer nativeLoad(String platform, int abi) {
        return recording() ? JfrEvents.nativeLoad(platform, abi) : null;
    }

    /**
     * Records a storage transition without examining its contents or address.
     *
     * @param action lifecycle transition
     * @param bytes usable workspace size
     * @param allocation owned allocation size in bytes
     * @param policy requested page locking policy
     * @param locked whether memory is locked
     */
    public static void workspace(Action action, long bytes, long allocation, MemoryLock policy, boolean locked) {
        if (recording()) JfrEvents.workspace(action, bytes, allocation, policy, locked);
    }

    /**
     * Reports an admission refusal separately from a failed computation.
     *
     * @param reason refusal classification
     * @param bytes requested workspace size
     * @param charge requested budget charge in bytes
     * @param elapsed time in admission in nanoseconds
     * @param queued nanoseconds actually spent in the queue
     */
    public static void rejection(FailureReason reason, long bytes, long charge, long elapsed, long queued) {
        if (recording()) JfrEvents.rejection(reason, bytes, charge, elapsed, queued);
    }

    /**
     * Records only the stable classification of a library failure.
     *
     * @param <T> exception type
     * @param error exception to report
     * @return the same exception
     */
    public static <T extends Argon2Exception> T failure(T error) {
        if (recording()) JfrEvents.failure(error.stage(), error.reason());
        return error;
    }
}
