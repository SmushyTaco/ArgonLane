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

package com.smushytaco.argonlane.internal.runtime;

import org.jspecify.annotations.Nullable;

/** Preserves unchecked failures while the runtime finishes releasing independent resources. */
public final class CleanupFailures {
    private CleanupFailures() {}

    /**
     * Releases a partially initialized resource once, preserving the failure the caller will rethrow.
     * A distinct close failure is suppressed on that original failure.
     *
     * @param primary failure that interrupted initialization
     * @param resource resource whose ownership was never transferred
     */
    @SuppressWarnings({"ThrowableNotThrown", "java:S1181"})
    public static void closeAfterFailure(Throwable primary, AutoCloseable resource) {
        try {
            resource.close();
        } catch (Exception | Error cleanup) {
            combine(primary, cleanup);
        }
    }

    /**
     * Retains the first failure and records later ones in encounter order.
     * @param primary previous failure, or null if cleanup has succeeded so far
     * @param cleanup newly observed failure
     * @return the failure to propagate once cleanup finishes
     */
    public static Throwable combine(@Nullable Throwable primary, Throwable cleanup) {
        if (primary == null) return cleanup;
        if (primary != cleanup) primary.addSuppressed(cleanup);
        return primary;
    }

    /**
     * Propagates the original unchecked failure without wrapping it.
     * @param failure accumulated runtime exception or error, or null on success
     * @throws AssertionError if a caller supplied a checked exception
     */
    public static void rethrow(@Nullable Throwable failure) {
        switch (failure) {
            case null -> {
                // No failure occurred, so there is nothing to rethrow.
            }
            case RuntimeException exception -> throw exception;
            case Error error -> throw error;
            default -> throw new AssertionError(failure);
        }
    }
}
