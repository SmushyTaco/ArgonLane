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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.SensitiveMemoryStats;
import org.jspecify.annotations.NullMarked;

import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** Common page sizing, lock settings, counters and assertions for sensitive memory tests. */
@NullMarked
final class SensitiveFixture {
    private SensitiveFixture() {}

    static final Argon2Parameters PROFILE = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();

    static final long PAGE = Native.get().pageSize();

    static Argon2Runtime.Builder protectedRuntime() {
        return Argon2Runtime.builder().temporaryMemoryLock(MemoryLock.BEST_EFFORT)
                .pepperMemoryLock(MemoryLock.BEST_EFFORT).derivedKeyMemoryLock(MemoryLock.BEST_EFFORT);
    }

    static long attempts(SensitiveMemoryStats stats) {
        return stats.successfulLocks() + stats.failedLocks();
    }

    /**
     * Verifies that the budget rejects a secret request and closes any unexpected result.
     *
     * @param request operation expected to exceed a memory budget
     */
    @SuppressWarnings("EmptyTryBlock")
    static void assertSecretRejected(Supplier<Secret> request) {
        assertThrows(ResourceLimitException.class, () -> {
            try (var _ = request.get()) {
                // Close any unexpectedly returned secret before the assertion fails.
            }
        });
    }
}
