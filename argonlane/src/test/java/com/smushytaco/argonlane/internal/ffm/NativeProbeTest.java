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

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.platform.MemoryLockResult;
import com.smushytaco.argonlane.platform.MemoryLockStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/** Exercises both probe stages without depending on the host's page lock quota. */
@NullMarked
class NativeProbeTest {
    @Test
    void deniedLockSkipsUnlockAndPreservesTheOsError() {
        var denied = new MemoryLockResult(MemoryLockStatus.PERMISSION_DENIED, 5);
        checkProbe(denied, MemoryLockResult.SUCCESS, denied, List.of(true));
    }

    @Test
    void failedUnlockOverridesSuccessfulLock() {
        var failure = new MemoryLockResult(MemoryLockStatus.FAILED, 22);
        checkProbe(MemoryLockResult.SUCCESS, failure, failure, List.of(true, false));
    }

    @Test
    void successfulProbeReleasesTheSameRegionExactlyOnce() {
        var success = MemoryLockResult.SUCCESS;
        checkProbe(success, success, success, List.of(true, false));
    }

    private static void checkProbe(MemoryLockResult lock, MemoryLockResult unlock,
                                   MemoryLockResult expected, List<Boolean> sequence) {
        var page = MemorySegment.ofArray(new byte[8]);
        var calls = new ArrayList<Boolean>();
        var result = NativeProbe.probeRegion((region, acquire) -> {
            assertSame(page, region);
            calls.add(acquire);
            return acquire ? lock : unlock;
        }, page);
        assertEquals(sequence, calls);
        assertEquals(expected, result);
    }
}
