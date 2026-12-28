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

package com.smushytaco.argonlane.platform;

import java.io.Serial;
import java.io.Serializable;
import java.util.Objects;

/**
 * Snapshot of one memory-locking operation. No addresses or memory contents are recorded.
 *
 * @param status portable outcome
 * @param osError Win32 error or Unix errno, zero when no native error was reported
 */
public record MemoryLockResult(MemoryLockStatus status, int osError) implements Serializable {
    @Serial private static final long serialVersionUID = 1L;

    /** No call was needed or requested. */
    public static final MemoryLockResult NOT_REQUESTED = new MemoryLockResult(MemoryLockStatus.NOT_REQUESTED, 0);
    /** Successful operation. */
    public static final MemoryLockResult SUCCESS = new MemoryLockResult(MemoryLockStatus.SUCCESS, 0);

    /** Rejects negative codes and errors attached to successful or skipped operations. */
    public MemoryLockResult {
        Objects.requireNonNull(status);
        if (osError < 0 || (osError != 0 && (status == MemoryLockStatus.SUCCESS
                || status == MemoryLockStatus.NOT_REQUESTED || status == MemoryLockStatus.EXTERNAL_CHANGE)))
            throw new IllegalArgumentException("Inconsistent memory lock result");
    }

    /**
     * Checks whether the OS request completed successfully.
     * @return true only for a completed, successful operation
     */
    public boolean succeeded() {
        return status == MemoryLockStatus.SUCCESS;
    }
}
