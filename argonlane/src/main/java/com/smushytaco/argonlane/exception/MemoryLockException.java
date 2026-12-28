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

package com.smushytaco.argonlane.exception;

import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.platform.MemoryLockResult;

import java.io.Serial;

/** Signals a memory lock failure. */
public final class MemoryLockException extends Argon2Exception {
    @Serial private static final long serialVersionUID = 1L;

    /** Classified OS outcome, independent of any input contents. */
    private final MemoryLockResult result;

    /** Creates a failure classified as {@link FailureReason#MEMORY_LOCK}. */
    public MemoryLockException() {
        this(FailureStage.ALLOCATE, MemoryLockResult.NOT_REQUESTED);
    }

    /**
     * Describes a rejected lock or a failed unlock or restoration.
     * @param stage allocation or cleanup
     * @param result failed operation, or no lock requested for caller-supplied storage
     * @throws IllegalArgumentException for an unrelated stage or a successful outcome
     */
    public MemoryLockException(FailureStage stage, MemoryLockResult result) {
        if (result.succeeded() || (stage == FailureStage.CLEANUP && result.equals(MemoryLockResult.NOT_REQUESTED)))
            throw new IllegalArgumentException("Expected a memory lock failure");
        super(stage, FailureReason.MEMORY_LOCK);
        this.result = result;
    }

    /**
     * Describes the operation that caused this failure.
     * @return details of the failed operation, including the native error when available
     */
    public MemoryLockResult result() {
        return result;
    }
}
