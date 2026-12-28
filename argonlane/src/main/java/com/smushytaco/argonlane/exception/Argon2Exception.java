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

import java.io.Serial;

/** Failure with a stable classification and no secret-bearing input in the message. */
public sealed class Argon2Exception extends RuntimeException
        permits AdmissionTimeoutException, MemoryAllocationException, MemoryLockException,
                NativeAccessException, NativeExecutionException, NativeLibraryException,
                PepperProviderException, ResourceLimitException {
    @Serial private static final long serialVersionUID = 1L;

    /** Execution phase for the serialized diagnostic. */
    private final FailureStage stage;

    /** Cause for the serialized diagnostic. */
    private final FailureReason reason;

    /**
     * Constructs an operational failure.
     *
     * @param stage phase in which execution failed
     * @param reason specific cause of failure
     * @throws IllegalArgumentException if the reason cannot occur in the specified phase
     */
    public Argon2Exception(FailureStage stage, FailureReason reason) {
        if (!reason.appliesTo(stage)) throw new IllegalArgumentException("Inconsistent failure stage");
        super(stage + " / " + reason);
        this.stage = stage;
        this.reason = reason;
    }

    /**
     * Returns the failed operation phase.
     *
     * @return the failed operation phase
     */
    public FailureStage stage() {
        return stage;
    }

    /**
     * Returns the specific failure.
     *
     * @return the specific failure
     */
    public FailureReason reason() {
        return reason;
    }
}
