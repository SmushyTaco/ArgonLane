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

/** Signals a native library failure. */
public sealed class NativeLibraryException extends Argon2Exception
        permits NativeLibraryIntegrityException, NativeLibraryVersionException {
    @Serial private static final long serialVersionUID = 1L;

    /**
     * Identifies the failed condition.
     *
     * @param reason specific cause of failure
     */
    public NativeLibraryException(FailureReason reason) {
        if (reason == FailureReason.NATIVE_ACCESS)
            throw new IllegalArgumentException("Use NativeAccessException for access failures");
        super(FailureStage.LOAD, reason);
    }
}
