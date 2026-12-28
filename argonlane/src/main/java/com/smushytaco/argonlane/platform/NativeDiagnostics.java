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

import java.util.Objects;
import java.util.Optional;

/**
 * Snapshot of native initialization and a small, temporary page-lock probe. No pool is created.
 * Version fields describe the expected bridge contract even if initialization failed.
 *
 * @param platform normalized OS and architecture
 * @param platformSupported whether the target is supported by the project
 * @param nativeAccessEnabled whether the core module has permission for restricted FFM calls
 * @param memoryLockSupported whether the loaded bridge exports the locking operation
 * @param memoryLockAvailable whether a small lock and unlock succeeded, false also when
 *                            the temporary page could not be allocated
 * @param failureReason load failure, or empty when the bridge is available
 * @param rustCryptoVersion expected RustCrypto version
 * @param abiVersion expected bridge ABI
 */
public record NativeDiagnostics(
        String platform,
        boolean platformSupported,
        boolean nativeAccessEnabled,
        boolean memoryLockSupported,
        boolean memoryLockAvailable,
        Optional<FailureReason> failureReason,
        String rustCryptoVersion,
        int abiVersion) {
    /** Validates the reported capabilities. */
    public NativeDiagnostics {
        Objects.requireNonNull(platform);
        Objects.requireNonNull(rustCryptoVersion);
        Objects.requireNonNull(failureReason);
        if (platform.isBlank() || rustCryptoVersion.isBlank()
                || failureReason.filter(reason -> !reason.appliesTo(FailureStage.LOAD)).isPresent()
                || abiVersion < 1 || (memoryLockAvailable && !memoryLockSupported)
                || (memoryLockSupported && failureReason.isPresent())
                || (failureReason.isEmpty() && (!platformSupported || !nativeAccessEnabled)))
            throw new IllegalArgumentException("Inconsistent bridge capabilities");
    }

    /**
     * Reports whether native loading and validation succeeded.
     *
     * @return true even if the optional page-lock probe failed
     */
    public boolean available() {
        return failureReason.isEmpty();
    }
}
