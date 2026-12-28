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

import com.smushytaco.argonlane.Argon2Runtime;

import java.util.Objects;

/**
 * Host, native bridge and worker information for a configured {@link Argon2Runtime}.
 * Use {@link Argon2Runtime#diagnostics()} to check native availability and page locking
 * before creating a runtime.
 *
 * @param operatingSystem operating system reported by the JVM
 * @param architecture architecture reported by the JVM
 * @param rustCryptoVersion RustCrypto Argon2 version verified when loading the bridge
 * @param abiVersion native bridge ABI version
 * @param workerThreads total native worker count configured for this runtime
 * @see Argon2Runtime#runtimeInfo()
 */
public record RuntimeInfo(
        String operatingSystem,
        String architecture,
        String rustCryptoVersion,
        int abiVersion,
        int workerThreads) {
    /**
     * Checks the host identifiers, bridge versions and configured worker count.
     *
     * @throws NullPointerException if a string component is null
     * @throws IllegalArgumentException if a string is blank, the ABI version is nonpositive
     *         or the worker count is outside the range from 1 to {@link Argon2Runtime#MAX_WORKERS}
     */
    public RuntimeInfo {
        Objects.requireNonNull(operatingSystem);
        Objects.requireNonNull(architecture);
        Objects.requireNonNull(rustCryptoVersion);
        if (workerThreads < 1 || workerThreads > Argon2Runtime.MAX_WORKERS || abiVersion < 1
                || operatingSystem.isBlank() || architecture.isBlank() || rustCryptoVersion.isBlank())
            throw new IllegalArgumentException("Invalid runtime information");
    }
}
