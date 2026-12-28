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

/** Specific error from the runtime or RustCrypto. */
public enum FailureReason {
    /** Invalid buffer. */
    INVALID_BUFFER,
    /** Ad too long. */
    AD_TOO_LONG,
    /** Algorithm invalid. */
    ALGORITHM_INVALID,
    /** Invalid base64. */
    INVALID_BASE64,
    /** Key id too long. */
    KEY_ID_TOO_LONG,
    /** Memory too little. */
    MEMORY_TOO_LITTLE,
    /** Memory too much. */
    MEMORY_TOO_MUCH,
    /** Output too short. */
    OUTPUT_TOO_SHORT,
    /** Output too long. */
    OUTPUT_TOO_LONG,
    /** Password too long. */
    PASSWORD_TOO_LONG,
    /** Salt too short. */
    SALT_TOO_SHORT,
    /** Salt too long. */
    SALT_TOO_LONG,
    /** Secret too long. */
    SECRET_TOO_LONG,
    /** Threads too few. */
    THREADS_TOO_FEW,
    /** Threads too many. */
    THREADS_TOO_MANY,
    /** Time too small. */
    TIME_TOO_SMALL,
    /** Version invalid. */
    VERSION_INVALID,
    /** Out of memory. */
    OUT_OF_MEMORY,
    /** Native access. */
    NATIVE_ACCESS,
    /** Target missing. */
    TARGET_MISSING,
    /** Digest mismatch. */
    DIGEST_MISMATCH,
    /** Abi mismatch. */
    ABI_MISMATCH,
    /** Loading failed. */
    LOADING_FAILED,
    /** Memory lock. */
    MEMORY_LOCK,
    /** Budget exceeded. */
    BUDGET_EXCEEDED,
    /** An immediate reservation would bypass queued operations. */
    RESERVATION_BLOCKED_BY_QUEUE,
    /** The runtime has no available public key selection slots. */
    KEY_SELECTION_CAPACITY_EXCEEDED,
    /** Queue full. */
    QUEUE_FULL,
    /** Timeout. */
    TIMEOUT,
    /** Interrupted. */
    INTERRUPTED,
    /** Native panic. */
    NATIVE_PANIC,
    /** Key provider. */
    KEY_PROVIDER,
    /** Worker failure. */
    WORKER_FAILURE,
    /** Native call. */
    NATIVE_CALL;

    /**
     * Checks the phases where this reason is meaningful. The bridge may also report
     * parameter errors during execution, independently of JVM validation.
     *
     * @param stage operation phase
     * @return whether this reason applies to that phase
     */
    public boolean appliesTo(FailureStage stage) {
        Objects.requireNonNull(stage);
        return switch (this) {
            case NATIVE_ACCESS, TARGET_MISSING, DIGEST_MISMATCH, ABI_MISMATCH, LOADING_FAILED ->
                    stage == FailureStage.LOAD;
            case BUDGET_EXCEEDED, RESERVATION_BLOCKED_BY_QUEUE, KEY_SELECTION_CAPACITY_EXCEEDED,
                    QUEUE_FULL, TIMEOUT, INTERRUPTED -> stage == FailureStage.ADMIT;
            case MEMORY_LOCK -> stage == FailureStage.ALLOCATE || stage == FailureStage.CLEANUP;
            case OUT_OF_MEMORY -> stage == FailureStage.ALLOCATE || stage == FailureStage.EXECUTE;
            case NATIVE_PANIC -> stage == FailureStage.EXECUTE || stage == FailureStage.CLEANUP;
            case KEY_PROVIDER, WORKER_FAILURE, NATIVE_CALL -> stage == FailureStage.EXECUTE;
            case INVALID_BUFFER, AD_TOO_LONG, ALGORITHM_INVALID, INVALID_BASE64, KEY_ID_TOO_LONG,
                    MEMORY_TOO_LITTLE, MEMORY_TOO_MUCH, OUTPUT_TOO_SHORT, OUTPUT_TOO_LONG,
                    PASSWORD_TOO_LONG, SALT_TOO_SHORT, SALT_TOO_LONG, SECRET_TOO_LONG,
                    THREADS_TOO_FEW, THREADS_TOO_MANY, TIME_TOO_SMALL, VERSION_INVALID ->
                    stage == FailureStage.VALIDATE || stage == FailureStage.EXECUTE;
        };
    }
}
