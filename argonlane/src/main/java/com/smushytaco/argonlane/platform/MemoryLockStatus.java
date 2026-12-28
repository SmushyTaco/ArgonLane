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

/** Outcome of an individual page lock, unlock or process lock limit request. */
public enum MemoryLockStatus {
    /** No operation was requested for this allocation or runtime. */
    NOT_REQUESTED,
    /** The requested operation succeeded. */
    SUCCESS,
    /** The requested operation is unavailable on this system. */
    UNSUPPORTED,
    /** A working-set or locked-memory limit prevented the request. */
    QUOTA_EXCEEDED,
    /** The process lacks the required permission. */
    PERMISSION_DENIED,
    /** The OS reported memory or resource exhaustion, possibly a locked-memory limit on Unix. */
    INSUFFICIENT_MEMORY,
    /** Another component changed the process limits during an active reservation. */
    EXTERNAL_CHANGE,
    /** An unclassified error occurred. */
    FAILED
}
