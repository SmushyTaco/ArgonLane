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

package com.smushytaco.argonlane.config;

import com.smushytaco.argonlane.Argon2Runtime;

/** Controls how the runtime assigns its native workers. The encoded lane count is independent. */
public enum WorkerScheduling {
    /** Share all workers across admitted operations. This is the default for bursty workloads. */
    SHARED,
    /**
     * Assign each admitted operation one exclusive group of native workers. The runtime
     * divides {@code workerThreads} evenly among {@code maxConcurrentOperations} slots
     * at build time. Each group must have at least one worker.
     *
     * <p>All groups share one workspace memory budget. A free group can stay idle when
     * the next workspace does not fit. For example, four workers and two slots give
     * two groups of two. If the budget fits only one workspace, the operation still
     * uses at most two workers. It cannot borrow the idle group's workers.
     *
     * <p>Isolation can reduce tail latency under sustained load. Compare with
     * {@link #SHARED} when requests often run alone. Size the budget using the
     * workspace charges of the operations you expect to run together.
     *
     * @see Argon2Runtime#workspaceCharge(Argon2Parameters)
     */
    ISOLATED
}
