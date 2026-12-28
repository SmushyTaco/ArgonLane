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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;

/** Small, repeatable workload shared by cache limit and expiry tests. */
@NullMarked
final class WorkspaceCacheFixture {
    private WorkspaceCacheFixture() {}

    /**
     * Builds a single-lane engine small enough for the cache tests.
     *
     * @param runtime runtime owned by the test
     * @return engine using the supplied runtime
     */
    static Argon2 engine(Argon2Runtime runtime) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(768)).parallelism(1).iterations(1).build();
    }

    /**
     * Exercises one workspace checkout and return.
     *
     * @param engine engine whose workspace cache is under test
     */
    static void derive(Argon2 engine) {
        engine.deriveKey(new byte[]{1}, new byte[16], 32);
    }
}
