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

package com.smushytaco.argonlane.migration;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;

/** Builds migration engines without retaining a shared runtime across test cases. */
@NullMarked
final class MigrationFixture {
    private MigrationFixture() {}

    /** @return a fresh source engine bound to the current shared runtime */
    static Argon2 newEngine() {
        return Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(2).parallelism(2).build();
    }
}
