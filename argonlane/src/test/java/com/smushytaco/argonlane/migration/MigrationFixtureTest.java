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

import com.smushytaco.argonlane.Argon2Runtime;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Reproduces a runtime shutdown between two otherwise independent migration scenarios. */
@NullMarked
@Isolated
class MigrationFixtureTest {
    @Test
    void newFixtureCanReadRecordsAfterSharedRuntimeShutdown() {
        var sourceEngine = MigrationFixture.newEngine();
        var input = new byte[] {7};
        var stored = sourceEngine.hashParsed(input);
        Argon2Runtime.shutdownShared();
        var replacement = MigrationFixture.newEngine();
        assertNotSame(sourceEngine.runtime(), replacement.runtime());
        assertTrue(replacement.verify(input, stored));
    }
}
