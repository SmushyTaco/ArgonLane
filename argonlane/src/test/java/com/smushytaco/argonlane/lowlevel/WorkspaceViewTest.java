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

package com.smushytaco.argonlane.lowlevel;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.foreign.Arena;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** Checks exclusive workspace access, alias rejection and erasure at each ownership boundary. */
@NullMarked
@Timeout(30)
class WorkspaceViewTest {
    private static final byte[] SALT = new byte[16];
    private static final byte[] PASSWORD = {0, 1, -1};

    @Test
    void workspaceExclusionAndWipe() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(32)).build();
        try (var arena = Arena.ofConfined()) {
            var buffer = arena.allocate(65536, Argon2Blocks.BLOCK_ALIGNMENT).fill((byte) 4);
            var memory = Argon2Workspace.wrap(buffer);
            try (memory) {
                WorkspaceFixture.use(memory, _ -> assertThrows(IllegalStateException.class, memory::close));
                var dest = buffer.asSlice(0, 32);
                var output = new byte[32];
                assertThrows(IllegalArgumentException.class,
                        () -> engine.deriveKeyInto(PASSWORD, SALT, output, memory));
                var profile = engine.parameters();
                try (var view = memory.view(profile)) {
                    assertEquals(profile.workspaceSize(), view.size());
                    assertEquals(0, view.allocationSize().toBytes());
                    assertThrows(IllegalStateException.class, memory::clear);
                    assertThrows(IllegalStateException.class, memory::close);
                    assertThrows(IllegalStateException.class, () -> memory.view(profile));
                    assertThrows(IllegalArgumentException.class,
                            () -> engine.deriveKeyInto(PASSWORD, SALT, dest, view));
                    engine.deriveKeyInto(PASSWORD, SALT, output, view);
                    assertArrayEquals(engine.deriveKey(PASSWORD, SALT, 32), output);
                    assertArrayEquals(new byte[32768], buffer.asSlice(0, 32768).toArray(ValueLayout.JAVA_BYTE));
                    buffer.asSlice(0, 32768).fill((byte) 5);
                }
                var expected = new byte[65536];
                Arrays.fill(expected, 32768, 65536, (byte) 4);
                assertArrayEquals(expected, buffer.toArray(ValueLayout.JAVA_BYTE));
            }
            assertArrayEquals(new byte[65536], buffer.toArray(ValueLayout.JAVA_BYTE));
            assertTrue(memory.isClosed());
            assertThrows(IllegalStateException.class, memory::clear);
        }
        try (var space = Argon2Workspace.allocate(engine.parameters(), MemoryLock.BEST_EFFORT)) {
            engine.deriveKeyInto(PASSWORD, SALT, new byte[32], space);
        }
    }
}
