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

package com.smushytaco.argonlane.verification;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Checks native release paths independently of the host operating system. */
@NullMarked
class ReleaseJarsTest {
    private static final String ENTRY = "windows-x64/argonlane.dll";

    /** An ELF machine identifier alone cannot distinguish the two Linux targets. */
    @ParameterizedTest
    @ValueSource(strings = {"x64", "arm64"})
    void releaseRejectsInterchangedLinuxArtifacts(String cpu) {
        boolean arm = cpu.equals("arm64");
        var elf = ByteBuffer.allocate(1024).order(ByteOrder.LITTLE_ENDIAN);
        elf.putInt(0x464c457f).put((byte) 2).put((byte) 1).putShort(18, (short) (arm ? 183 : 62));
        String glibc = "linux-" + cpu + "/libargonlane.so";
        String musl = "linux-musl-" + cpu + "/libargonlane.so";
        elf.position(128).put("libc.so.6\0".getBytes(StandardCharsets.US_ASCII));
        assertTrue(ReleaseJars.matchesTarget(glibc, elf.array()));
        assertFalse(ReleaseJars.matchesTarget(musl, elf.array()));
        String soname = "libc.musl-" + (arm ? "aarch64" : "x86_64") + ".so.1\0";
        elf.position(128).put(soname.getBytes(StandardCharsets.US_ASCII));
        assertFalse(ReleaseJars.matchesTarget(glibc, elf.array()));
        assertTrue(ReleaseJars.matchesTarget(musl, elf.array()));
    }

    /** Covers CI checkouts, Cargo homes and temporary build directories. */
    @ParameterizedTest
    @ValueSource(strings = {
        "C:\\Users\\example\\.cargo\\registry\\src\\lib.rs", "D:/a/ArgonLane/argonlane-native/src/lib.rs",
        "/home/runner/work/example", "/Users/runner/work/example", "/usr/home/example/.cargo",
        "/root/.cargo/registry", "/github/workspace/src/lib.rs", "/private/var/folders/example",
        "/tmp/cargo-target/remapped/release/deps/example"
    })
    void rejectsOriginalPathsWithoutPrintingThem(String path) {
        for (var charset : List.of(StandardCharsets.UTF_8, StandardCharsets.UTF_16LE)) {
            byte[] bytes = ("\0" + path + "\0").getBytes(charset);
            var error = assertThrows(IllegalStateException.class, () -> ReleaseJars.checkBuildPaths(ENTRY, bytes));
            assertEquals("Unmapped build path in " + ENTRY, error.getMessage());
        }
    }

    /** Virtual and relative paths are useful diagnostics and may remain in the image. */
    @Test
    void permitsPortablePaths() {
        var paths = "/__argonlane/cargo/registry/src/example\0/__argonlane/source/argonlane-native/src/lib.rs"
                + "\0/__argonlane/target/release\0/__argonlane/user/.rustup\0/rustc/abc/library/std\0src/lib.rs";
        ReleaseJars.checkBuildPaths(ENTRY, paths.getBytes(StandardCharsets.UTF_8));
    }
}
