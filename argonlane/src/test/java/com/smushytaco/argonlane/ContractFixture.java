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

import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PepperKeyring;
import org.jspecify.annotations.NullMarked;

import java.util.Optional;

/** Small engine profiles and keyrings shared by public API contract tests. */
@NullMarked
public final class ContractFixture {
    private ContractFixture() {}

    /** @return a fresh builder with the small contract-test profile */
    public static Argon2.Builder engine() {
        return Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(2).parallelism(1);
    }

    /** Controllable keyring for testing selection and rotation. */
    @SuppressWarnings("java:S6665")
    public static final class Keys implements PepperKeyring {
        /** Active test key identifier. */
        public int index = 1;
        /** Simulates a failed write-key lookup. */
        public boolean unavailable;

        @Override
        public KeyId currentKeyId() {
            if (unavailable) throw new IllegalStateException("Write key unavailable");
            return KeyId.of(new byte[] {(byte) index});
        }

        @Override
        public Optional<Secret> open(KeyId id) {
            return Optional.of(Secret.copyOf(id.bytes()));
        }
    }
}
