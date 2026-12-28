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

package com.smushytaco.argonlane.jca;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/** Both specification factories preserve the encoding and own their password copy. */
@NullMarked
class CharsetKeySpecTest {
    @Test
    void bothKeySpecFactoriesKeepTheirCharset() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var salt = new byte[16];
        var chars = new char[]{0xe9};
        var charset = StandardCharsets.ISO_8859_1;
        var expected = engine.deriveKey(new byte[]{(byte) 0xe9}, salt, 16);
        try (var first = Argon2KeySpec.of(chars, charset, salt, engine.parameters(), 16);
                var second = Argon2KeySpec.builder().parameters(engine.parameters()).length(16)
                        .salt(salt).build(chars, charset)) {
            chars[0] = 'x';
            assertArrayEquals(expected, first.derive());
            assertArrayEquals(expected, second.derive("AES").getEncoded());
        }
    }

    /** A reused builder snapshots the pepper selection and borrows both resources. */
    @Test
    void pepperedSpecsRetainTheirSettingsAfterBuilderReset() {
        var params = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).outputLength(16).build();
        var salt = new byte[16];
        var password = new byte[]{(byte) 0xe9};
        try (var runtime = Argon2Runtime.builder().build();
                var pepper = Secret.copyOf(new byte[]{1, 2, 3, 4})) {
            var builder = Argon2KeySpec.builder().runtime(runtime).parameters(params).salt(salt).secret(pepper);
            var plain = Argon2.builder().runtime(runtime).parameters(params).build();
            try (var text = builder.build(new char[]{0xe9}, StandardCharsets.ISO_8859_1);
                    var binary = builder.build(password);
                    var reset = builder.withoutSecret().build(password)) {
                var expected = plain.withSecret(pepper).deriveKey(password, salt, 16);
                assertArrayEquals(expected, text.derive());
                assertArrayEquals(expected, binary.derive("AES").getEncoded());
                assertArrayEquals(plain.deriveKey(password, salt, 16), reset.derive());
            }
            assertFalse(pepper.isClosed());
            assertFalse(runtime.isClosed());
        }
    }

    /** A pepper must not cause a fallback to the shared runtime's larger budget. */
    @Test
    void pepperedSpecHonorsTheSuppliedRuntimeBudget() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build();
                var pepper = Secret.copyOf(new byte[]{1});
                var spec = Argon2KeySpec.builder().runtime(runtime).secret(pepper)
                        .salt(new byte[16]).build(new byte[]{2})) {
            assertThrows(ResourceLimitException.class, spec::derive);
        }
    }

    @Test
    @SuppressWarnings("resource")
    void creatingAKeySpecRequiresAnEncoder() {
        var decoder = Charset.forName("ISO-2022-CN");
        var builder = Argon2KeySpec.builder().salt(new byte[16]);
        var chars = new char[]{'x'};
        assertThrows(IllegalArgumentException.class, () -> builder.build(chars, decoder));
    }
}
