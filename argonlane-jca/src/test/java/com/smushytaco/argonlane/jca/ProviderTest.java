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
import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import javax.crypto.KDF;
import javax.crypto.SecretKeyFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises the KDF and SecretKeyFactory contracts on development and release JVMs. */
@NullMarked
class ProviderTest {
    /**
     * Runs the release-only authentication check against staged binaries.
     * @param args staged provider and core JAR paths
     * @throws Exception if runtime, provenance or service verification fails
     */
    static void main(String[] args) throws Exception {
        assertEquals(25, Runtime.version().feature());
        assertEquals("Oracle Corporation", System.getProperty("java.vendor"));
        assertTrue(System.getProperty("java.runtime.name").startsWith("Java(TM) SE"),
                "The signed provider smoke test requires Oracle JDK 25");
        var provider = ArgonLaneProvider.class.getProtectionDomain().getCodeSource();
        var core = Argon2.class.getProtectionDomain().getCodeSource();
        assertTrue(Files.isSameFile(Path.of(args[0]), Path.of(provider.getLocation().toURI())));
        assertTrue(Files.isSameFile(Path.of(args[1]), Path.of(core.getLocation().toURI())));
        assertNotNull(provider.getCodeSigners(), "Expected the signed release provider");
        new ProviderTest().bothServices();
    }

    @Test
    void bothServices() throws Exception {
        var provider = new ArgonLaneProvider();
        for (var a : Algorithm.values()) {
            var p = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).algorithm(a).build();
            char[] pwd = "hi".toCharArray();
            var salt = new byte[16];
            try (var spec = Argon2KeySpec.of(pwd, salt, p, 32)) {
                var kdf = KDF.getInstance(a.phcName(), provider);
                var expected = Argon2.of(p).deriveKey(pwd, salt, 32);
                assertArrayEquals(expected, kdf.deriveData(spec));
                assertArrayEquals(expected, kdf.deriveKey("AES", spec).getEncoded());
                var factory = SecretKeyFactory.getInstance(a.phcName(), provider);
                var key = factory.generateSecret(spec);
                var registered = provider.getService("KDF", a.phcName()).getAlgorithm();
                assertEquals(registered, provider.getService("SecretKeyFactory", a.phcName()).getAlgorithm());
                assertEquals(registered, key.getAlgorithm());
                assertEquals(a.phcName(), registered.toLowerCase(Locale.ROOT));
                assertArrayEquals(expected, key.getEncoded());
            }
        }
    }

    @Test
    @SuppressWarnings("resource")
    void flexibleLengthsAndExplicitProfiles() {
        var builder = Argon2KeySpec.builder().salt(new byte[16]);
        try (var defaults = builder.build(new byte[] {1}); var shortKey = builder.length(16).build(new byte[] {1})) {
            assertEquals(32, defaults.length());
            assertEquals(16, shortKey.length());
            assertTrue(shortKey.parameters().outputLength().isEmpty());
        }
        var fixed = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).outputLength(24).build();
        builder.parameters(fixed);
        var password = new byte[] {1};
        assertThrows(IllegalArgumentException.class, () -> builder.build(password));
        try (var inferred = Argon2KeySpec.builder().salt(new byte[16])
                .parameters(fixed).build(new char[] {'a'})) {
            assertEquals(24, inferred.length());
            assertEquals(fixed, inferred.parameters());
        }
    }

    @Test
    void destroyIsIdempotentAndErrorsUseProviderContracts() throws Exception {
        var provider = new ArgonLaneProvider();
        var kdf = KDF.getInstance("Argon2id", provider);
        var factory = SecretKeyFactory.getInstance("Argon2id", provider);
        var p = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();
        try (var spec = Argon2KeySpec.of(new char[] {'a'}, new byte[16], p, 16);
                var bad = Argon2KeySpec.of(new byte[] {1}, new byte[16], p, 17)) {
            assertFalse(spec.isDestroyed());
            assertEquals(16, kdf.deriveKey("AES", spec).getEncoded().length);
            assertThrows(InvalidAlgorithmParameterException.class,
                    () -> kdf.deriveKey("AES", bad));
            spec.destroy();
            spec.destroy();
            assertTrue(spec.isClosed());
            assertTrue(spec.isDestroyed());
            assertThrows(InvalidAlgorithmParameterException.class,
                    () -> kdf.deriveData(spec));
            assertThrows(InvalidKeySpecException.class,
                    () -> factory.generateSecret(spec));
        }
    }

    @Test
    void providerRetainsTypedExecutionFailures() throws Exception {
        var provider = new ArgonLaneProvider();
        var kdf = KDF.getInstance("Argon2id", provider);
        var factory = SecretKeyFactory.getInstance("Argon2id", provider);
        try (var rt = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build();
                var spec = Argon2KeySpec.builder().runtime(rt)
                        .salt(new byte[16]).build(new byte[] {1})) {
            var first = assertThrows(ProviderException.class, () -> kdf.deriveData(spec));
            var second = assertThrows(ProviderException.class, () -> factory.generateSecret(spec));
            assertInstanceOf(ResourceLimitException.class, first.getCause());
            assertInstanceOf(ResourceLimitException.class, second.getCause());
        }
    }

    @Test
    void labelsAndResetLengthRespectTheKdfContract() throws Exception {
        var kdf = KDF.getInstance("Argon2id", new ArgonLaneProvider());
        var p = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).outputLength(16).build();
        try (var spec = Argon2KeySpec.builder().parameters(p)
                .salt(new byte[16]).length(24).defaultLength().build(new byte[] {1})) {
            assertEquals(16, spec.length());
            assertThrows(NoSuchAlgorithmException.class, () -> kdf.deriveKey(" ", spec));
            assertThrows(InvalidAlgorithmParameterException.class,
                    () -> kdf.deriveKey("ChaCha20", spec));
            assertEquals(16, kdf.deriveKey("AES", spec).getEncoded().length);
        }
    }

    @Test
    void reusableBuilderNeverRetainsThePasswordAndEachSpecOwnsACopy() throws Exception {
        var p = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();
        var salt = new byte[16];
        var builder = Argon2KeySpec.builder().parameters(p).salt(salt);
        var chars = "first".toCharArray();
        var bytes = new byte[] {1, 2, 3};
        var kdf = KDF.getInstance("Argon2id", new ArgonLaneProvider());
        var engine = Argon2.of(p);
        var first = engine.deriveKey(chars, salt, 32);
        var second = engine.deriveKey(bytes, salt, 32);
        try (var one = builder.build(chars); var two = builder.build(bytes)) {
            Arrays.fill(chars, 'x');
            Arrays.fill(bytes, (byte) 0);
            assertArrayEquals(first, kdf.deriveData(one));
            one.destroy();
            assertArrayEquals(second, kdf.deriveData(two));
        }
        assertEquals(0, Arrays.stream(Argon2KeySpec.Builder.class.getDeclaredMethods())
                .filter(m -> m.getName().equals("build") && m.getParameterCount() == 0).count());
    }

    @Test
    @SuppressWarnings("resource")
    void missingSaltAndSecretResetAreExplicit() throws Exception {
        var bytes = new byte[] {7};
        var chars = "sample".toCharArray();
        var builder = Argon2KeySpec.builder().parameters(Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build());
        assertThrows(IllegalStateException.class, () -> builder.build(chars));
        assertThrows(IllegalStateException.class, () -> builder.build(bytes));
        var kdf = KDF.getInstance("Argon2id", new ArgonLaneProvider());
        var salt = new byte[16];
        try (var secret = Secret.copyOf(bytes);
                var before = builder.salt(salt).secret(secret).build(chars);
                var after = builder.withoutSecret().build(chars)) {
            assertFalse(secret.isClosed());
            var engine = Argon2.of(after.parameters());
            assertArrayEquals(engine.deriveKey(chars, salt, 32), kdf.deriveData(after));
            assertArrayEquals(engine.withSecret(secret).deriveKey(chars, salt, 32), kdf.deriveData(before));
        }
    }
}
