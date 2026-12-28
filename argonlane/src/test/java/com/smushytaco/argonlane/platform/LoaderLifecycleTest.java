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

import com.smushytaco.argonlane.Argon2;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exercises repeated class-loader replacement in a fresh JVM with class unloading enabled. */
@NullMarked
class LoaderLifecycleTest {
    @Test
    void cleanupDoesNotRootDiscardedApplications() throws Exception {
        var tests = Path.of(Probe.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var core = Argon2.class.getProtectionDomain().getCodeSource().getLocation();
        var resource = Objects.requireNonNull(Argon2.class.getResource("/META-INF/argonlane/digests"));
        var resources = resource.getProtocol().equals("file") ? resource.toURI().resolve("../../").toString()
                : core.toExternalForm();
        var java = Path.of(System.getProperty("java.home"), "bin", "java");
        var child = new ProcessBuilder(java.toString(), "-Xint", "-Xmx96m", "-XX:+UseSerialGC",
                "--enable-native-access=ALL-UNNAMED", "-cp", tests.toString(), Probe.class.getName(),
                core.toExternalForm(), resources).inheritIO().start();
        try {
            assertTrue(child.waitFor(60, TimeUnit.SECONDS), "Loader probe timed out");
            assertEquals(0, child.exitValue(), "Loader probe failed");
        } finally {
            if (child.isAlive()) child.destroyForcibly();
        }
    }

    /** Child entry point. Only JDK classes may live on the parent class path. */
    @SuppressWarnings("java:S6665")
    public static final class Probe {
        private Probe() {}

        private static WeakReference<ClassLoader> round(
                URL[] paths, boolean explicit, ReferenceQueue<ClassLoader> queue) throws Exception {
            try (var loader = new URLClassLoader(paths, ClassLoader.getPlatformClassLoader())) {
                var type = loader.loadClass("com.smushytaco.argonlane.Argon2");
                var builder = type.getMethod("builder").invoke(null);
                var size = loader.loadClass("com.smushytaco.argonlane.memory.MemorySize");
                builder.getClass().getMethod("memory", size).invoke(builder, size.getMethod("ofKiB", long.class).invoke(null, 64L));
                var engine = builder.getClass().getMethod("build").invoke(builder);
                type.getMethod("deriveKey", byte[].class, byte[].class, int.class)
                        .invoke(engine, new byte[] {1}, new byte[16], 32);
                var rt = type.getMethod("runtime").invoke(engine);
                var parameters = type.getMethod("parameters").invoke(engine);
                var workspace = rt.getClass().getMethod("allocateWorkspace", parameters.getClass())
                        .invoke(rt, parameters);
                if (explicit) ((AutoCloseable) workspace).close();
                if (explicit) loader.loadClass("com.smushytaco.argonlane.Argon2Runtime")
                        .getMethod("shutdownShared").invoke(null);
                return new WeakReference<>(loader, queue);
            }
        }

        /**
         * Exercises explicit shutdown and the fallback while checking reachability.
         *
         * @param args core classes and native resource URLs
         * @throws Exception on loading, derivation or interruption failures
         */
        @SuppressWarnings("DataFlowIssue")
        static void main(String[] args) throws Exception {
            var paths = new URL[] {URI.create(args[0]).toURL(), URI.create(args[1]).toURL()};
            var refs = new ArrayList<WeakReference<ClassLoader>>();
            var queue = new ReferenceQueue<ClassLoader>();
            for (int i = 0; i < 4; i++) refs.add(round(paths, i % 2 == 0, queue));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(25);
            while (System.nanoTime() < deadline) {
                System.gc();
                queue.remove(100);
                if (refs.stream().allMatch(ref -> ref.refersTo(null))) return;
            }
            throw new AssertionError("A disposed class loader is still reachable");
        }
    }
}
