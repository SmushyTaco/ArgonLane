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

package com.smushytaco.argonlane.bench.engine;

import com.smushytaco.argonlane.internal.ffm.Native;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Compares heap use for file verification independently of native library loading. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 2, time = 1)
@Measurement(iterations = 4, time = 1)
public class LibraryDigestBenchmark {
    /** Synthetic library size, including an example ending in a partial buffer. */
    @Param({"561128", "2097152"})
    public int bytes;

    private @Nullable Path file;

    /** Creates an uninitialized trial. */
    public LibraryDigestBenchmark() {}

    /**
     * Prepares a synthetic file and compares the resulting checksums before measurement.
     * @throws IOException on a file error
     * @throws NoSuchAlgorithmException if SHA-256 is unavailable
     */
    @Setup
    @SuppressWarnings({"java:S5443", "java:S1181"})
    public void setup() throws IOException, NoSuchAlgorithmException {
        var path = Files.createTempFile("argonlane-bench-", ".bin");
        file = path;
        try {
            Files.write(path, new byte[bytes]);
            if (!stream().equals(array())) throw new AssertionError("Digest mismatch");
        } catch (IOException | NoSuchAlgorithmException | RuntimeException | Error failure) {
            Files.deleteIfExists(path);
            throw failure;
        }
    }

    /**
     * Measures reading the whole file into the Java heap.
     * @return lowercase SHA-256 digest
     * @throws IOException on a file error
     * @throws NoSuchAlgorithmException if SHA-256 is unavailable
     */
    @Benchmark
    public String array() throws IOException, NoSuchAlgorithmException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(Files.readAllBytes(requireNonNull(file))));
    }

    /**
     * Measures the production streaming verifier.
     * @return lowercase SHA-256 digest
     * @throws IOException on a file error
     * @throws NoSuchAlgorithmException if SHA-256 is unavailable
     */
    @Benchmark
    public String stream() throws IOException, NoSuchAlgorithmException {
        return Native.libraryDigest(requireNonNull(file));
    }

    /**
     * Removes the synthetic fixture.
     * @throws IOException if cleanup fails
     */
    @TearDown
    public void close() throws IOException {
        if (file != null) Files.deleteIfExists(file);
    }
}
