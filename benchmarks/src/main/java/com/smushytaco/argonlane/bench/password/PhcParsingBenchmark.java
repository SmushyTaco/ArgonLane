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

package com.smushytaco.argonlane.bench.password;

import com.smushytaco.argonlane.password.PasswordHash;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/**
 * Measures PHC parsing and encoding independently of the native runtime and password verification.
 * Synthetic records vary only in the version field and optional public metadata.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class PhcParsingBenchmark {
    /** Selects an omitted version or the explicit decimal Argon2 revision. */
    @Param({"omitted", "16", "19"})
    public String revision = "19";

    /** Selects which optional fields occur in the encoded record. */
    @Param({"none", "keyid", "data", "both", "maximum"})
    public String metadata = "none";

    private String encoded = fixture();
    private PasswordHash passwordHash = parse();

    /** Creates a per-thread benchmark. */
    public PhcParsingBenchmark() {}

    /** Builds the synthetic record outside the measured operation. */
    private String fixture() {
        String version = revision.equals("omitted") ? "" : "v=" + revision + "$";
        String fields = switch (metadata) {
            case "none" -> "";
            case "keyid" -> ",keyid=AQ";
            case "data" -> ",data=AwIB";
            case "both" -> ",keyid=AQ,data=AwIB";
            case "maximum" -> ",keyid=" + "A".repeat(11) + ",data=" + "A".repeat(43);
            default -> throw new IllegalArgumentException("Unknown metadata fixture");
        };
        return "$argon2id$" + version + "m=64,t=1,p=1" + fields + "$" + "A".repeat(22) + "$" + "A".repeat(43);
    }

    /** Checks both directions before measuring the selected fixture. */
    @Setup
    public void setup() {
        encoded = fixture();
        passwordHash = parse();
        if (!encoded.equals(encode()) || !encoded.equals(roundTrip()) || encoded.length() != passwordHash.encodedLength()
                || passwordHash.saltLength() != 16 || passwordHash.tagLength() != 32)
            throw new AssertionError("Invalid PHC benchmark fixture");
    }

    /**
     * Parses a complete record, including validation and Base64 decoding.
     * @return a freshly parsed record
     */
    @Benchmark
    public PasswordHash parse() {
        return PasswordHash.parse(encoded);
    }

    /**
     * Encodes a parsed record with the selected revision and metadata.
     * @return the canonical PHC string
     */
    @Benchmark
    public String encode() {
        return passwordHash.encode();
    }

    /**
     * Parses and formats the supplied text in a single operation.
     * @return the canonical PHC string produced from a fresh record
     */
    @Benchmark
    public String roundTrip() {
        return PasswordHash.parse(encoded).encode();
    }
}
