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

package com.smushytaco.argonlane.bench.support;

import com.smushytaco.argonlane.password.Verification;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;

/** Checks synthetic verification outcomes on every invocation, including timed iterations. */
@NullMarked
public final class BenchmarkChecks {
    private BenchmarkChecks() {}

    /**
     * Checks a known matching fixture.
     * @param matched actual verification result
     * @return true for a successful comparison
     * @throws AssertionError if the fixture did not match
     */
    public static boolean verified(boolean matched) {
        if (!matched) throw new AssertionError("Synthetic verification failed");
        return true;
    }

    /**
     * Checks the precise outcome so early rejection cannot count as a completed mismatch.
     * @param result actual verification result
     * @param expected status required by the synthetic fixture
     * @return the verified result
     * @throws AssertionError if the status differs
     */
    public static Verification expect(Verification result, VerificationStatus expected) {
        if (result.status() != expected)
            throw new AssertionError("Expected " + expected + ", got " + result.status());
        return result;
    }
}
