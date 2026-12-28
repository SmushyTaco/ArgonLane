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

package com.smushytaco.argonlane.internal;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.report.CalibrationLimit;
import com.smushytaco.argonlane.report.IterationCalibration;
import org.jspecify.annotations.Nullable;

import java.lang.invoke.MethodHandles;
import java.time.Duration;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.LongFunction;

/** Measures synthetic raw derivations without opening keys or drawing random salts. */
public final class IterationCalibrator {
    private static final Access.Engine ENGINE_ACCESS = Access.ENGINE.get(MethodHandles.lookup());

    private IterationCalibrator() {}

    /** Validate each candidate against the engine policy before measuring its runtime cost. */
    public static IterationCalibration calibrate(Argon2 engine, Duration target, long maximum) {
        var parameters = engine.parameters();
        long minimum = parameters.iterations();
        long ceiling = Math.min(maximum, engine.verificationPolicy().maxIterations());
        if (target.isNegative() || target.isZero() || maximum > Argon2Limits.MAX_ITERATIONS || ceiling < minimum)
            throw new IllegalArgumentException("Invalid calibration target or iteration range");
        byte[] input = new byte[16];
        byte[] salt = new byte[engine.saltLength()];
        return search(minimum, ceiling, target, count -> {
            var candidate = parameters.toBuilder().iterations(count).build();
            var probe = ENGINE_ACCESS.derive(engine, candidate, null);
            try {
                probe.validatePasswordHashing();
            } catch (PasswordPolicyException failure) {
                // A wider decimal iteration field can overflow an otherwise valid PHC record.
                if (count > minimum && failure.violation() == PasswordPolicyViolation.ENCODED_LENGTH) return null;
                throw failure;
            }
            int length = Math.toIntExact(Phc.effectiveOutputLength(candidate));
            byte[] out = new byte[length];
            try {
                if (count == minimum) probe.deriveKeyInto(input, salt, out);
                long[] samples = new long[3];
                for (int i = 0; i < samples.length; i++) {
                    long start = System.nanoTime();
                    probe.deriveKeyInto(input, salt, out);
                    samples[i] = System.nanoTime() - start;
                }
                Arrays.sort(samples);
                return Duration.ofNanos(samples[1]);
            } finally {
                PasswordBuffers.wipe(out);
            }
        });
    }

    /**
     * Bracket by doubling, then bisect. A null sample marks a PHC length refusal above
     * the floor. Only the nearest upper boundary determines the final stopping reason.
     */
    static IterationCalibration search(long minimum, long maximum, Duration target, LongFunction<@Nullable Duration> measure) {
        long low = minimum;
        Duration best = Objects.requireNonNull(measure.apply(low));
        var limit = CalibrationLimit.ITERATION_CEILING;
        if (best.compareTo(target) <= 0) {
            long high = maximum + 1;
            while (high - low > 1) {
                long next = high > maximum ? Math.min(low * 2, maximum) : low + (high - low) / 2;
                Duration elapsed = measure.apply(next);
                if (elapsed != null && elapsed.compareTo(target) <= 0) {
                    low = next;
                    best = elapsed;
                } else {
                    high = next;
                    limit = elapsed == null ? CalibrationLimit.ENCODED_LENGTH : CalibrationLimit.TARGET_DURATION;
                }
            }
        } else {
            limit = CalibrationLimit.MINIMUM_EXCEEDS_TARGET;
        }
        return new IterationCalibration(low, best, target, limit);
    }
}
