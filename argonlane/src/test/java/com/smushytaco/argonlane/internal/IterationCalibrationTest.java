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
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.report.CalibrationLimit;
import com.smushytaco.argonlane.report.IterationCalibration;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.LongFunction;

import static org.junit.jupiter.api.Assertions.*;

/** Checks search decisions independently of machine speed and exercises real runtime probes. */
@NullMarked
class IterationCalibrationTest {
    @Test
    void bracketsThenBisectsAndKeepsTheMeasuredResult() {
        var visits = new ArrayList<Long>();
        var result = IterationCalibrator.search(3, 20, Duration.ofMillis(10), count -> {
            visits.add(count);
            return Duration.ofMillis(count);
        });
        assertEquals(List.of(3L, 6L, 12L, 9L, 10L, 11L), visits);
        assertEquals(10, result.iterations());
        assertEquals(result.target(), result.median());
        assertTrue(result.meetsTarget());
        assertEquals(CalibrationLimit.TARGET_DURATION, result.limit());
    }

    @Test
    void respectsTheFloorAndUnsignedCeiling() {
        var result = IterationCalibrator.search(3, 6, Duration.ofMillis(2), Duration::ofMillis);
        assertEquals(3, result.iterations());
        assertFalse(result.meetsTarget());
        assertEquals(CalibrationLimit.MINIMUM_EXCEEDS_TARGET, result.limit());
        var maximum = Argon2Limits.MAX_ITERATIONS;
        var high = IterationCalibrator.search(1, maximum, Duration.ofNanos(maximum), Duration::ofNanos);
        assertEquals(maximum, high.iterations());
        assertEquals(CalibrationLimit.ITERATION_CEILING, high.limit());
    }

    @Test
    void probesUseTheConfiguredPoolWithoutSelectingOrOpeningKeys() {
        var keys = new PepperKeyring() {
            public KeyId currentKeyId() { throw new AssertionError(); }
            public Optional<Secret> open(KeyId id) { throw new AssertionError(); }
        };
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var policy = VerificationPolicy.builder().maxIterations(2).build();
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1)
                    .verificationPolicy(policy).keyring(keys).build();
            var target = Duration.ofDays(1);
            assertEquals(2, engine.calibrateIterations(target, 100).iterations());
            assertEquals(7, runtime.statistics().completedOperations());
            assertEquals(1, engine.calibrateIterations(target, 1).iterations());
            assertEquals(2, engine.calibrateIterations(target).iterations());
            assertEquals(1, engine.parameters().iterations());
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void invalidBoundsAreRejectedBeforeAnyWork() {
        var target = Duration.ofMillis(10);
        var negative = target.negated();
        try (var runtime = Argon2Runtime.builder().build()) {
            var engine = Argon2.builder().runtime(runtime).iterations(3).build();
            assertThrows(IllegalArgumentException.class, () -> engine.calibrateIterations(Duration.ZERO));
            assertThrows(IllegalArgumentException.class, () -> engine.calibrateIterations(negative));
            assertThrows(IllegalArgumentException.class, () -> engine.calibrateIterations(target, 2));
            assertThrows(IllegalArgumentException.class, () -> engine.calibrateIterations(target, 1L << 32));
            assertThrows(IllegalArgumentException.class, () -> new IterationCalibration(0, target, target, CalibrationLimit.TARGET_DURATION));
            assertThrows(IllegalArgumentException.class, () -> new IterationCalibration(1, negative, target, CalibrationLimit.TARGET_DURATION));
            assertEquals(0, runtime.statistics().completedOperations());
        }
    }

    @Test
    void encodedLengthBoundsTheSearchButNeverMasksAnInvalidStartingProfile() {
        var base = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(9).parallelism(1)
                .verificationPolicy(VerificationPolicy.builder().maxIterations(12).build()).build();
        int length = base.hashParsed(new char[]{'x'}).encodedLength();
        var policy = VerificationPolicy.builder().maxIterations(12).maxEncodedLength(length).build();
        var target = Duration.ofDays(1);
        var engine = base.toBuilder().verificationPolicy(policy).build();
        for (int start : new int[]{6, 9}) {
            var result = engine.toBuilder().iterations(start).build().calibrateIterations(target);
            assertEquals(9, result.iterations());
            assertEquals(CalibrationLimit.ENCODED_LENGTH, result.limit());
            assertTrue(result.meetsTarget());
        }
        var invalid = engine.toBuilder().iterations(10).build();
        var failure = assertThrows(PasswordPolicyException.class, () -> invalid.calibrateIterations(target));
        assertEquals(PasswordPolicyViolation.ENCODED_LENGTH, failure.violation());
    }

    @Test
    void nearerTimeBoundaryWinsAndMeasurementFailuresPropagate() {
        var target = Duration.ofMillis(7);
        var result = IterationCalibrator.search(6, 20, target, count -> count >= 10 ? null : Duration.ofMillis(count));
        assertEquals(7, result.iterations());
        assertEquals(CalibrationLimit.TARGET_DURATION, result.limit());
        var failure = new PasswordPolicyException(PasswordPolicyViolation.ENCODED_LENGTH);
        LongFunction<Duration> measure = count -> {
            if (count > 1) throw failure;
            return target;
        };
        assertSame(failure, assertThrows(PasswordPolicyException.class,
                () -> IterationCalibrator.search(1, 10, target, measure)));
        assertThrows(IllegalArgumentException.class,
                () -> new IterationCalibration(1, target, target, CalibrationLimit.MINIMUM_EXCEEDS_TARGET));
    }
}
