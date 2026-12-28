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

package com.smushytaco.argonlane.memory;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.*;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.OptionalLong;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

/** Checks size conversions and the boundary between algorithm costs and runtime accounting. */
@NullMarked
class MemorySizeTest {
    /** Finite limits reject zero without overwriting a previously selected sentinel. */
    @Test
    void budgetValidationPreservesTheSettingNameAndPreviousValue() {
        var builder = Argon2Runtime.builder()
                .workspaceMemoryBudget(MemorySize.AUTOMATIC).maxCachedMemory(MemorySize.UNLIMITED)
                .sensitiveMemoryBudget(MemorySize.UNLIMITED).temporaryMemoryBudget(MemorySize.UNLIMITED)
                .pepperMemoryBudget(MemorySize.UNLIMITED).derivedKeyMemoryBudget(MemorySize.UNLIMITED)
                .memoryLockAllowance(MemorySize.AUTOMATIC);
        rejectsZero("workspaceMemoryBudget", builder::workspaceMemoryBudget);
        rejectsZero("maxCachedMemory", builder::maxCachedMemory);
        rejectsZero("sensitiveMemoryBudget", builder::sensitiveMemoryBudget);
        rejectsZero("temporaryMemoryBudget", builder::temporaryMemoryBudget);
        rejectsZero("pepperMemoryBudget", builder::pepperMemoryBudget);
        rejectsZero("derivedKeyMemoryBudget", builder::derivedKeyMemoryBudget);
        rejectsZero("memoryLockAllowance", builder::memoryLockAllowance);
        try (var runtime = builder.build()) {
            assertSame(MemorySize.AUTOMATIC, runtime.workspaceMemoryBudgetSetting());
            assertSame(MemorySize.UNLIMITED, runtime.maxCachedMemorySetting());
            assertSame(MemorySize.UNLIMITED, runtime.sensitiveMemoryBudget());
            assertSame(MemorySize.UNLIMITED, runtime.temporaryMemoryBudget());
            assertSame(MemorySize.UNLIMITED, runtime.pepperMemoryBudget());
            assertSame(MemorySize.UNLIMITED, runtime.derivedKeyMemoryBudget());
            assertSame(MemorySize.AUTOMATIC, runtime.memoryLockAllowance());
        }
    }

    /** Checks the diagnostic from a finite zero applied to one setting. */
    private static void rejectsZero(String setting, Consumer<MemorySize> setter) {
        var failure = assertThrows(IllegalArgumentException.class, () -> setter.accept(MemorySize.ZERO));
        assertEquals(setting + " must be positive", failure.getMessage());
    }

    /** In-place operations commit only after all arithmetic checks pass. */
    @Test
    void arithmeticSharesFailureModesAndRetainsTheOriginalOnFailure() {
        var size = MemorySize.ofBytes(7);
        var acc = size.toMutable();
        assertSame(size, size.plus(MemorySize.ZERO));
        assertSame(size, size.minus(MemorySize.ZERO));
        assertSame(size, size.multipliedBy(1));
        assertSame(size, size.dividedBy(1));
        assertThrows(ArithmeticException.class, () -> size.plus(MemorySize.MAX));
        assertThrows(ArithmeticException.class, () -> acc.add(MemorySize.MAX));
        assertThrows(ArithmeticException.class, () -> size.minus(MemorySize.MAX));
        assertThrows(ArithmeticException.class, () -> acc.subtract(MemorySize.MAX));
        assertThrows(IllegalArgumentException.class, () -> size.multipliedBy(-1));
        assertThrows(IllegalArgumentException.class, () -> acc.multiply(-1));
        assertThrows(ArithmeticException.class, () -> size.multipliedBy(Long.MAX_VALUE));
        assertThrows(ArithmeticException.class, () -> acc.multiply(Long.MAX_VALUE));
        assertThrows(ArithmeticException.class, () -> size.dividedBy(0));
        assertThrows(ArithmeticException.class, () -> acc.divide(0));
        assertThrows(IllegalArgumentException.class, () -> acc.setBytes(-1));
        assertEquals(size, acc.toImmutable());
        assertEquals(size.dividedBy(2), acc.divide(2).toImmutable());
        assertEquals(3L, acc.toBytes());
    }

    @Test
    void specialTokensAreStandaloneAndRestrictedToTheirSettingTypes() {
        assertTrue(MemoryBudgetSetting.class.isSealed());
        assertTrue(MemoryLockAllowance.class.isSealed());
        assertSame(MemorySize.AUTOMATIC, MemoryBudgetSetting.parse("  AutoMATIC "));
        assertSame(MemorySize.AUTOMATIC, MemoryLockAllowance.parse(MemorySize.AUTOMATIC.toString()));
        assertSame(MemorySize.UNLIMITED, MemoryBudgetSetting.parse("Unlimited"));
        assertEquals(MemorySize.MAX, MemoryBudgetSetting.parse(MemorySize.MAX.toString()));
        assertEquals(MemorySize.ofKiB(64), MemoryLockAllowance.parse("16 KiB * 4"));
        assertThrows(IllegalArgumentException.class, () -> MemoryBudget.parse("automatic"));
        assertThrows(IllegalArgumentException.class, () -> MemorySize.parse("automatic"));
        assertThrows(IllegalArgumentException.class, () -> MemoryLockAllowance.parse("unlimited"));
        for (String bad : new String[]{"automatic + 4 KiB", "(automatic)", " ".repeat(1024) + "automatic"}) {
            assertThrows(IllegalArgumentException.class, () -> MemoryBudgetSetting.parse(bad));
            assertThrows(IllegalArgumentException.class, () -> MemoryLockAllowance.parse(bad));
        }
    }

    @Test
    void unlimitedIsABudgetOnlyAndNeverParticipatesInSizeArithmetic() {
        assertTrue(MemoryBudget.class.isSealed());
        assertFalse(MemorySize.MAX.isUnlimited());
        assertSame(MemorySize.UNLIMITED, MemoryBudget.parse("  UnLiMiTeD  "));
        assertSame(MemorySize.UNLIMITED, MemoryBudget.parse(MemorySize.UNLIMITED.toString()));
        assertTrue(MemorySize.UNLIMITED.isUnlimited());
        assertEquals(MemorySize.MAX, MemoryBudget.parse(MemorySize.MAX.toString()));
        assertEquals(MemorySize.ZERO, MemoryBudget.parse("0 B"));
        assertEquals(MemorySize.ofKiB(512), MemoryBudget.parse("(1 MiB + 1 MiB) / 4"));
        assertThrows(IllegalArgumentException.class, () -> MemorySize.parse("unlimited"));
        for (String invalid : new String[]{"", "unlimited + 1B", "2 * unlimited", "unlimitedB",
                " (unlimited) ", " ".repeat(1024) + "unlimited"}) {
            assertThrows(IllegalArgumentException.class, () -> MemoryBudget.parse(invalid));
        }
    }

    @Test
    void sizesRoundTripAcrossBothUnitSystems() {
        for (var unit : MemoryUnit.values()) {
            String symbol = unit.symbol();
            int power = "BKMGTPE".indexOf(symbol.charAt(0));
            assertTrue(power >= 0);
            long scale = 1;
            for (int i = 0; i < power; i++) scale *= symbol.contains("i") ? 1024 : 1000;
            assertEquals(scale, unit.bytes());
            assertSame(unit, MemoryUnit.fromSymbol(symbol));
            var size = MemorySize.parse("  3 " + symbol + " ");
            assertEquals(3 * scale, size.toBytes());
            assertEquals(size, MemorySize.of(3, unit));
            assertEquals(size, MemorySize.parse("3" + symbol));
            assertEquals(size, MemorySize.parse(size.toString()));
            assertEquals(3, size.toExact(unit));
            if (scale > 1) {
                long over = Long.MAX_VALUE / scale + 1;
                assertThrows(ArithmeticException.class, () -> unit.toBytes(over));
            }
        }
        assertEquals("0 B", MemorySize.ZERO.toString());
        assertEquals("1 MiB", MemorySize.ofKiB(1024).toString());
        assertEquals(MemorySize.MAX, MemorySize.parse(MemorySize.MAX.toString()));
        assertEquals(MemorySize.ofMB(1), MemorySize.ofKB(1000));
        assertEquals(MemorySize.ofMiB(1).hashCode(), MemorySize.ofKiB(1024).hashCode());
        assertTrue(MemorySize.ofMB(1).isLessThan(MemorySize.ofMiB(1)));
        assertTrue(MemorySize.ofGiB(1).isGreaterThan(MemorySize.ofGB(1)));
        assertEquals(0, MemorySize.ofTiB(1).compareTo(MemorySize.ofGiB(1024)));
    }

    @Test
    void rejectsAmbiguousOrOutOfRangeInput() {
        for (String input : new String[]{"", "7", "MiB", "1.5GiB", "-1B", "+2B", "1 mib", "1Mb", "1KB extra",
                "1 0 B", "8EiB", "9223372036854775808B"}) {
            assertThrows(IllegalArgumentException.class, () -> MemorySize.parse(input), input);
        }
        assertThrows(IllegalArgumentException.class, () -> MemorySize.ofBytes(-1));
        assertThrows(IllegalArgumentException.class, () -> MemorySize.ofKiB(-1));
        assertThrows(ArithmeticException.class, () -> MemorySize.ofEiB(8));
    }

    @Test
    void arithmeticAndConversionsAreChecked() {
        var one = MemorySize.ofBytes(1);
        var extra = MemorySize.ofKiB(2).plus(one);
        assertEquals(2, extra.toKiB());
        assertThrows(ArithmeticException.class, extra::toKiBExact);
        assertEquals(2, extra.minus(one).toKiBExact());
        assertEquals(MemorySize.ofKiB(1), extra.dividedBy(2));
        assertTrue(extra.multipliedBy(0).isZero());
        assertThrows(ArithmeticException.class, () -> MemorySize.MAX.plus(one));
        assertThrows(ArithmeticException.class, () -> MemorySize.ZERO.minus(one));
        assertThrows(ArithmeticException.class, () -> MemorySize.MAX.multipliedBy(2));
        assertThrows(IllegalArgumentException.class, () -> extra.multipliedBy(-1));
        assertThrows(ArithmeticException.class, () -> extra.dividedBy(0));
        assertThrows(ArithmeticException.class, () -> extra.dividedBy(-1));
    }

    @Test
    void preservesRequestedCostsAndRejectsFractionalKiB() {
        var size = MemorySize.ofKiB(1025);
        var parameters = Argon2Parameters.builder().memory(size).parallelism(4).build();
        assertEquals(parameters, parameters.toBuilder().memory(MemorySize.ofKiB(1025)).build());
        assertEquals(size, parameters.memory());
        assertEquals(size, Argon2ParameterFields.parse(parameters.encodeParams()).memory());
        assertEquals(MemorySize.ofMiB(1), parameters.workspaceSize());
        var fields = new Argon2ParameterFields(size, parameters.iterations(), 4, KeyId.empty(), AssociatedData.empty());
        assertEquals(parameters.fields(), fields);
        var fractional = MemorySize.ofBytes(8193);
        var id = KeyId.empty();
        var data = AssociatedData.empty();
        var length = OptionalLong.empty();
        assertThrows(ArithmeticException.class, () -> new Argon2ParameterFields(fractional, 1, 1, id, data));
        assertThrows(ArithmeticException.class, () -> new Argon2Parameters(
                Algorithm.ARGON2ID, Version.V13, fractional, 1, 1, length, id, data));
        var builder = Argon2Parameters.builder();
        var engine = Argon2.builder();
        var policy = VerificationPolicy.builder();
        assertThrows(ArithmeticException.class, () -> builder.memory(fractional));
        var decimalMegabyte = MemorySize.ofMB(1);
        assertThrows(ArithmeticException.class, () -> engine.memory(decimalMegabyte));
        assertThrows(ArithmeticException.class, () -> policy.maxMemory(decimalMegabyte));
        var limits = policy.maxMemory(MemorySize.ofKiB(0xffff_ffffL))
                .maxPasswordSize(MemorySize.ofKB(3)).build().toBuilder().build();
        assertEquals(0xffff_ffffL, limits.maxMemory().toKiBExact());
        assertEquals(3000, limits.maxPasswordSize().toBytes());
    }

    @Test
    void typedReportsPreserveByteCountsAndValidation() {
        var size = MemorySize.ofKiB(64);
        var charge = size.plus(MemorySize.ofBytes(63));
        var zero = Duration.ZERO;
        var operation = new OperationReport(true, size, charge, zero, zero, zero, zero);
        var rejected = new RejectionReport(FailureReason.BUDGET_EXCEEDED, size, charge, zero, zero);
        var failure = new AdmissionFailureReport(FailureStage.ALLOCATE, FailureReason.OUT_OF_MEMORY,
                true, size, charge, zero, zero);
        var statistics = new Statistics(0, 0, 0, 0, 0, 0, size, charge, zero);
        assertEquals(size, operation.workspaceSize());
        assertEquals(charge, operation.chargedMemory());
        assertEquals(size, rejected.workspaceSize());
        assertEquals(charge, rejected.chargedMemory());
        assertEquals(size, failure.workspaceSize());
        assertEquals(charge, failure.chargedMemory());
        assertEquals(63, statistics.workspaceOverhead().toBytes());
        assertThrows(IllegalArgumentException.class, () -> new Statistics(0, 0, 0, 0, 0, 0, charge, size, zero));
    }

    @Test
    void budgetAndCacheIncludeEveryByteOfAlignment() {
        var parameters = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).iterations(1).parallelism(1).build();
        var padding = MemorySize.ofBytes(63);
        var charge = parameters.workspaceSize().plus(padding);
        var shortByOne = charge.minus(MemorySize.ofBytes(1));
        var builder = Argon2Runtime.builder().workerThreads(1).workspacePooling(true);
        assertThrows(IllegalArgumentException.class, () -> builder.workspaceMemoryBudget(MemorySize.ZERO));
        assertThrows(IllegalArgumentException.class, () -> builder.maxCachedMemory(MemorySize.ZERO));
        try (var runtime = builder.workspaceMemoryBudget(charge).maxCachedMemory(charge).build()) {
            assertEquals(charge, runtime.workspaceCharge(parameters));
            try (var workspace = runtime.allocateWorkspace(parameters);
                 var view = workspace.view(parameters)) {
                assertEquals(parameters.workspaceSize(), workspace.size());
                assertEquals(charge, workspace.allocationSize());
                assertEquals(workspace.size(), view.size());
                assertEquals(MemorySize.ZERO, view.allocationSize());
                var stats = runtime.statistics();
                assertEquals(charge, stats.chargedMemory());
                assertEquals(workspace.size(), stats.workspaceSize());
                assertEquals(padding, stats.workspaceOverhead());
            }
            try (var blocks = runtime.allocateBlocks(parameters)) {
                assertEquals(parameters.workspaceSize(), blocks.size());
                assertEquals(charge, blocks.allocationSize());
            }
            try (var small = runtime.toBuilder().workspaceMemoryBudget(shortByOne).build()) {
                assertEquals(charge, small.maxCachedMemory());
                assertThrows(ResourceLimitException.class, () -> small.allocateWorkspace(parameters));
            }
            var engine = Argon2.builder().runtime(runtime).parameters(parameters).build();
            var key = engine.deriveKey(new byte[1], new byte[16], 32);
            assertEquals(charge, runtime.workspaceCacheStats().chargedMemory());
            assertEquals(new WorkspaceCacheStats(1, charge, 0, 1, 0, 0), runtime.workspaceCacheStats());
            try (var uncached = runtime.toBuilder().maxCachedMemory(shortByOne).build()) {
                assertEquals(charge, uncached.workspaceMemoryBudget());
                var other = Argon2.builder().runtime(uncached).parameters(parameters).build();
                assertArrayEquals(key, other.deriveKey(new byte[1], new byte[16], 32));
                assertTrue(uncached.workspaceCacheStats().chargedMemory().isZero());
            }
        }
    }

    @Test
    void repeatedOperationsShareOnlyTheImmutableSizesOfThePooledWorkspace() {
        var reports = new ArrayList<OperationReport>();
        var listener = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { reports.add(report); }
        };
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).listener(listener).build()) {
            var engine = Argon2.builder().memory(MemorySize.ofKiB(67)).parallelism(2)
                    .iterations(1).runtime(runtime).build();
            for (int i = 0; i < 2; i++) engine.deriveKey(new byte[1], new byte[16], 32);
            assertEquals(1, runtime.workspaceCacheStats().hits());
            assertEquals(2, reports.size());
            assertNotSame(reports.getFirst(), reports.getLast());
            assertSame(reports.getFirst().workspaceSize(), reports.getLast().workspaceSize());
            assertSame(reports.getFirst().chargedMemory(), reports.getLast().chargedMemory());
            assertEquals(runtime.workspaceCharge(engine.parameters()), reports.getLast().chargedMemory());
        }
        assertEquals(MemorySize.ofKiB(64), reports.getFirst().workspaceSize());
    }
}
