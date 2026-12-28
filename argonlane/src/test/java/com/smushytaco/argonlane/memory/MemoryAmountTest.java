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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import com.smushytaco.argonlane.report.SensitiveMemoryStats;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.function.LongFunction;

import static org.junit.jupiter.api.Assertions.*;

/** Verifies finite arithmetic and the boundary between mutable amounts and retained settings. */
@NullMarked
class MemoryAmountTest {
    @Test
    void onlyImmutableSizesAreSettings() {
        assertTrue(MemoryAmount.class.isSealed());
        assertEquals(Set.of(MemorySize.class, MutableMemorySize.class),
                Set.of(MemoryAmount.class.getPermittedSubclasses()));
        for (var setting : Set.of(MemoryBudget.class, MemoryBudgetSetting.class, MemoryLockAllowance.class)) {
            assertTrue(setting.isAssignableFrom(MemorySize.class));
            assertFalse(setting.isAssignableFrom(MutableMemorySize.class));
        }
    }

    @Test
    void copiesAreIndependentEvenWhenTheSourceIsAlreadyMutable() {
        var size = MemorySize.ofMiB(3);
        assertSame(size, size.toImmutable());
        var value = size.toMutable();
        var copy = value.toMutable();
        var frozen = value.toImmutable();
        assertNotSame(value, copy);
        assertNotEquals(value, copy);
        assertSame(value, value.add(value));
        assertEquals(6, value.toMiBExact());
        assertEquals(3, copy.toMiBExact());
        assertEquals(size, frozen);
        assertTrue(value.isGreaterThan(frozen));
        assertTrue(frozen.isLessThan(value));
        assertEquals(size, value.toImmutable().minus(copy));
        assertEquals(value.toImmutable(), size.plus(copy));
        assertSame(value, value.subtract(value));
        assertTrue(value.isZero());
        assertSame(value, value.set(copy));
        copy.clear();
        assertEquals(size, value.toImmutable());
    }

    @Test
    void conversionsAndFormattingAgreeForAllUnits() {
        for (var unit : MemoryUnit.values()) {
            MemoryAmount value = MutableMemorySize.of(1, unit);
            assertEquals(1, value.toExact(unit));
            assertEquals(MemorySize.of(1, unit), value.toImmutable());
            assertEquals(value.toImmutable().toString(), value.toString());
            assertEquals(value.toImmutable(), MemorySize.parse(value.toString()));
        }
        var odd = MutableMemorySize.ofBytes(1025);
        assertThrows(ArithmeticException.class, odd::toKiBExact);
        assertEquals(1, odd.toKiB());
        assertSame(odd, odd.multiply(3).divide(2));
        assertEquals(1537, odd.toBytes());
        assertSame(odd, odd.clear());
        assertEquals("0 B", odd.toString());
    }

    @Test
    void mutableFactoriesMatchEveryImmutableUnit() {
        checkFactory(MemorySize::ofKB, MutableMemorySize::ofKB);
        checkFactory(MemorySize::ofKiB, MutableMemorySize::ofKiB);
        checkFactory(MemorySize::ofMB, MutableMemorySize::ofMB);
        checkFactory(MemorySize::ofMiB, MutableMemorySize::ofMiB);
        checkFactory(MemorySize::ofGB, MutableMemorySize::ofGB);
        checkFactory(MemorySize::ofGiB, MutableMemorySize::ofGiB);
        checkFactory(MemorySize::ofTB, MutableMemorySize::ofTB);
        checkFactory(MemorySize::ofTiB, MutableMemorySize::ofTiB);
        checkFactory(MemorySize::ofPB, MutableMemorySize::ofPB);
        checkFactory(MemorySize::ofPiB, MutableMemorySize::ofPiB);
        checkFactory(MemorySize::ofEB, MutableMemorySize::ofEB);
        checkFactory(MemorySize::ofEiB, MutableMemorySize::ofEiB);
    }

    private static void checkFactory(LongFunction<MemorySize> immutable, LongFunction<MutableMemorySize> mutable) {
        long limit = Long.MAX_VALUE / immutable.apply(1).toBytes();
        var first = mutable.apply(limit);
        var second = mutable.apply(limit);
        assertNotSame(first, second);
        first.clear();
        assertEquals(immutable.apply(limit), second.toImmutable());
        assertEquals(MemorySize.ZERO, mutable.apply(0).toImmutable());
        assertThrows(IllegalArgumentException.class, () -> mutable.apply(-1));
        assertThrows(ArithmeticException.class, () -> mutable.apply(limit + 1));
    }

    @Test
    void reassignmentChecksBeforeMutatingAndKeepsSnapshotsIndependent() {
        var size = MutableMemorySize.max();
        var other = MutableMemorySize.max();
        assertEquals(Long.MAX_VALUE, size.toBytes());
        assertSame(size, size.setBytes(0));
        assertEquals(MemorySize.MAX, other.toImmutable());
        assertTrue(size.isZero());
        for (var unit : MemoryUnit.values()) {
            assertSame(size, size.set(3, unit));
            assertEquals(MemorySize.of(3, unit), size.toImmutable());
        }
        assertSame(size, size.setBytes(123));
        var snapshot = size.toImmutable();
        for (long negative : new long[]{Long.MIN_VALUE, -1}) {
            assertThrows(IllegalArgumentException.class, () -> size.setBytes(negative));
            assertThrows(IllegalArgumentException.class, () -> size.set(negative, MemoryUnit.MEBIBYTES));
            assertThrows(IllegalArgumentException.class, () -> MemorySize.ofMiB(negative));
            assertEquals(snapshot, size.toImmutable());
        }
        for (long overflow : new long[]{(Long.MAX_VALUE >>> 20) + 1, Long.MAX_VALUE}) {
            assertThrows(ArithmeticException.class, () -> size.set(overflow, MemoryUnit.MEBIBYTES));
            assertThrows(ArithmeticException.class, () -> MemorySize.ofMiB(overflow));
            assertEquals(snapshot, size.toImmutable());
        }
        assertSame(size, size.setBytes(Long.MAX_VALUE));
        assertEquals(123, snapshot.toBytes());
        assertEquals(MemorySize.MAX, size.toImmutable());
    }

    @Test
    void failedMutationsPreserveThePreviousValue() {
        var max = MemorySize.MAX.toMutable();
        var one = MemorySize.ofBytes(1);
        assertThrows(ArithmeticException.class, () -> max.add(one));
        assertThrows(ArithmeticException.class, () -> max.multiply(2));
        assertThrows(IllegalArgumentException.class, () -> max.multiply(-1));
        assertThrows(ArithmeticException.class, () -> max.divide(0));
        assertThrows(ArithmeticException.class, () -> max.divide(-1));
        assertEquals(MemorySize.MAX, max.toImmutable());
        max.multiply(0);
        assertThrows(ArithmeticException.class, () -> max.subtract(one));
        assertEquals(MemorySize.ZERO, max.toImmutable());
        assertThrows(IllegalArgumentException.class, () -> MutableMemorySize.ofBytes(-1));
        assertThrows(ArithmeticException.class, () -> MutableMemorySize.of(8, MemoryUnit.EXBIBYTES));
    }

    @Test
    void settingsAndReportsKeepSnapshotsWhileProbesReadCurrentValue() {
        var value = MutableMemorySize.of(1, MemoryUnit.MEBIBYTES);
        var snapshot = value.toImmutable();
        var parameters = Argon2Parameters.builder().memory(snapshot).build();
        var policy = VerificationPolicy.builder().maxMemory(snapshot).maxPasswordSize(snapshot).build();
        var report = new SensitiveMemoryStats(snapshot, 1, 0, 0, 0, MemoryLockResult.NOT_REQUESTED);
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(snapshot).build()) {
            value.clear();
            assertThrows(IllegalArgumentException.class, () -> runtime.probeMemoryLock(value));
            assertEquals(snapshot, runtime.workspaceMemoryBudget());
            assertEquals(MemorySize.ZERO, runtime.sensitiveMemoryStats().reservedMemory());
        }
        assertSame(snapshot, parameters.memory());
        assertSame(snapshot, parameters.workspaceSize());
        assertSame(snapshot, parameters.fields().memory());
        assertSame(snapshot, policy.maxMemory());
        assertSame(snapshot, policy.maxPasswordSize());
        assertSame(snapshot, report.reservedMemory());
        assertEquals(1, snapshot.toMiBExact());
    }
}
