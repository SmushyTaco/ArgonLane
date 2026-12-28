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
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Checks consumer inputs, exhaustive matching and the immutable runtime boundary. */
@NullMarked
class MemoryInputTest {
    @Test
    void mutableAliasesAndParsedTokensPreserveSingletonIdentity() {
        assertSame(MemorySize.UNLIMITED, MutableMemorySize.UNLIMITED);
        assertSame(MemorySize.AUTOMATIC, MutableMemorySize.AUTOMATIC);
        assertSame(MemoryBudget.Unlimited.INSTANCE, MutableMemorySize.UNLIMITED);
        assertSame(Automatic.AUTOMATIC, MutableMemorySize.AUTOMATIC);
        for (String token : List.of("unlimited", "  UnLiMiTeD\t", "\u2003UNLIMITED\n", " ".repeat(1015) + "unlimited")) {
            assertSame(MutableMemorySize.UNLIMITED, MutableMemoryBudget.parse(token));
            assertSame(MutableMemorySize.UNLIMITED, MutableMemoryBudgetSetting.parse(token));
            assertSame(MemorySize.UNLIMITED, MemoryBudget.parse(token));
            assertSame(MemorySize.UNLIMITED, MemoryBudgetSetting.parse(token));
            assertThrows(IllegalArgumentException.class, () -> MutableMemoryLockAllowance.parse(token));
        }
        for (String token : List.of("automatic", "\nAUTOmatic ", "\u2003automatic\t", "automatic" + " ".repeat(1015))) {
            assertSame(MutableMemorySize.AUTOMATIC, MutableMemoryLockAllowance.parse(token));
            assertSame(MutableMemorySize.AUTOMATIC, MutableMemoryBudgetSetting.parse(token));
            assertSame(MemorySize.AUTOMATIC, MemoryLockAllowance.parse(token));
            assertSame(MemorySize.AUTOMATIC, MemoryBudgetSetting.parse(token));
            assertThrows(IllegalArgumentException.class, () -> MutableMemoryBudget.parse(token));
        }
    }

    @Test
    void finiteSettingsParseToIndependentAccumulators() {
        for (String text : List.of("0 B", "4MiB", "(64 MiB + 63 B) * 4", "9223372036854775807B")) {
            var expected = MemorySize.parse(text);
            var budget = assertInstanceOf(MutableMemorySize.class, MutableMemoryBudget.parse(text));
            var allowance = assertInstanceOf(MutableMemorySize.class, MutableMemoryLockAllowance.parse(text));
            var setting = assertInstanceOf(MutableMemorySize.class, MutableMemoryBudgetSetting.parse(text));
            assertEquals(expected, budget.toImmutable());
            assertEquals(expected, allowance.toImmutable());
            var snapshot = setting.toImmutable();
            budget.setBytes(7);
            allowance.setBytes(8);
            assertEquals(7, budget.toBytes());
            assertEquals(expected, setting.toImmutable());
            setting.setBytes(9);
            assertEquals(expected, snapshot);
            assertEquals(expected, MutableMemoryBudgetSetting.parse(text).toImmutable());
        }
    }

    @Test
    void malformedExpressionsAndOversizedTokensShareTheSameDiagnostics() {
        for (String text : List.of("", "automaticx", "unlimited + 1B", "un limited", "(automatic)",
                "automatic unlimited", "unlimited" + " ".repeat(1016), " ".repeat(1016) + "automatic",
                "1B - 2B", "3B / 2", "8EiB", "9223372036854775807B + 1B", "(".repeat(17) + "1B" + ")".repeat(17))) {
            var expected = assertThrows(IllegalArgumentException.class, () -> MemorySize.parse(text));
            assertEquals(expected.getMessage(), assertThrows(IllegalArgumentException.class,
                    () -> MutableMemoryBudgetSetting.parse(text)).getMessage());
            assertEquals(expected.getMessage(), assertThrows(IllegalArgumentException.class,
                    () -> MutableMemoryLockAllowance.parse(text)).getMessage());
            assertEquals(expected.getMessage(), assertThrows(IllegalArgumentException.class,
                    () -> MutableMemoryBudget.parse(text)).getMessage());
            assertThrows(IllegalArgumentException.class, () -> MemoryBudgetSetting.parse(text));
        }
    }

    @Test
    void sealedInputsAcceptExactlyTheirIntendedCases() {
        for (var type : List.of(MemoryBudgetSettingInput.class, MemoryBudgetInput.class, MemoryLockAllowanceInput.class)) {
            assertTrue(type.isSealed());
            assertTrue(type.isAssignableFrom(MemoryAmount.class));
            assertTrue(type.isInstance(MemorySize.ZERO));
            assertTrue(type.isInstance(MutableMemorySize.zero()));
            assertEquals(type != MemoryBudgetInput.class, type.isInstance(Automatic.AUTOMATIC));
            assertEquals(type != MemoryLockAllowanceInput.class, type.isInstance(MemorySize.UNLIMITED));
        }
        for (var method : Argon2Runtime.Builder.class.getMethods()) {
            if (method.getReturnType() != Argon2Runtime.Builder.class) continue;
            for (var parameter : method.getParameterTypes()) {
                assertFalse(parameter.isAssignableFrom(MutableMemorySize.class), method::toString);
            }
        }
    }

    @Test
    @SuppressWarnings("UnnecessaryLocalVariable")
    void finiteInspectionBorrowsWhileSnapshotsAreIndependent() {
        var mutable = MemorySize.ofMiB(1).toMutable();
        MemoryBudgetSettingInput setting = mutable;
        MemoryBudgetInput budget = mutable;
        MemoryLockAllowanceInput allowance = mutable;
        MemoryBudgetSetting savedSetting = setting.toImmutable();
        MemoryBudget savedBudget = budget.toImmutable();
        MemoryLockAllowance savedAllowance = allowance.toImmutable();
        var live = setting.finiteAmount().orElseThrow();
        MemorySize frozen = setting.finiteSize().orElseThrow();
        assertSame(mutable, live);
        mutable.clear();
        assertTrue(live.isZero());
        assertEquals(MemorySize.ofMiB(1), frozen);
        assertEquals(MemorySize.ZERO, setting.finiteSize().orElseThrow());
        assertSame(frozen, frozen.finiteSize().orElseThrow());
        assertTrue(setting.isFinite());
        assertFalse(setting.isAutomatic());
        assertFalse(setting.isUnlimited());
        assertEquals(MemorySize.ZERO, setting.toImmutable());
        assertEquals(MemorySize.ofMiB(1), savedSetting);
        assertEquals(savedSetting, savedBudget);
        assertEquals(savedSetting, savedAllowance);
        assertSame(savedSetting, savedSetting.toImmutable());
        assertSame(savedSetting, savedSetting.finiteAmount().orElseThrow());
    }

    @Test
    @SuppressWarnings("UnnecessaryLocalVariable")
    void mutableCopiesThroughEveryInputAreIndependent() {
        for (MemoryAmount original : List.of(MemorySize.ZERO, MemorySize.MAX, MemorySize.ofKiB(3).toMutable())) {
            MemoryBudgetSettingInput setting = original;
            MemoryBudgetInput budget = original;
            MemoryLockAllowanceInput allowance = original;
            MutableMemoryBudgetSetting settingCopy = setting.toMutable();
            MutableMemoryBudget budgetCopy = budget.toMutable();
            MutableMemoryLockAllowance allowanceCopy = allowance.toMutable();
            var expected = original.toImmutable();
            var replacement = original.isZero() ? MemorySize.MAX : MemorySize.ZERO;
            for (var copy : List.of(settingCopy, budgetCopy, allowanceCopy)) {
                var accumulator = assertInstanceOf(MutableMemorySize.class, copy);
                assertNotSame(original, accumulator);
                assertEquals(expected, accumulator.toImmutable());
                accumulator.set(replacement);
                assertEquals(expected, original.toImmutable());
            }
        }
    }

    @Test
    void mutableConversionsKeepTheOriginalSpecialTokens() {
        MemoryBudget budget = MemorySize.UNLIMITED;
        MemoryLockAllowance allowance = MemorySize.AUTOMATIC;
        MutableMemoryBudget unlimited = budget.toMutable();
        MutableMemoryLockAllowance automatic = allowance.toMutable();
        assertSame(budget, unlimited);
        assertSame(allowance, automatic);
        for (MemoryBudgetSettingInput token : List.of(unlimited, automatic)) {
            assertSame(token, token.toMutable());
            assertSame(token, token.toImmutable().toMutable());
            assertSame(token, token.toMutable().toImmutable());
        }
    }

    @Test
    void specialTokensRoundTripWithoutResolving() {
        MemoryLockAllowanceInput automatic = Automatic.AUTOMATIC;
        MemoryBudgetInput unlimited = MemorySize.UNLIMITED;
        assertTrue(automatic.isAutomatic());
        assertFalse(automatic.isUnlimited());
        assertTrue(unlimited.isUnlimited());
        assertFalse(unlimited.isAutomatic());
        for (MemoryBudgetSettingInput token : List.of(automatic, unlimited)) {
            assertFalse(token.isFinite());
            assertTrue(token.finiteAmount().isEmpty());
            assertTrue(token.finiteSize().isEmpty());
            assertSame(token, token.toImmutable());
        }
        assertTrue(MemorySize.MAX.isFinite());
        assertFalse(MemorySize.MAX.isUnlimited());
        assertTrue(MemorySize.ZERO.isFinite());
        assertFalse(MemorySize.ZERO.isAutomatic());
    }

    @Test
    void mutableOnlyInputsExcludeImmutableSizesAndShareTheAllowedTokens() {
        for (var type : List.of(MutableMemoryBudgetSetting.class, MutableMemoryBudget.class,
                MutableMemoryLockAllowance.class)) {
            assertTrue(type.isSealed());
            assertTrue(MemoryBudgetSettingInput.class.isAssignableFrom(type));
            assertTrue(type.isInstance(MutableMemorySize.zero()));
            assertFalse(type.isInstance(MemorySize.ZERO));
            assertEquals(type != MutableMemoryBudget.class, type.isInstance(MemorySize.AUTOMATIC));
            assertEquals(type != MutableMemoryLockAllowance.class, type.isInstance(MemorySize.UNLIMITED));
        }
        MutableMemoryBudget unlimited = MemorySize.UNLIMITED;
        MutableMemoryLockAllowance automatic = Automatic.AUTOMATIC;
        assertSame(MemorySize.UNLIMITED, unlimited.toImmutable());
        assertSame(Automatic.AUTOMATIC, automatic.toImmutable());
        assertTrue(unlimited.finiteSize().isEmpty());
        assertTrue(automatic.finiteSize().isEmpty());
    }

    @Test
    void mutableSwitchesAreExhaustiveAndSnapshotsKeepTheirNarrowTypes() {
        var accumulator = MemorySize.ofMiB(2).toMutable();
        for (MutableMemoryBudgetSetting input : List.of(
                accumulator, MemorySize.UNLIMITED, MemorySize.AUTOMATIC)) {
            MemoryBudgetSetting saved = input.toImmutable();
            switch (input) {
                case MutableMemorySize size -> size.multiply(2);
                case MemoryBudget.Unlimited token -> assertSame(token, saved);
                case Automatic token -> assertSame(token, saved);
            }
            if (input instanceof MutableMemoryBudget budget) {
                MemoryBudget snapshot = budget.toImmutable();
                switch (budget) {
                    case MutableMemorySize size -> assertEquals(size.toImmutable(), snapshot);
                    case MemoryBudget.Unlimited token -> assertSame(token, snapshot);
                }
            }
            if (input instanceof MutableMemoryLockAllowance allowance) {
                MemoryLockAllowance snapshot = allowance.toImmutable();
                switch (allowance) {
                    case MutableMemorySize size -> assertEquals(size.toImmutable(), snapshot);
                    case Automatic token -> assertSame(token, snapshot);
                }
            }
            if (input.isFinite()) assertEquals(MemorySize.ofMiB(2), saved);
        }
        assertEquals(MemorySize.ofMiB(4), accumulator.toImmutable());
    }

    @Test
    void switchesNeedNoDefaultOrCasts() {
        for (MemoryBudgetSettingInput input : List.of(MemorySize.MAX, MutableMemorySize.zero(),
                MemorySize.UNLIMITED, Automatic.AUTOMATIC)) {
            var setting = switch (input) {
                case MemoryAmount amount -> amount.toImmutable();
                case MemoryBudget.Unlimited token -> token;
                case Automatic token -> token;
            };
            assertEquals(input.toImmutable(), setting);
            if (input instanceof MemoryBudgetInput budget) {
                MemoryBudget snapshot = switch (budget) {
                    case MemoryAmount amount -> amount.toImmutable();
                    case MemoryBudget.Unlimited token -> token;
                };
                assertEquals(setting, snapshot);
            }
            if (input instanceof MemoryLockAllowanceInput allowance) {
                MemoryLockAllowance snapshot = switch (allowance) {
                    case MemoryAmount amount -> amount.toImmutable();
                    case Automatic token -> token;
                };
                assertEquals(setting, snapshot);
            }
        }
    }
}
