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

/**
 * A finite, nonnegative byte count. Reads reflect the current value, which can change
 * for a {@link MutableMemorySize}. Use {@link #toImmutable()} before retaining a value.
 * Both mutable and immutable amounts are valid consumer inputs. Only immutable sizes
 * can be retained by ArgonLane builders, profiles and reports.
 */
public sealed interface MemoryAmount extends MemoryBudgetInput, MemoryLockAllowanceInput
        permits MemorySize, MutableMemorySize {
    /**
     * Returns the byte count without rounding.
     *
     * @return the byte count without rounding
     */
    long toBytes();

    /**
     * Converts to whole units, rounding down.
     *
     * @param unit target unit
     * @return whole units, discarding any remaining bytes
     */
    default long to(MemoryUnit unit) { return toBytes() / unit.bytes(); }

    /**
     * Converts without rounding.
     *
     * @param unit target unit
     * @return the exact count in that unit
     * @throws ArithmeticException if any bytes would be discarded
     */
    default long toExact(MemoryUnit unit) {
        long bytes = toBytes();
        if (bytes % unit.bytes() != 0) throw new ArithmeticException("Size is not a whole number of " + unit.symbol());
        return bytes / unit.bytes();
    }

    /**
     * Returns whole kilobytes, rounded down.
     *
     * @return whole kilobytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toKB() { return to(MemoryUnit.KILOBYTES); }

    /**
     * Converts to KB without rounding.
     *
     * @return the exact number of kilobytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toKBExact() { return toExact(MemoryUnit.KILOBYTES); }

    /**
     * Returns whole kibibytes, rounded down.
     *
     * @return whole kibibytes, rounded down
     */
    default long toKiB() { return to(MemoryUnit.KIBIBYTES); }

    /**
     * Converts to KiB without rounding.
     *
     * @return the exact number of kibibytes
     * @throws ArithmeticException if there is a remainder
     */
    default long toKiBExact() { return toExact(MemoryUnit.KIBIBYTES); }

    /**
     * Returns whole megabytes, rounded down.
     *
     * @return whole megabytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toMB() { return to(MemoryUnit.MEGABYTES); }

    /**
     * Converts to MB without rounding.
     *
     * @return the exact number of megabytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toMBExact() { return toExact(MemoryUnit.MEGABYTES); }

    /**
     * Returns whole mebibytes, rounded down.
     *
     * @return whole mebibytes, rounded down
     */
    default long toMiB() { return to(MemoryUnit.MEBIBYTES); }

    /**
     * Converts to MiB without rounding.
     *
     * @return the exact number of mebibytes
     * @throws ArithmeticException if there is a remainder
     */
    default long toMiBExact() { return toExact(MemoryUnit.MEBIBYTES); }

    /**
     * Returns whole gigabytes, rounded down.
     *
     * @return whole gigabytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toGB() { return to(MemoryUnit.GIGABYTES); }

    /**
     * Converts to GB without rounding.
     *
     * @return the exact number of gigabytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toGBExact() { return toExact(MemoryUnit.GIGABYTES); }

    /**
     * Returns whole gibibytes, rounded down.
     *
     * @return whole gibibytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toGiB() { return to(MemoryUnit.GIBIBYTES); }

    /**
     * Converts to GiB without rounding.
     *
     * @return the exact number of gibibytes
     * @throws ArithmeticException if there is a remainder
     */
    default long toGiBExact() { return toExact(MemoryUnit.GIBIBYTES); }

    /**
     * Returns whole terabytes, rounded down.
     *
     * @return whole terabytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toTB() { return to(MemoryUnit.TERABYTES); }

    /**
     * Converts to TB without rounding.
     *
     * @return the exact number of terabytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toTBExact() { return toExact(MemoryUnit.TERABYTES); }

    /**
     * Returns whole tebibytes, rounded down.
     *
     * @return whole tebibytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toTiB() { return to(MemoryUnit.TEBIBYTES); }

    /**
     * Converts to TiB without rounding.
     *
     * @return the exact number of tebibytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toTiBExact() { return toExact(MemoryUnit.TEBIBYTES); }

    /**
     * Returns whole petabytes, rounded down.
     *
     * @return whole petabytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toPB() { return to(MemoryUnit.PETABYTES); }

    /**
     * Converts to PB without rounding.
     *
     * @return the exact number of petabytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toPBExact() { return toExact(MemoryUnit.PETABYTES); }

    /**
     * Returns whole pebibytes, rounded down.
     *
     * @return whole pebibytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toPiB() { return to(MemoryUnit.PEBIBYTES); }

    /**
     * Converts to PiB without rounding.
     *
     * @return the exact number of pebibytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toPiBExact() { return toExact(MemoryUnit.PEBIBYTES); }

    /**
     * Returns whole exabytes, rounded down.
     *
     * @return whole exabytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toEB() { return to(MemoryUnit.EXABYTES); }

    /**
     * Converts to EB without rounding.
     *
     * @return the exact number of exabytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toEBExact() { return toExact(MemoryUnit.EXABYTES); }

    /**
     * Returns whole exbibytes, rounded down.
     *
     * @return whole exbibytes, rounded down
     */
    @SuppressWarnings("unused")
    default long toEiB() { return to(MemoryUnit.EXBIBYTES); }

    /**
     * Converts to EiB without rounding.
     *
     * @return the exact number of exbibytes
     * @throws ArithmeticException if there is a remainder
     */
    @SuppressWarnings("unused")
    default long toEiBExact() { return toExact(MemoryUnit.EXBIBYTES); }

    /**
     * Returns whether this size is zero bytes.
     *
     * @return whether this size is zero bytes
     */
    default boolean isZero() { return toBytes() == 0; }

    /**
     * Compares the byte counts.
     *
     * @param other size to compare
     * @return whether this size is strictly larger
     */
    default boolean isGreaterThan(MemoryAmount other) { return toBytes() > other.toBytes(); }

    /**
     * Compares the byte counts.
     *
     * @param other size to compare
     * @return whether this size is strictly smaller
     */
    default boolean isLessThan(MemoryAmount other) { return toBytes() < other.toBytes(); }

    /**
     * Freezes the current byte count. An immutable size can return itself.
     * @return an immutable snapshot of this amount
     */
    @Override default MemorySize toImmutable() {
        return MemorySize.ofBytes(toBytes());
    }

    /**
     * Copies the current value into a new accumulator.
     * @return an independent mutable copy of this amount
     */
    @Override default MutableMemorySize toMutable() {
        return MutableMemorySize.ofBytes(toBytes());
    }
}
