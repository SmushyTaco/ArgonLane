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
 * A mutable, nonnegative byte accumulator for repeated calculations. Mutations return
 * this instance and leave its value unchanged on failure. This class uses identity
 * equality and is not thread-safe. Confine it to one thread or synchronize externally.
 * Take a {@link #toImmutable()} snapshot for configuration, sharing or value comparison.
 */
public final class MutableMemorySize implements MemoryAmount, MutableMemoryBudget, MutableMemoryLockAllowance {
    /**
     * No budget ceiling. This is the same immutable token as {@link MemorySize#UNLIMITED}.
     * It is neither a finite accumulator nor a lock allowance.
     */
    public static final MemoryBudget.Unlimited UNLIMITED = MemoryBudget.Unlimited.INSTANCE;

    /**
     * Requests automatic selection. This is the same immutable token as
     * {@link MemorySize#AUTOMATIC}. Only settings that allow automatic selection accept it.
     */
    public static final Automatic AUTOMATIC = Automatic.AUTOMATIC;

    private long bytes;

    private MutableMemorySize(long bytes) {
        this.bytes = bytes;
    }

    /**
     * Creates an empty accumulator.
     * @return a new accumulator initially holding zero bytes
     */
    public static MutableMemorySize zero() {
        return new MutableMemorySize(0L);
    }

    /**
     * Creates an accumulator at the largest representable finite size.
     * @return a new accumulator holding {@link Long#MAX_VALUE} bytes
     */
    public static MutableMemorySize max() {
        return new MutableMemorySize(Long.MAX_VALUE);
    }

    /**
     * Starts with a byte count.
     * @param bytes initial byte count
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative count
     */
    public static MutableMemorySize ofBytes(long bytes) {
        return new MutableMemorySize(MemoryArithmetic.nonnegative(bytes));
    }

    /**
     * Converts whole units to an initial byte count.
     * @param amount initial number of units
     * @param unit unit of the initial amount
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion overflows
     */
    public static MutableMemorySize of(long amount, MemoryUnit unit) {
        return ofBytes(unit.toBytes(amount));
    }

    /**
     * Starts an accumulator in kilobytes (KB).
     *
     * @param amount nonnegative whole kilobytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofKB(long amount) { return of(amount, MemoryUnit.KILOBYTES); }

    /**
     * Starts an accumulator in kibibytes (KiB).
     *
     * @param amount nonnegative whole kibibytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofKiB(long amount) { return of(amount, MemoryUnit.KIBIBYTES); }

    /**
     * Starts an accumulator in megabytes (MB).
     *
     * @param amount nonnegative whole megabytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofMB(long amount) { return of(amount, MemoryUnit.MEGABYTES); }

    /**
     * Starts an accumulator in mebibytes (MiB).
     *
     * @param amount nonnegative whole mebibytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofMiB(long amount) { return of(amount, MemoryUnit.MEBIBYTES); }

    /**
     * Starts an accumulator in gigabytes (GB).
     *
     * @param amount nonnegative whole gigabytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofGB(long amount) { return of(amount, MemoryUnit.GIGABYTES); }

    /**
     * Starts an accumulator in gibibytes (GiB).
     *
     * @param amount nonnegative whole gibibytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofGiB(long amount) { return of(amount, MemoryUnit.GIBIBYTES); }

    /**
     * Starts an accumulator in terabytes (TB).
     *
     * @param amount nonnegative whole terabytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofTB(long amount) { return of(amount, MemoryUnit.TERABYTES); }

    /**
     * Starts an accumulator in tebibytes (TiB).
     *
     * @param amount nonnegative whole tebibytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofTiB(long amount) { return of(amount, MemoryUnit.TEBIBYTES); }

    /**
     * Starts an accumulator in petabytes (PB).
     *
     * @param amount nonnegative whole petabytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofPB(long amount) { return of(amount, MemoryUnit.PETABYTES); }

    /**
     * Starts an accumulator in pebibytes (PiB).
     *
     * @param amount nonnegative whole pebibytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofPiB(long amount) { return of(amount, MemoryUnit.PEBIBYTES); }

    /**
     * Starts an accumulator in exabytes (EB).
     *
     * @param amount nonnegative whole exabytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofEB(long amount) { return of(amount, MemoryUnit.EXABYTES); }

    /**
     * Starts an accumulator in exbibytes (EiB).
     *
     * @param amount nonnegative whole exbibytes
     * @return a new accumulator
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link MemorySize#MAX}
     */
    public static MutableMemorySize ofEiB(long amount) { return of(amount, MemoryUnit.EXBIBYTES); }

    /**
     * Parses a literal or compound expression using the syntax and limits of
     * {@link MemorySize#parse(String)}, for example {@code (64 MiB + 63 B) * 4}.
     *
     * @param text explicit size or expression
     * @return a new accumulator holding the resulting byte count
     * @throws IllegalArgumentException for invalid or oversized input, with a zero-based
     *         position in the original string
     */
    public static MutableMemorySize parse(String text) {
        return ofBytes(MemorySizeParser.parseBytes(text));
    }

    /** @return the current byte count */
    @Override
    public long toBytes() { return bytes; }

    /**
     * Copies the current value without retaining the argument.
     * @param value amount to copy
     * @return this accumulator after replacing its value
     */
    public MutableMemorySize set(MemoryAmount value) {
        bytes = value.toBytes();
        return this;
    }

    /**
     * Replaces the current value with a byte count.
     * @param bytes nonnegative byte count
     * @return this accumulator after replacing its value
     * @throws IllegalArgumentException for a negative count
     */
    public MutableMemorySize setBytes(long bytes) {
        this.bytes = MemoryArithmetic.nonnegative(bytes);
        return this;
    }

    /**
     * Replaces the current value with an exact number of whole units.
     * @param amount nonnegative number of units
     * @param unit binary or decimal unit
     * @return this accumulator after replacing its value
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion overflows
     */
    public MutableMemorySize set(long amount, MemoryUnit unit) {
        bytes = unit.toBytes(amount);
        return this;
    }

    /**
     * Resets this accumulator.
     * @return this accumulator after resetting it to zero
     */
    public MutableMemorySize clear() {
        bytes = 0L;
        return this;
    }

    /**
     * Adds an amount in place.
     * @param value amount to add
     * @return this accumulator after addition
     * @throws ArithmeticException if addition overflows
     */
    public MutableMemorySize add(MemoryAmount value) {
        bytes = MemoryArithmetic.add(bytes, value.toBytes());
        return this;
    }

    /**
     * Subtracts an amount in place.
     * @param value amount to subtract
     * @return this accumulator after subtraction
     * @throws ArithmeticException if the result would be negative
     */
    public MutableMemorySize subtract(MemoryAmount value) {
        bytes = MemoryArithmetic.subtract(bytes, value.toBytes());
        return this;
    }

    /**
     * Multiplies the current byte count in place.
     * @param factor nonnegative multiplier
     * @return this accumulator after multiplication
     * @throws IllegalArgumentException for a negative factor
     * @throws ArithmeticException if multiplication overflows
     */
    public MutableMemorySize multiply(long factor) {
        bytes = MemoryArithmetic.multiply(bytes, factor);
        return this;
    }

    /**
     * Divides the current byte count in place.
     * @param divisor positive divisor
     * @return this accumulator after division, rounding down to whole bytes
     * @throws ArithmeticException for a nonpositive divisor
     */
    public MutableMemorySize divide(long divisor) {
        bytes = MemoryArithmetic.divide(bytes, divisor);
        return this;
    }

    /**
     * @return this amount formatted like a {@link MemorySize} */
    @Override
    public String toString() { return MemorySize.format(bytes); }
}
