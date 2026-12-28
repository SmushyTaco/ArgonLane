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

import org.jspecify.annotations.Nullable;

/**
 * Immutable, nonnegative byte count with checked arithmetic. Equal byte counts are
 * interchangeable regardless of how they were specified. Binary units use powers of
 * 1024 and decimal units use powers of 1000. Argon2 memory costs require whole KiB,
 * while runtime and cache budgets accept individual bytes.
 *
 * <p>For example, {@code MemorySize.ofMiB(64).multipliedBy(4).plus(MemorySize.ofKiB(1))}
 * represents one extra KiB beyond four 64 MiB workspaces.
 */
public final class MemorySize implements MemoryAmount, MemoryBudget, MemoryLockAllowance, Comparable<MemorySize> {
    /** Zero bytes. */
    public static final MemorySize ZERO = new MemorySize(0L);
    /** Largest representable size, {@link Long#MAX_VALUE} bytes. */
    public static final MemorySize MAX = new MemorySize(Long.MAX_VALUE);

    /**
     * No budget ceiling. The same token works with {@link MemoryBudget} and
     * {@link MutableMemoryBudget}. It cannot be used in size arithmetic or
     * supplied to a setting that requires a finite size.
     */
    public static final MemoryBudget.Unlimited UNLIMITED = MemoryBudget.Unlimited.INSTANCE;

    /**
     * Defers calculation to the runtime preset or the combined lock request.
     * Alias of {@link Automatic#AUTOMATIC} for settings that allow automatic sizing.
     */
    public static final Automatic AUTOMATIC = Automatic.AUTOMATIC;

    private final long bytes;

    private MemorySize(long bytes) {
        this.bytes = bytes;
    }

    /**
     * Creates a size in an explicit unit.
     *
     * @param amount nonnegative whole units
     * @param unit binary or decimal unit
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize of(long amount, MemoryUnit unit) {
        return ofBytes(unit.toBytes(amount));
    }

    /**
     * Creates a size in bytes.
     *
     * @param bytes nonnegative byte count
     * @return the exact size
     * @throws IllegalArgumentException if negative
     */
    public static MemorySize ofBytes(long bytes) {
        MemoryArithmetic.nonnegative(bytes);
        if (bytes == 0) return ZERO;
        return bytes == Long.MAX_VALUE ? MAX : new MemorySize(bytes);
    }

    /**
     * Creates a size in kilobytes (KB).
     *
     * @param amount nonnegative whole kilobytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofKB(long amount) { return of(amount, MemoryUnit.KILOBYTES); }

    /**
     * Creates a size in kibibytes (KiB).
     *
     * @param amount nonnegative whole kibibytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofKiB(long amount) { return of(amount, MemoryUnit.KIBIBYTES); }

    /**
     * Creates a size in megabytes (MB).
     *
     * @param amount nonnegative whole megabytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofMB(long amount) { return of(amount, MemoryUnit.MEGABYTES); }

    /**
     * Creates a size in mebibytes (MiB).
     *
     * @param amount nonnegative whole mebibytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofMiB(long amount) { return of(amount, MemoryUnit.MEBIBYTES); }

    /**
     * Creates a size in gigabytes (GB).
     *
     * @param amount nonnegative whole gigabytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofGB(long amount) { return of(amount, MemoryUnit.GIGABYTES); }

    /**
     * Creates a size in gibibytes (GiB).
     *
     * @param amount nonnegative whole gibibytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofGiB(long amount) { return of(amount, MemoryUnit.GIBIBYTES); }

    /**
     * Creates a size in terabytes (TB).
     *
     * @param amount nonnegative whole terabytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofTB(long amount) { return of(amount, MemoryUnit.TERABYTES); }

    /**
     * Creates a size in tebibytes (TiB).
     *
     * @param amount nonnegative whole tebibytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofTiB(long amount) { return of(amount, MemoryUnit.TEBIBYTES); }

    /**
     * Creates a size in petabytes (PB).
     *
     * @param amount nonnegative whole petabytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofPB(long amount) { return of(amount, MemoryUnit.PETABYTES); }

    /**
     * Creates a size in pebibytes (PiB).
     *
     * @param amount nonnegative whole pebibytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofPiB(long amount) { return of(amount, MemoryUnit.PEBIBYTES); }

    /**
     * Creates a size in exabytes (EB).
     *
     * @param amount nonnegative whole exabytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofEB(long amount) { return of(amount, MemoryUnit.EXABYTES); }

    /**
     * Creates a size in exbibytes (EiB).
     *
     * @param amount nonnegative whole exbibytes
     * @return the exact size
     * @throws IllegalArgumentException for a negative amount
     * @throws ArithmeticException if conversion exceeds {@link #MAX}
     */
    public static MemorySize ofEiB(long amount) { return of(amount, MemoryUnit.EXBIBYTES); }

    /**
     * Parses a byte size or an arithmetic expression such as {@code (64 MiB + 63 B) * 4}.
     * A literal uses an unsigned decimal integer and a case-sensitive {@link MemoryUnit}
     * symbol. Whitespace around tokens is optional. Unitless integers may scale a size
     * on either side of multiplication or divide it on the right.
     *
     * <p>Multiplication and division precede addition and subtraction. Operators of equal
     * precedence associate left to right. Parentheses override precedence. Addition and
     * subtraction require like quantities. Multiplying two sizes or dividing by a size
     * is invalid. Every intermediate value must be a nonnegative {@code long}, every
     * division must be exact, and the result must be a size. For example, {@code 3 B / 2}
     * is rejected even though {@link #dividedBy(long)} would round down.
     *
     * <p>Input is limited to {@value MemorySizeParser#MAX_LENGTH} UTF-16 code units and
     * {@value MemorySizeParser#MAX_DEPTH} nested pairs of parentheses.
     *
     * @param text explicit size or expression
     * @return the resulting size in whole bytes
     * @throws IllegalArgumentException for invalid or oversized input, with a zero-based
     *         position in the original string
     */
    public static MemorySize parse(String text) {
        return ofBytes(MemorySizeParser.parseBytes(text));
    }

    /** @return the exact byte count */
    @Override public long toBytes() { return bytes; }

    /** @return this immutable value */
    @Override public MemorySize toImmutable() { return this; }

    /**
     * Adds two sizes.
     *
     * @param other size to add
     * @return the sum
     * @throws ArithmeticException if the result exceeds {@link #MAX}
     */
    public MemorySize plus(MemoryAmount other) {
        long increment = other.toBytes();
        return increment == 0 ? this : ofBytes(MemoryArithmetic.add(bytes, increment));
    }

    /**
     * Subtracts a size without allowing negative results.
     *
     * @param other size to subtract
     * @return the difference
     * @throws ArithmeticException if the result would be negative
     */
    public MemorySize minus(MemoryAmount other) {
        long decrement = other.toBytes();
        return decrement == 0 ? this : ofBytes(MemoryArithmetic.subtract(bytes, decrement));
    }

    /**
     * Scales this size by a whole number.
     *
     * @param factor nonnegative multiplier
     * @return the product
     * @throws IllegalArgumentException for a negative factor
     * @throws ArithmeticException if the result exceeds {@link #MAX}
     */
    public MemorySize multipliedBy(long factor) {
        return factor == 1 ? this : ofBytes(MemoryArithmetic.multiply(bytes, factor));
    }

    /**
     * Splits this size into equal whole-byte shares.
     *
     * @param divisor positive number of equal shares
     * @return the size of one share, rounded down to whole bytes
     * @throws ArithmeticException if the divisor is zero or negative
     */
    public MemorySize dividedBy(long divisor) {
        return divisor == 1 ? this : ofBytes(MemoryArithmetic.divide(bytes, divisor));
    }

    /** Compares the underlying byte counts. */
    @Override public int compareTo(MemorySize other) { return Long.compare(bytes, other.bytes); }

    /** Compares sizes regardless of the original unit. */
    @Override public boolean equals(@Nullable Object other) {
        return other instanceof MemorySize size && bytes == size.bytes;
    }

    /** Returns the hash of the byte count. */
    @Override public int hashCode() { return Long.hashCode(bytes); }

    /** Formats zero as {@code 0 B} and other sizes in the largest exact unit accepted by {@link #parse}. */
    @Override public String toString() {
        return format(bytes);
    }

    static String format(long bytes) {
        if (bytes == 0) return "0 B";
        MemoryUnit best = MemoryUnit.BYTES;
        for (var unit : MemoryUnit.values()) {
            if (unit.bytes() > best.bytes() && bytes % unit.bytes() == 0) best = unit;
        }
        return bytes / best.bytes() + " " + best.symbol();
    }
}
