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
 * Explicit byte units. Binary (IEC) units scale by 1024 and decimal (SI) units by 1000.
 * Symbols are case-sensitive. Use {@link MemorySize#of(long, MemoryUnit)} to create a size.
 */
public enum MemoryUnit {
    /** 1 byte (B). */
    BYTES("B", 1L),
    /** 1,000 bytes (KB). */
    KILOBYTES("KB", 1_000L),
    /** 1,024 bytes (KiB). */
    KIBIBYTES("KiB", 1_024L),
    /** 1,000,000 bytes (MB). */
    MEGABYTES("MB", 1_000_000L),
    /** 1,048,576 bytes (MiB). */
    MEBIBYTES("MiB", 1_048_576L),
    /** 1,000,000,000 bytes (GB). */
    GIGABYTES("GB", 1_000_000_000L),
    /** 1,073,741,824 bytes (GiB). */
    GIBIBYTES("GiB", 1_073_741_824L),
    /** 1,000,000,000,000 bytes (TB). */
    TERABYTES("TB", 1_000_000_000_000L),
    /** 1,099,511,627,776 bytes (TiB). */
    TEBIBYTES("TiB", 1_099_511_627_776L),
    /** 1,000,000,000,000,000 bytes (PB). */
    PETABYTES("PB", 1_000_000_000_000_000L),
    /** 1,125,899,906,842,624 bytes (PiB). */
    PEBIBYTES("PiB", 1_125_899_906_842_624L),
    /** 1,000,000,000,000,000,000 bytes (EB). */
    EXABYTES("EB", 1_000_000_000_000_000_000L),
    /** 1,152,921,504,606,846,976 bytes (EiB). */
    EXBIBYTES("EiB", 1_152_921_504_606_846_976L);

    private final String symbol;
    private final long bytes;

    MemoryUnit(String symbol, long bytes) {
        this.symbol = symbol;
        this.bytes = bytes;
    }

    /**
     * Returns the case-sensitive unit symbol used by {@link MemorySize#parse(String)}.
     *
     * @return the case-sensitive unit symbol used by {@link MemorySize#parse(String)}
     */
    public String symbol() { return symbol; }

    /**
     * Returns the number of bytes in one unit.
     *
     * @return the number of bytes in one unit
     */
    public long bytes() { return bytes; }

    /**
     * Converts a nonnegative quantity to bytes with overflow checking.
     *
     * @param amount number of units
     * @return the exact byte count
     * @throws IllegalArgumentException if the amount is negative
     * @throws ArithmeticException if the product exceeds {@link Long#MAX_VALUE}
     */
    public long toBytes(long amount) {
        return Math.multiplyExact(MemoryArithmetic.nonnegative(amount), bytes);
    }

    /**
     * Looks up a binary or decimal unit by its standard symbol.
     *
     * @param symbol exact symbol, for example {@code MiB}
     * @return the corresponding unit
     * @throws IllegalArgumentException if the symbol is unknown
     */
    public static MemoryUnit fromSymbol(String symbol) {
        for (var unit : values()) {
            if (unit.symbol.equals(symbol)) return unit;
        }
        throw new IllegalArgumentException("Unknown memory unit");
    }
}
