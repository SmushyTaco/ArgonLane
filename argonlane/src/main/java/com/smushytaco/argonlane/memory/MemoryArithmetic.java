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

/** Checked operations on nonnegative byte counts shared by both memory value types. */
final class MemoryArithmetic {
    private MemoryArithmetic() {}

    /** Rejects negative input before construction or reassignment. */
    static long nonnegative(long bytes) {
        if (bytes < 0) throw new IllegalArgumentException("Negative memory size");
        return bytes;
    }

    /** Returns the exact sum, rejecting overflow. */
    static long add(long bytes, long increment) {
        return Math.addExact(bytes, increment);
    }

    /** Returns the difference, rejecting a negative result. */
    static long subtract(long bytes, long decrement) {
        if (bytes < decrement) throw new ArithmeticException("Negative memory size");
        return bytes - decrement;
    }

    /** Returns the exact product for a nonnegative multiplier. */
    static long multiply(long bytes, long factor) {
        if (factor < 0) throw new IllegalArgumentException("Negative size multiplier");
        return Math.multiplyExact(bytes, factor);
    }

    /** Divides by a positive divisor, rounding down to whole bytes. */
    static long divide(long bytes, long divisor) {
        if (divisor <= 0) throw new ArithmeticException("Size divisor must be positive");
        return bytes / divisor;
    }
}
