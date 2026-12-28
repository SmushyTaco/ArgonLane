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

package com.smushytaco.argonlane.bench.comparison;

import org.jspecify.annotations.NullMarked;

import java.util.Properties;

/** Order-independent drift checks and nearest-rank sample diagnostics for timed trials. */
@NullMarked
record MeasurementQuality(double ratio) {
    /** Includes both ends of the current window and both ends of its reference window. */
    static MeasurementQuality controls(Properties current, String key, Properties reference, String priorKey) {
        return of(number(current, key + ".before"), number(current, key + ".after"),
                number(reference, priorKey + ".before"), number(reference, priorKey + ".after"));
    }

    /** Parses a saved measurement, representing absent or malformed fields as invalid. */
    static double number(Properties values, String key) {
        try {
            return Double.parseDouble(values.getProperty(key, "NaN"));
        } catch (NumberFormatException _) {
            return Double.NaN;
        }
    }

    /** Compares the slowest control with the fastest. Invalid controls fail closed. */
    static MeasurementQuality of(double... controls) {
        double min = Double.POSITIVE_INFINITY;
        double max = 0;
        for (double value : controls) {
            if (!(value > 0 && Double.isFinite(value))) return new MeasurementQuality(Double.NaN);
            min = Math.min(min, value);
            max = Math.max(max, value);
        }
        return new MeasurementQuality(max / min);
    }

    /** Includes an exact 15 percent spread in the accepted range. */
    boolean drift() {
        return !(ratio >= 1 && ratio <= 1.15);
    }

    /** Reports the full control range as a percentage of the fastest control. */
    double spreadPercent() {
        return (ratio - 1) * 100;
    }

    /** Number of positions beyond nearest-rank p99, regardless of ties. */
    static int aboveP99(int count) {
        if (count <= 0) throw new IllegalArgumentException("Expected at least one sample");
        return count / 100;
    }

    /** Zero-based index of nearest-rank p99 without floating-point rounding. */
    static int p99Index(int count) {
        return count - 1 - aboveP99(count);
    }
}
