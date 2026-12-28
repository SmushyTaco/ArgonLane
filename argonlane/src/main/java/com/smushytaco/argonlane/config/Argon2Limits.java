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

package com.smushytaco.argonlane.config;

import com.smushytaco.argonlane.memory.MemorySize;

/** RustCrypto bounds and PHC representation limits, expressed in bytes unless specified. */
public final class Argon2Limits {
    private Argon2Limits() {}

    /** Maximum accepted PHC text length. */
    public static final int MAX_PHC_LENGTH = 512;
    /** Default verification memory ceiling. */
    public static final MemorySize DEFAULT_MAX_MEMORY = MemorySize.ofMiB(128);
    /** Default verification passes. */
    public static final int DEFAULT_MAX_ITERATIONS = 6;
    /** Default verification lanes. */
    public static final int DEFAULT_MAX_PARALLELISM = 8;
    /** Default encoded password ceiling for PHC operations. */
    public static final MemorySize DEFAULT_MAX_PASSWORD_SIZE = MemorySize.ofKiB(4);

    /** Maximum password length. */
    public static final long MAX_PASSWORD_LENGTH = 0xffffffffL;

    /** Minimum salt length. */
    public static final int MIN_SALT_LENGTH = 8;

    /** Maximum salt length. */
    public static final long MAX_SALT_LENGTH = 0xffffffffL;

    /** Recommended salt length. */
    public static final int RECOMMENDED_SALT_LENGTH = 16;

    /** Maximum secret length. */
    public static final long MAX_SECRET_LENGTH = 0xffffffffL;

    /** Minimum memory per lane. */
    public static final MemorySize MIN_MEMORY_PER_LANE = MemorySize.ofKiB(8);

    /** Maximum requested memory across all lanes. */
    public static final MemorySize MAX_MEMORY = MemorySize.ofKiB(0xffff_ffffL);

    /** Minimum iterations. */
    public static final int MIN_ITERATIONS = 1;

    /** Maximum iterations. */
    public static final long MAX_ITERATIONS = 0xffffffffL;

    /** Minimum parallelism. */
    public static final int MIN_PARALLELISM = 1;

    /** Maximum parallelism. */
    public static final int MAX_PARALLELISM = 16777215;

    /** Minimum output length. */
    public static final int MIN_OUTPUT_LENGTH = 4;

    /** Maximum output length. */
    public static final long MAX_OUTPUT_LENGTH = 0xffffffffL;

    /** Maximum key ID length. */
    public static final int MAX_KEY_ID_LENGTH = 8;

    /** Maximum data length. */
    public static final int MAX_DATA_LENGTH = 32;

    /** Minimum PHC output length. */
    public static final int MIN_PHC_OUTPUT_LENGTH = 10;

    /** Maximum PHC output length. */
    public static final int MAX_PHC_OUTPUT_LENGTH = 64;

    /** Maximum PHC salt length. */
    public static final int MAX_PHC_SALT_LENGTH = 48;
}
