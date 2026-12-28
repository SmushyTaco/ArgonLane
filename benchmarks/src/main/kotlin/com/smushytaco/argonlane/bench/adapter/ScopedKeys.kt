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

@file:JvmName("ScopedKeys")
@file:Suppress("KaptKotlinCompilerPlugin")

package com.smushytaco.argonlane.bench.adapter

import com.smushytaco.argonlane.Argon2
import com.smushytaco.argonlane.kotlin.withDerivedKey

/** Exercises the inlined UTF-8 overload and consumes one byte before cleanup. */
internal fun text(engine: Argon2, password: CharArray, salt: ByteArray): Byte =
    engine.withDerivedKey(password, salt, 32) { it[0] }

/** Exercises the inlined binary overload with the same synthetic input and key length. */
internal fun binary(engine: Argon2, password: ByteArray, salt: ByteArray): Byte =
    engine.withDerivedKey(password, salt, 32) { it[0] }
