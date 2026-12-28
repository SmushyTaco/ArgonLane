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

/**
 * Byte sizes, memory budgets, locking policies and automatic runtime settings.
 *
 * <p>Use {@code MemorySize} for configuration and {@code MutableMemorySize}
 * for calculations. Pass the immutable snapshot returned by {@code toImmutable()} to builders.
 * {@code Automatic} requests a preset value where supported, while
 * {@code MemorySize.UNLIMITED} removes a supported budget ceiling.
 */
@NullMarked
package com.smushytaco.argonlane.memory;

import org.jspecify.annotations.NullMarked;
