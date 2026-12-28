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

package com.smushytaco.argonlane.internal;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.invoke.MethodHandles;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** Checks that ordinary classpath clients cannot borrow or replace core adapters. */
@NullMarked
final class AccessTest {
    @Test
    void unrelatedLookupsCannotBorrowAdapters() {
        var lookup = MethodHandles.lookup();
        for (var slot : List.of(Access.ENGINE, Access.MEMORY, Access.TAG_COPY, Access.SALTS,
                Access.RECORDS, Access.WRITES, Access.PLANS)) {
            assertThrows(IllegalAccessError.class, () -> slot.get(lookup));
        }
    }

    @Test
    void onlyTheOwnerCanBindAnAdapter() {
        var lookup = MethodHandles.lookup();
        Access.Plans unexpected = (_, _, _, _, _, _, _) -> {
            throw new AssertionError("Unexpected plan factory");
        };
        assertThrows(IllegalStateException.class, () -> Access.PLANS.bind(lookup, unexpected));
    }
}
