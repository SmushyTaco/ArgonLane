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

package com.smushytaco.argonlane.internal.migration.bridge;

import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.PasswordMigration;

import java.lang.invoke.MethodHandles;

/** Shared text validation for strict encoding and Spring migration preflight. */
public final class PasswordText {
    private PasswordText() {}

    // Plain Unicode scans must not initialize the migration engine.
    private static final class Routed {
        private static final Access.RoutedText MIGRATION_ACCESS = Access.ROUTED_TEXT.get(MethodHandles.lookup());
    }

    /**
     * Validates a private Spring copy once, before parsing or invoking an encoder.
     * Exceptions raised by the migration itself propagate unchanged.
     * @param migration selected ArgonLane route
     * @param chars private, stable input cleared by the caller on return
     * @param stored unprefixed PHC record
     * @return authentication failure for malformed input, otherwise the route result
     */
    public static MigrationResult verifyAndMigrate(PasswordMigration migration, char[] chars, String stored) {
        long bytes = scan(chars);
        return bytes < 0 ? MigrationResult.failed() : Routed.MIGRATION_ACCESS.verify(migration, chars, stored, bytes);
    }

    /**
     * Validates UTF-16 without catching exceptions from user callbacks.
     * @param chars private copy of the supplied password
     * @return whether every surrogate belongs to a valid pair
     */
    public static boolean wellFormed(char[] chars) {
        return scan(chars) >= 0;
    }

    /**
     * Validates UTF-16 and sizes UTF-8 storage in one pass without encoding the password.
     * @param chars password characters
     * @return exact encoded byte count
     * @throws MalformedPasswordException for an unpaired surrogate
     */
    public static long utf8Length(char[] chars) {
        long length = scan(chars);
        if (length < 0) throw new MalformedPasswordException();
        return length;
    }

    /** A negative result distinguishes malformed text from a valid empty input. */
    private static long scan(char[] chars) {
        long size = 0;
        int i = 0;
        while (i < chars.length) {
            char c = chars[i++];
            if (c < 0x80) size++;
            else if (c < 0x800) size += 2;
            else if (!Character.isSurrogate(c)) size += 3;
            else {
                if (i == chars.length || !Character.isSurrogatePair(c, chars[i]))
                    return -1;
                i++;
                size += 4;
            }
        }
        return size;
    }
}
