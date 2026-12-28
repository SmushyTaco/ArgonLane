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

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.exception.NativeExecutionException;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Checks reporting when both cleaner registration and the fallback release fail. */
@NullMarked
class RegistrationFailureTest {
    /** A failed native release must never replace an unchecked registration failure. */
    @Test
    void retainsUncheckedFailuresAndAvoidsSelfSuppression() {
        var primary = new IllegalStateException();
        var cleanup = new AssertionError();
        assertSame(primary, Native.registrationFailure(primary, primary));
        assertSame(primary, Native.registrationFailure(primary, cleanup));
        assertArrayEquals(new Throwable[]{cleanup}, primary.getSuppressed());
    }

    /** A registration error escapes unwrapped after recording the failed release. */
    @Test
    @SuppressWarnings("ThrowableNotThrown")
    void propagatesTheOriginalError() {
        var fatal = new AssertionError();
        var cleanup = new IllegalStateException();
        assertSame(fatal, assertThrows(AssertionError.class, () -> Native.registrationFailure(fatal, cleanup)));
        assertArrayEquals(new Throwable[]{cleanup}, fatal.getSuppressed());
    }

    /** Only the sanitized exception and its cleanup diagnostic cross the native boundary. */
    @Test
    void attachesCleanupToTheTranslatedException() {
        var checked = new NoSuchMethodException("private detail");
        var cleanup = new IllegalStateException();
        var failure = assertInstanceOf(NativeExecutionException.class, Native.registrationFailure(checked, cleanup));
        assertEquals(FailureReason.NATIVE_CALL, failure.reason());
        assertNull(failure.getCause());
        assertArrayEquals(new Throwable[]{cleanup}, failure.getSuppressed());
        assertEquals(0, checked.getSuppressed().length);
    }
}
