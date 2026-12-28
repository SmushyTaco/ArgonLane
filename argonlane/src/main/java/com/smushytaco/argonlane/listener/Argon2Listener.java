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

package com.smushytaco.argonlane.listener;

import com.smushytaco.argonlane.report.AdmissionFailureReport;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;

import java.util.List;
import java.util.function.Consumer;

/**
 * Receives nonsecret telemetry outside the admission monitor, after any slot is released.
 * Nested operations on a runtime already delivering a callback in the current scope
 * still update statistics but skip listener dispatch. Other runtimes report normally.
 * Callbacks from independent operations may run concurrently.
 */
public interface Argon2Listener {
    /**
     * Chains observers in registration order. A runtime exception from one observer does not
     * prevent the remaining observers from receiving the report. After dispatch, a single
     * failure is rethrown unchanged. Multiple failures are reported in a fresh runtime
     * exception with the first as its cause and the rest suppressed in registration order.
     * The composite never modifies exceptions thrown by observers.
     *
     * @param listeners thread-safe observers
     * @return an immutable composite
     */
    static Argon2Listener combine(Argon2Listener... listeners) {
        var copy = List.of(listeners);
        return new Argon2Listener() {
            @Override
            public void onCompleted(OperationReport report) {
                notifyAllObservers(copy, observer -> observer.onCompleted(report));
            }

            @Override
            public void onAdmissionFailure(AdmissionFailureReport report) {
                notifyAllObservers(copy, observer -> observer.onAdmissionFailure(report));
            }

            @Override
            public void onRejected(RejectionReport report) {
                notifyAllObservers(copy, observer -> observer.onRejected(report));
            }
        };
    }

    private static void notifyAllObservers(List<Argon2Listener> observers,
            Consumer<Argon2Listener> action) {
        RuntimeException first = null;
        RuntimeException aggregate = null;
        for (var observer : observers) {
            try {
                action.accept(observer);
            } catch (RuntimeException failure) {
                if (first == null) first = failure;
                else {
                    if (aggregate == null)
                        aggregate = new RuntimeException("Multiple Argon2 listeners failed", first);
                    aggregate.addSuppressed(failure);
                }
            }
        }
        if (aggregate != null) throw aggregate;
        if (first != null) throw first;
    }

    /**
     * Reports a completed or failed admitted operation.
     *
     * @param report nonsecret operation details
     */
    default void onCompleted(OperationReport report) {}

    /**
     * Reports an operational failure before admission, including eviction for a reservation.
     * The same request does not trigger a rejection or completion callback.
     *
     * @param report nonsecret failure details
     */
    default void onAdmissionFailure(AdmissionFailureReport report) {}

    /**
     * Reports a rejected operation.
     *
     * @param report nonsecret operation details
     */
    default void onRejected(RejectionReport report) {}
}
