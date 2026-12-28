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

package com.smushytaco.argonlane.boot;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.Ordered;

import java.util.ArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/** Checks listener selection and Spring ordering. */
@NullMarked
class ListenerTest {
    private final ApplicationContextRunner runner = BootFixture.contextRunner();

    @Test
    void absentOrSingleListenerAvoidsCompositeDispatch() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        try (var defaults = Argon2Runtime.builder().workerThreads(1).build()) {
            enabled.run(ctx -> assertThat(ctx.getBean(Argon2Runtime.class).listener()).isSameAs(defaults.listener()));
            enabled.withPropertyValues("argonlane.metrics.enabled=true")
                    .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                    .run(ctx -> {
                        assertThat(ctx.getBean(Argon2Runtime.class).listener()).isSameAs(defaults.listener());
                        ctx.getBean(Argon2.class).toBuilder().memory(MemorySize.ofKiB(64)).build().hash(new byte[]{1});
                        assertThat(ctx.getBean(SimpleMeterRegistry.class).get("argonlane.total")
                                .tag("success", "true").timer().count()).isOne();
                    });
        }
        var single = new Argon2Listener() {};
        enabled.withBean(Argon2Listener.class, () -> single)
                .run(ctx -> assertThat(ctx.getBean(Argon2Runtime.class).listener()).isSameAs(single));
    }

    @Test
    void observersRunInSpringOrderEvenAfterAnEarlierFailure() {
        var calls = new ArrayList<Integer>();
        class Observer implements Argon2Listener, Ordered {
            private final int order;
            Observer(int order) { this.order = order; }
            @Override public int getOrder() { return order; }
            @Override public void onCompleted(OperationReport report) {
                calls.add(order);
                if (order == 1) throw new IllegalStateException("test observer");
            }
        }
        runner.withPropertyValues("argonlane.enabled=true")
                .withBean("later", Argon2Listener.class, () -> new Observer(2))
                .withBean("first", Argon2Listener.class, () -> new Observer(1))
                .run(ctx -> {
                    ctx.getBean(Argon2.class).toBuilder().memory(MemorySize.ofKiB(64)).build().hash(new byte[]{1});
                    assertThat(calls).containsExactly(1, 2);
                });
    }
}
