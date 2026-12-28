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

import com.smushytaco.argonlane.Argon2Runtime;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;

import java.util.ArrayList;
import java.util.List;
import java.util.function.ToDoubleFunction;

/** Owns only the runtime gauges this context added to a possibly shared registry. */
final class RuntimeGauges implements AutoCloseable {
    private final MeterRegistry registry;
    private final Argon2Runtime runtime;
    private final List<Gauge> owned = new ArrayList<>();

    RuntimeGauges(MeterRegistry registry, Argon2Runtime runtime) {
        this.registry = registry;
        this.runtime = runtime;
    }

    void register() {
        synchronized (registry) {
            register("argonlane.cache.idle", r -> r.workspaceCacheStats().idleWorkspaces());
            register("argonlane.cache.charged.bytes", r -> r.workspaceCacheStats().chargedMemory().toBytes());
            register("argonlane.cache.hits", r -> r.workspaceCacheStats().hits());
            register("argonlane.cache.misses", r -> r.workspaceCacheStats().misses());
            register("argonlane.cache.unused", r -> r.workspaceCacheStats().unusedCheckouts());
            register("argonlane.cache.evictions", r -> r.workspaceCacheStats().evictions());
            register("argonlane.queued", r -> r.statistics().queuedOperations());
            register("argonlane.active", r -> r.statistics().activeOperations());
            register("argonlane.memory.bytes", r -> r.statistics().workspaceSize().toBytes());
            register("argonlane.memory.charged.bytes", r -> r.statistics().chargedMemory().toBytes());
        }
    }

    private void register(String name, ToDoubleFunction<Argon2Runtime> value) {
        var existing = registry.getMeters();
        if (existing.stream().anyMatch(m -> m.getId().getName().equals(name)
                && m.getId().getTags().isEmpty())) return;
        var gauge = Gauge.builder(name, runtime, value).register(registry);
        if (existing.stream().noneMatch(m -> m == gauge)) owned.add(gauge);
    }

    @Override
    public void close() {
        synchronized (registry) {
            for (var gauge : owned)
                if (registry.getMeters().stream().anyMatch(m -> m == gauge)) registry.remove(gauge);
            owned.clear();
        }
    }
}
