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

package com.smushytaco.argonlane.lowlevel;

import com.smushytaco.argonlane.internal.runtime.WorkspaceIndex;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.util.function.Consumer;

/** Test-only access to workspace state for cross-package lifecycle assertions. */
@NullMarked
public final class WorkspaceFixture {
    private WorkspaceFixture() {}

    /** Exposes an idle segment to observe cleanup after the owner is collected. */
    public static MemorySegment idle(Argon2Workspace space) { return space.idle(); }

    /** Keeps an allocation occupied for the duration of a test callback. */
    public static void use(Argon2Workspace space, Consumer<MemorySegment> task) { space.use(task); }

    /** Simulates private disposal after verified erasure. */
    public static void closeErased(Argon2Workspace space) { space.closeErased(); }

    /** Simulates an elapsed idle interval without sleeping. */
    public static void age(Argon2Workspace space, long nanos) { space.cachedAt -= nanos; }

    /** Reads the last return time for the idle timeout tests. */
    public static long cachedAt(Argon2Workspace space) { return space.cachedAt; }

    /** Observes lazy attachment and reuse of the cache index link. */
    public static WorkspaceIndex.@Nullable Link link(Argon2Workspace space) { return space.cacheLink; }
}
