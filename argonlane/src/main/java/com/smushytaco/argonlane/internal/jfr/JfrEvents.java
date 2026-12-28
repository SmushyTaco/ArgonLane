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

package com.smushytaco.argonlane.internal.jfr;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import jdk.jfr.*;
import org.jspecify.annotations.Nullable;

/** Lazily linked Flight Recorder implementation. Each event has an explicit payload allowlist. */
final class JfrEvents {
    private static final String PREFIX = "com.smushytaco.argonlane.";

    private JfrEvents() {}

    /** Checking initialization lets inactive applications avoid starting the recorder. */
    static boolean initialized() {
        return FlightRecorder.isInitialized();
    }

    @Category("ArgonLane")
    @Name(PREFIX + "Operation")
    @Label("Argon2 computation")
    @Description("Computation through workspace release and recycling. Success indicates completion, not password validity.")
    @Enabled(false)
    @StackTrace(false)
    static final class Operation extends Event implements Events.Timer {
        static final EventType TYPE = EventType.getEventType(Operation.class);

        @Label("Algorithm") final String algorithm;
        @Label("Version") final int version;
        @Label("Requested memory (KiB)") final long memoryKiB;
        @Label("Logical workspace") @DataAmount final long workspaceBytes;
        @Label("Incremental budget charge") @DataAmount final long chargedBytes;
        @Label("Passes") final long iterations;
        @Label("Lanes") final int parallelism;
        @Label("Block fill") final boolean fillMemory;
        @Label("Completed") boolean success;

        Operation(Argon2Parameters parameters, boolean fill, long charge) {
            algorithm = parameters.algorithm().phcName();
            version = parameters.version().number();
            memoryKiB = parameters.memory().toKiB();
            workspaceBytes = Access.workspaceBytes(parameters);
            chargedBytes = charge;
            iterations = parameters.iterations();
            parallelism = parameters.parallelism();
            fillMemory = fill;
        }

        @Override
        public void finish(boolean completed) {
            end();
            success = completed;
            if (shouldCommit()) commit();
        }
    }

    @Category("ArgonLane")
    @Name(PREFIX + "QueueWait")
    @Label("Admission queue wait")
    @Enabled(false)
    @StackTrace(false)
    static final class QueueWait extends Event implements Events.Timer {
        static final EventType TYPE = EventType.getEventType(QueueWait.class);

        @Label("Depth at enqueue") final int queueDepth;
        @Label("Admitted") boolean admitted;

        QueueWait(int depth) {
            queueDepth = depth;
        }

        @Override
        public void finish(boolean success) {
            end();
            admitted = success;
            if (shouldCommit()) commit();
        }
    }

    @Category("ArgonLane")
    @Name(PREFIX + "Rejection")
    @Label("Admission rejection")
    @Enabled(false)
    @StackTrace(false)
    static final class Rejection extends Event {
        static final EventType TYPE = EventType.getEventType(Rejection.class);

        @Label("Reason") final String reason;
        @Label("Requested workspace") @DataAmount final long workspaceBytes;
        @Label("Requested budget charge") @DataAmount final long chargedBytes;
        @Label("Admission time") @Timespan final long admissionTime;
        @Label("Time in queue") @Timespan final long queueTime;

        Rejection(FailureReason reason, long bytes, long charge, long elapsed, long queued) {
            this.reason = reason.name();
            workspaceBytes = bytes;
            chargedBytes = charge;
            admissionTime = elapsed;
            queueTime = queued;
        }
    }

    @Category("ArgonLane")
    @Name(PREFIX + "Failure")
    @Label("Operational failure")
    @Enabled(false)
    @StackTrace(false)
    static final class Failure extends Event {
        static final EventType TYPE = EventType.getEventType(Failure.class);

        @Label("Stage") final String stage;
        @Label("Reason") final String reason;

        Failure(FailureStage stage, FailureReason reason) {
            this.stage = stage.name();
            this.reason = reason.name();
        }
    }

    @Category("ArgonLane")
    @Name(PREFIX + "Workspace")
    @Label("Workspace lifecycle")
    @Enabled(false)
    @StackTrace(false)
    static final class Workspace extends Event {
        static final EventType TYPE = EventType.getEventType(Workspace.class);

        @Label("Action") final String action;
        @Label("Capacity") @DataAmount final long workspaceBytes;
        @Label("Owned allocation") @DataAmount final long allocationBytes;
        @Label("Lock policy") final String lockPolicy;
        @Label("Pages locked during use") final boolean locked;

        Workspace(Events.Action action, long bytes, long allocation, MemoryLock policy, boolean locked) {
            this.action = action.name();
            workspaceBytes = bytes;
            allocationBytes = allocation;
            lockPolicy = policy.name();
            this.locked = locked;
        }
    }

    @Category("ArgonLane")
    @Name(PREFIX + "NativeLoad")
    @Label("Native bridge initialization")
    @Enabled(false)
    @StackTrace(false)
    static final class NativeLoad extends Event implements Events.Timer {
        static final EventType TYPE = EventType.getEventType(NativeLoad.class);

        @Label("Target") final String platform;
        @Label("Expected ABI") final int abiVersion;
        @Label("Loaded") boolean success;

        NativeLoad(String platform, int abi) {
            this.platform = platform;
            abiVersion = abi;
        }

        @Override
        public void finish(boolean completed) {
            end();
            success = completed;
            if (shouldCommit()) commit();
        }
    }

    static Events.@Nullable Timer operation(Argon2Parameters parameters, boolean fill, long charge) {
        if (!Operation.TYPE.isEnabled()) return null;
        var event = new Operation(parameters, fill, charge);
        event.begin();
        return event;
    }

    static Events.@Nullable Timer queueWait(int depth) {
        if (!QueueWait.TYPE.isEnabled()) return null;
        var event = new QueueWait(depth);
        event.begin();
        return event;
    }

    static Events.@Nullable Timer nativeLoad(String platform, int abi) {
        if (!NativeLoad.TYPE.isEnabled()) return null;
        var event = new NativeLoad(platform, abi);
        event.begin();
        return event;
    }

    static void workspace(Events.Action action, long bytes, long allocation, MemoryLock policy, boolean locked) {
        if (Workspace.TYPE.isEnabled()) new Workspace(action, bytes, allocation, policy, locked).commit();
    }

    static void rejection(FailureReason reason, long bytes, long charge, long elapsed, long queued) {
        if (Rejection.TYPE.isEnabled()) new Rejection(reason, bytes, charge, elapsed, queued).commit();
    }

    static void failure(FailureStage stage, FailureReason reason) {
        if (Failure.TYPE.isEnabled()) new Failure(stage, reason).commit();
    }
}
