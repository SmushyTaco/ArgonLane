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

import com.smushytaco.argonlane.platform.MemoryLockResult;
import com.smushytaco.argonlane.platform.MemoryLockStatus;

import static com.smushytaco.argonlane.platform.MemoryLockStatus.*;

/** Translates the private bridge's Win32 or target-specific errno values at the call site. */
final class LockErrors {
    private LockErrors() {}

    static MemoryLockResult classify(String platform, int code) {
        if (code == 0) return MemoryLockResult.SUCCESS;
        if (code == -3) return new MemoryLockResult(EXTERNAL_CHANGE, 0);
        var status = platform.startsWith("windows-") ? windows(code) : unix(platform, code);
        return new MemoryLockResult(status, Math.max(0, code));
    }

    private static MemoryLockStatus windows(int code) {
        return switch (code) {
            case 5, 1314 -> PERMISSION_DENIED;
            case 1453, 1816 -> QUOTA_EXCEEDED;
            case 8, 14, 1450, 1455 -> INSUFFICIENT_MEMORY;
            case 50, 120 -> UNSUPPORTED;
            default -> FAILED;
        };
    }

    private static MemoryLockStatus unix(String platform, int code) {
        boolean linux = platform.startsWith("linux-");
        if (code == 1 || code == 13) return PERMISSION_DENIED;
        if (code == 12 || code == (linux ? 11 : 35)) return INSUFFICIENT_MEMORY;
        if (linux ? code == 38 || code == 95 : code == 45 || code == 78
                || (platform.startsWith("macos-") && code == 102)) return UNSUPPORTED;
        return FAILED;
    }
}
