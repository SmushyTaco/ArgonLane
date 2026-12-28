# Diagnostics and errors

[API guide](API.md) | [Memory lock diagnostics](memory-locking.md#understanding-a-diagnostic-snapshot)

## Native diagnostics and runtime inspection

Choose the call that answers your question.

| Question | API |
| --- | --- |
| Can the native bridge load and pass validation? | `Argon2Runtime.isAvailable()` |
| Why did loading fail, or can the bridge lock a test page? | `Argon2Runtime.diagnostics()` returns `NativeDiagnostics` |
| What host, bridge versions and worker count does my runtime use? | `runtime.runtimeInfo()` returns `RuntimeInfo` |

The first two calls work without a runtime. A runtime already has a loaded bridge, so its information snapshot skips loading and page-lock checks.

```java
var report = Argon2Runtime.diagnostics();
if (!report.available()) {
    throw new IllegalStateException(report.platform() + " " + report.failureReason().orElseThrow());
}
```

The diagnostic call attempts bridge initialization without creating a worker pool. It distinguishes project target support, module native access, missing resources, integrity and ABI failures. The version fields describe the expected contract. `memoryLockSupported()` indicates that the loaded bridge provides the operation. `memoryLockAvailable()` reports the result of a temporary lock and unlock of one page. If allocation of the probe page fails, `memoryLockAvailable()` returns false and the bridge remains available. Quotas can still prevent locking an entire workspace. Check `isLocked()` on the actual workspace or blocks.

For an existing runtime, the following Java and Kotlin examples read the same configured worker count. The count covers all worker groups.

```java
RuntimeInfo info = runtime.runtimeInfo();
int workers = info.workerThreads();
```

```kotlin
val info = runtime.runtimeInfo()
val workers = info.workerThreads
```

## Java Flight Recorder

The core module has an optional dependency on `jdk.jfr`. Include it in a custom runtime image and resolve it with `--add-modules jdk.jfr` when needed. The library also runs without this module. All six events default to disabled with stack traces off. Enable them by name under `com.smushytaco.argonlane.` or use [the supplied profile](argonlane.jfc).

| Event | Interpretation |
| --- | --- |
| `NativeLoad` | Times each attempt to initialize the native bridge, including retries. Reports the normalized target, expected ABI and success. Start recording before the first load to see it. |
| `Operation` | Starts at computation after any key lookup and ends after workspace release and recycling, before listener dispatch. A disposal failure records unsuccessful completion. Reports the algorithm, version, requested KiB, logical workspace bytes, incremental charged bytes, passes, lanes, block-fill mode and completion. A wrong password can complete successfully. Verification that stops before computation produces no operation. |
| `QueueWait` | Times a request that actually entered the queue. Depth is captured at insertion and includes this request. The admission flag distinguishes successful waits from abandoned waits. |
| `Rejection` | Records the admission reason, requested workspace bytes, requested incremental charge, elapsed admission time and the actual queue time. An immediate reservation failure reports zero time. A queue timeout can generate both a wait and a rejection. |
| `Failure` | Records the stage and reason of a classified operational error, including cleanup during admission, native load errors and pepper provider failures. A failed eviction emits no capacity rejection. Ordinary input validation errors do not generate this event. |
| `Workspace` | Reports logical capacity, owned allocation bytes, page-lock policy and lock status on allocation (`ALLOCATE`), wrapping caller storage (`WRAP`), subsequent use (`REUSE`), private reuse transitions (`CACHE`, `HIT`, `UNUSED`, `EVICT`) and close (`RELEASE`). Closing a wrapper leaves ownership with the caller. |

To attach to a running JVM, use `jcmd <pid> JFR.start settings=/path/to/argonlane.jfc duration=60s filename=argonlane.jfr`. For busy services, raise the duration thresholds for `Operation`, `QueueWait` or `NativeLoad`, or disable high-volume workspace events. The Kotlin, JCA and Spring adapters share the core instrumentation.

Event fields exclude passwords, salts, peppers, key identifiers, associated data, PHC strings, output bytes, addresses, file paths, exception messages and match results. Treat recordings as operational data. JFR can still capture thread names, timing and unrelated JVM events.

For GraalVM 25.0 Native Image on Linux and macOS, build with `--enable-monitoring=jfr` and pass the startup recording option to the executable. Windows Native Image on that release runs without JFR. Use the GraalVM JVM for recording on Windows.

## Native bridge contract

The [private C ABI](../argonlane-native/src/abi.txt) includes in-place native erasure (`al_zeroize`) alongside general verification (`al_verify`) and variable-size two-tag staging (`al_verify_packed`). Use matching Java and native builds. The loader checks each packaged SHA-256 digest, ABI version, RustCrypto version and block alignment. Rust supplies derivation, block filling, worker pools, page locking, comparison and cleanup. It allocates unlocked private workspaces on all ten targets when pooling is off. Java controls admission, memory budgets, lifetime, PHC parsing and formatting. A mismatching tag is a completed operation. Allocation and execution errors retain their distinct failure reasons. The native tests also verify the PHC vector with RustCrypto's password-hash and KDF traits. Production enables parallel execution and zeroization. The bridge catches unwinding panics. A process abort cannot be caught.
