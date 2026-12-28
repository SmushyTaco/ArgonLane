# Runtime and resource management

[API guide](API.md) | [Diagnostics and errors](diagnostics.md) | [Memory sizes](memory.md) | [Memory locking](memory-locking.md)

```java
try (var runtime = Argon2Runtime.builder()
        .workerThreads(4)
        .maxConcurrentOperations(2)
        .maxQueuedOperations(8)
        .admissionTimeout(Duration.ofMillis(250))
        .workspaceMemoryLock(MemoryLock.OFF)
        .build()) {
    var engine = Argon2.builder().runtime(runtime).build();
    var hash = engine.hash(password);
}
```

`Argon2Runtime.defaultWorkerThreads()` returns the smaller of four and the processor count visible to the JVM. Java, Kotlin and Spring Boot use this default unless you specify the worker count or opt into sustained load. `Argon2Runtime.shared()` uses a library-managed pool. The shared instance uses a workspace budget of 256 MiB plus 126 bytes, at most two concurrent operations, up to four workers and a finite queue. `builder().build()` creates an application-owned closeable pool. The builder also accepts `listener(Argon2Listener)`. `workerThreads` caps total Rayon workers in the pool. `parallelism` is the encoded number of Argon2 lanes. Changing worker count leaves derived keys unchanged. Changing lanes changes them. No process-wide Rayon configuration. A shared pool avoids multiplying thread counts at server load.

## Admission and private workspace reuse

The runtime can retain up to four detached admission queue entries. Each contains a signal and a byte charge, with no passwords, outputs or application callbacks. Only the successful waiter can recycle its entry after leaving the queue. Recycling clears the charge and any pending signal. Timeouts, interruptions and shutdown discard the affected entries. The configured queue length, memory checks and scheduling order still apply on every admission.

Close every secret, workspace, view and block owner deterministically. A cleaner provides a last resort for unreachable owned allocations, including cached scratch. It attempts to erase the region, unlock locked pages, close storage and return any outstanding charge to a live runtime. Collection has no deadline. A parent reclaims an unreachable view on its next storage access, erasing only the leased prefix. Wrapped storage remains the caller’s responsibility.

Closing the borrowed shared runtime is a no-op. When unloading an application, stop new traffic and call `Argon2Runtime.shutdownShared()` or Kotlin's `shutdownSharedRuntime()`. This rejects queued work, drains active operations and joins the native workers. Existing engines keep the retired runtime and reject new work. The next shared lookup can create a fresh instance. A JVM cleaner provides a fallback for unreachable worker groups. Its timing depends on garbage collection.

The default `WorkerScheduling.SHARED` lets one request use the available workers. The opt-in `sustainedLoad()` preset isolates concurrent operations in equal worker groups. `Argon2Runtime.sustainedLoadWorkerThreads()` selects eight workers when the JVM sees at least eight processors and uses the ordinary default otherwise. The JVM may count logical CPUs. Set a worker count, scheduling mode or concurrency limit on either side of the preset. Explicit settings always win in Java and Kotlin.

`Argon2Runtime.sustainedLoadSlots(int)` selects four slots for multiples of four starting at eight, two slots for other even counts and one per worker for odd counts. For a large odd pool, set a smaller divisor explicitly to limit concurrency. Automatic slots follow the final worker count. Both `sustainedLoad().workerThreads(6)` and `workerThreads(6).sustainedLoad()` give two groups of three. Changing the worker count to eight via `toBuilder()` recalculates four slots unless you set an explicit slot count. Isolated scheduling requires the worker count to be divisible by the slot count. For example, `workerThreads(8).sustainedLoad().maxConcurrentOperations(2)` assigns four workers to each of two requests. The preset enables private workspace pooling and budgets for four aligned 64 MiB workspaces regardless of the number of slots. The ordinary budget covers two workspaces at the default 128 MiB verification ceiling. An explicit budget wins whether set before or after `sustainedLoad()`. Queue capacity, admission timeout and hashing parameters stay the same. Unless overridden, the idle count follows the final admission slot count and the idle memory ceiling follows the total budget. These automatic limits continue to track changes in a copied Java builder. Explicit pooling and cache settings take precedence whether applied before or after the preset.

In Java and Kotlin, `sustainedLoad(true)` is equivalent to `sustainedLoad()`. Use `sustainedLoad(false)` to restore ordinary defaults. The last preset selection wins. Explicit overrides survive either change. For example, `runtime.toBuilder().sustainedLoad(false).build()` in Java and `runtime.copy { sustainedLoad(false) }` in Kotlin create an independently owned runtime. Close the copy after use. In Spring Boot, set `argonlane.runtime.sustained-load=false` for ordinary defaults.

## Resetting individual runtime settings

Import `com.smushytaco.argonlane.memory.Automatic.AUTOMATIC` with a Java static import or a regular Kotlin import. Pass `AUTOMATIC` to any of these eight setters to clear just that override. `MemorySize.AUTOMATIC` remains an alias for the same enum constant.

| Java builder or Kotlin DSL | Ordinary default | Sustained-load default |
| --- | --- | --- |
| `workerThreads(AUTOMATIC)` | `defaultWorkerThreads()` | `sustainedLoadWorkerThreads()` |
| `workerScheduling(AUTOMATIC)` | Shared | Isolated |
| `maxConcurrentOperations(AUTOMATIC)` | Two slots | `sustainedLoadSlots(finalWorkerCount)` |
| `workspaceMemoryBudget(AUTOMATIC)` | Two aligned 128 MiB workspaces | Four aligned 64 MiB workspaces |
| `workspacePooling(AUTOMATIC)` | Disabled | Enabled |
| `maxCachedWorkspaces(AUTOMATIC)` | Two workspaces | Final slot count |
| `maxCachedMemory(AUTOMATIC)` | Two aligned 64 MiB workspaces | Final workspace memory budget |
| `memoryLockAllowance(AUTOMATIC)` | Combined enabled locking budgets | Combined enabled locking budgets |

The last value for each setting wins. An automatic setting follows the final configuration, including changes made through `toBuilder()`. Resetting pooling preserves both cache limits and the idle timeout. To restore both cache limits, call both setters.

```java
import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;

// In a method with an existing runtime
try (var resized = runtime.toBuilder().sustainedLoad().workerThreads(8)
        .workerScheduling(AUTOMATIC).maxConcurrentOperations(AUTOMATIC)
        .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC).build()) {
    // Four slots, each with two workers. The original runtime is unchanged.
}
```

An eight-worker preset gives each of four requests two workers, even if only one request is active. Compare shared scheduling for intermittent work. With locking off, the sustained preset fits all four default workspaces and can retain them when idle. An explicit 256 MiB limit fits only three. The ordinary runtime budgets for two concurrent 128 MiB verifications. An explicit 256 MiB cap falls 126 bytes short of admitting both at once with locking off.

| Automatic limit | Locking off | Best-effort or required locking |
| --- | --- | --- |
| Ordinary runtime budget | 256 MiB + 126 B | 256 MiB + 131,070 B |
| Ordinary cache ceiling if enabled | 128 MiB + 126 B | 128 MiB + 131,070 B |
| Sustained runtime budget | 256 MiB + 252 B | 256 MiB + 262,140 B |
| Sustained cache ceiling | Final runtime budget | Final runtime budget |

Automatic workspace limits use the final workspace locking policy, including when changing it on `toBuilder()`. Explicit limits remain fixed. The ordinary cache and sustained preset use the 64 MiB write profile. Only the ordinary runtime budget uses the 128 MiB verification ceiling. Changing a verification policy, worker count or concurrency limit does not resize the automatic memory budgets. For an exact custom budget, [calculate the workspace charge](#sizing-a-workspace-budget) for your parameters and multiply by the number of allocations you want to fit.

Use these `Argon2Runtime` methods to get a `MemorySize` for a given `MemoryLock` before building a runtime. Configuring the limit does not allocate a workspace.

| Previous whole-MiB constant | Replacement |
| --- | --- |
| `DEFAULT_MEMORY_MIB` | `Argon2Runtime.defaultWorkspaceMemoryBudget(lock)` |
| `SUSTAINED_LOAD_MEMORY_MIB` | `Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(lock)` |
| `DEFAULT_MAX_CACHED_MEMORY_MIB` | `Argon2Runtime.defaultMaxCachedMemory(lock)` |

The private cache returns the oldest unexpired workspace of exactly the requested size. Eviction and idle expiration follow global return order across sizes. A large cache can build a size index on demand when the oldest entry cannot satisfy a request. Raising the configured limit alone does not allocate an index. A single eviction needs no list or array. For multiple evictions the runtime counts the oldest entries needed and reserves batch storage before removing any of them. Disposal happens outside the admission lock. The index holds bookkeeping references only and does not change workspace charges, wiping or expiration.

Workspace reuse keeps allocated native pages between calls. Ordinary derivation erases the scratch contents before reuse. Each operation computes a new result and pays the full hashing cost. Reuse can avoid repeated native allocations, page faults and deallocation. For explicit control, lease one `Argon2Workspace` per simultaneous caller and close each when finished. With `workspacePooling(true)` the runtime manages its private workspaces and counts both live and idle storage against the budget. The low-level `fillMemory` operation deliberately exposes blocks to the caller and requires clearing or closing them.

```java
try (var runtime = Argon2Runtime.builder().workerThreads(8).sustainedLoad().build()) {
    // Share this runtime for the lifetime of the service.
}
```

```kotlin
argon2Runtime {
    workerThreads = 8
    sustainedLoad()
}.use { runtime ->
    check(runtime.workerThreads == 8)
    check(runtime.workerScheduling == WorkerScheduling.ISOLATED)
    check(runtime.maxConcurrentOperations == 4)
}
```

Import `com.smushytaco.argonlane.kotlin.*` and `com.smushytaco.argonlane.config.WorkerScheduling` for this example. Kotlin's read-only runtime properties reflect the resolved settings, including preset defaults. Read `runtime.maxQueuedOperations` for the queue capacity and `runtime.queuedOperations` for the current number waiting. `runtime.admissionTimeout` returns the maximum wait as a `java.time.Duration`.

Under `argonlane.runtime` in Boot, set `worker-threads=8` and `sustained-load=true` for the same configuration. Omit `max-concurrent-operations` to size slots from the configured worker count. Omit `workspace-memory-budget` and the pooling and cache settings to accept the preset. Set `workspace-pooling=false` to keep isolated scheduling and release scratch after each operation. The [scheduling benchmarks](benchmarks.md#scheduling-comparison) cover both single-client and concurrent measurements.

## Choosing a worker scheduling mode

`SHARED` lets admitted operations draw from one pool of native workers. `ISOLATED` divides `workerThreads` evenly among `maxConcurrentOperations` slots at build time. Each group needs at least one worker. An operation leases one group until completion, including time spent opening keys. It cannot borrow workers from idle groups. Neither mode changes the Argon2 lane count or the encoded hash.

Select `workerScheduling(WorkerScheduling.ISOLATED)` on the Java builder, `workerScheduling = WorkerScheduling.ISOLATED` in the Kotlin DSL or `argonlane.runtime.worker-scheduling=isolated` in Spring Boot.

**A free worker group does not guarantee admission.** All groups share one queue, workspace budget and cache. Consider four workers, two slots and an 80 MiB budget. Each group has two workers. With workspace locking off, four Argon2 lanes and no other reservations, each workspace below costs its requested size plus 63 bytes for alignment.

| Requested workspaces | Combined charge | Can both run together? |
| --- | --- | --- |
| 32 MiB and 32 MiB | 64 MiB + 126 bytes | Yes, one group per operation |
| 32 MiB and 64 MiB | 96 MiB + 126 bytes | No, only one group can run |
| 64 MiB and 64 MiB | 128 MiB + 126 bytes | No, only one group can run |

In this workload a 64 MiB request runs alone with at most two workers. Adding slots at the same worker count makes each group smaller. It leaves the memory limit unchanged.

[Size the workspace budget](#sizing-a-workspace-budget) by adding `runtime.workspaceCharge(parameters)` for the operations you want to run together, accounting for any other reservations. If requests often run alone, try `SHARED` so they can use the full pool. Under sustained concurrency, `ISOLATED` can reduce tail latency. [Compare both modes](benchmarks.md#mixed-workspace-latency) with your expected mix of sizes and check queue time as well as execution time.

## Admission order and timeouts

New memory charges follow FIFO order even when a smaller operation could fit. If the oldest request lacks memory, calls using existing runtime reservations may take free execution slots in their own arrival order. Once the head fits, it has priority. An interrupted or expired head yields to the next waiter. Explicit reservations fail immediately with `RESERVATION_BLOCKED_BY_QUEUE` if they would otherwise fit but bypass a waiter. A reservation that cannot fit even after reclaiming idle storage reports `BUDGET_EXCEEDED`. Size the timeout for the number of clients and the slowest expected operation. The admission timeout ends once the request is admitted.

Secret lookup, derivation and key closure share one admission. A denied operation never calls `PepperKeyring.open`. Write planning can call `currentKeyId` before admission. Public selectors have their own fail-fast limit equal to `maxConcurrentOperations`. Local saturation reports `KEY_SELECTION_CAPACITY_EXCEEDED` through `ResourceLimitException`, or an admission deferral after authentication. Each live key-selection rejection counts once with zero workspace bytes. This includes `verifyAndAssess` after a successful match. Standalone metadata assessment leaves counters unchanged. Exceptions from the provider itself remain sanitized. Set separate deadlines for key service requests. An unknown ID completes a lookup without deriving a tag. Runtime counters cover the admitted operation, including key service time.

```java
try (var runtime = Argon2Runtime.builder()
        .workspaceMemoryBudget(Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF))
        .maxConcurrentOperations(4).workspacePooling(true)
        .build()) {
    var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(64)).build();
    var stored = engine.hash(password);
    boolean verified = engine.verify(password, stored);
    var cache = runtime.workspaceCacheStats();
}
```

Outside the sustained-load preset, pooling defaults to off. Enabling it directly allows two idle allocations. The default ceiling covers two aligned 64 MiB workspaces within the runtime budget. On a profile change the cache evicts the least recently returned entries first. A single allocation over the cache limit is discarded without evicting other entries on return. Allow for alignment when choosing both limits. Private scratch is reusable only after a successful ordinary derivation with a native wipe. Failed computations discard the allocation after Java cleanup. Caller workspaces and explicit block fills never enter the cache. Idle pages may stay locked until expiration, eviction or shutdown.

Each return starts a new 60-second idle interval for that workspace. To change it, use `workspaceIdleTimeout(Duration.ofSeconds(30))` in Java, `workspaceIdleTimeout = Duration.ofSeconds(30)` in the Kotlin DSL, or `argonlane.runtime.workspace-idle-timeout=30s` in Spring Boot. With pooling off the timeout has no effect. With pooling on, zero skips idle timestamps and timed expiration. Memory pressure and shutdown can still release cached workspaces. Negative durations and durations that overflow nanoseconds are rejected.

With a positive timeout, a virtual thread starts on the first cache insertion and releases expired storage even without further requests. Expiration prevents checkout after the deadline. Scheduling can delay physical disposal, and the runtime keeps the bytes charged until cleanup finishes. Closing the runtime waits for any in-progress disposal and reports the first deferred cleanup failure. In-use workspaces and explicit caller reservations never expire.

If the cache is empty when the timer checks it, the timer parks without a deadline while an admitted operation can still return cacheable storage. A return wakes the timer to use the oldest idle deadline. If the last eligible operation ends without returning a workspace, the timer wakes and retires. A failed admission also releases its eligibility. Caller-owned workspaces, queued requests and allocations above the cache ceiling do not keep an empty timer alive.

A checkout can take the last idle entry before the timer runs. The return signal is recorded under the same runtime lock as the decision to wait, so a notification arriving just before the timer parks still takes effect. A long checkout needs no periodic empty-cache checks. Shutdown wakes the timer even if a borrower is still working. The timer holds the runtime weakly and wakes on collection as well.

The Kotlin DSL and runtime extensions expose `workspacePooling`, `maxCachedWorkspaces`, `maxCachedMemory` and `workspaceIdleTimeout`. Read `runtime.workspaceCacheStats` for idle count, charge, hits, misses, unused checkouts and evictions, including expiration. Hits and misses count private derivation attempts when pooling is enabled. If a key is absent or a provider fails before computation, an untouched, previously erased allocation can return to the cache. This increments `unusedCheckouts()` without a hit or miss. A lookup that used no allocation changes none of those three counters.

During eviction and shutdown, the runtime attempts to release every detached workspace even if a release fails. The first failure remains primary. Later cleanup failures are available through `Throwable.getSuppressed()` in the order encountered. If an operation already failed, that failure stays primary.

See the [disposal and failure benchmarks](benchmarks.md#disposal-and-failure-handling) to measure cache bookkeeping and workspace release separately.

## Runtime configuration limits

| Setting | Inclusive range | Zero |
| --- | --- | --- |
| `workspaceMemoryBudget`, `maxCachedMemory` | Positive size, `AUTOMATIC` or `UNLIMITED` | Invalid |
| `memoryLockAllowance` | Positive size or `AUTOMATIC` | Invalid |
| `admissionTimeout` | 0 to `Long.MAX_VALUE` nanoseconds | Admit immediately or reject |
| `workspaceIdleTimeout` | 0 to `Long.MAX_VALUE` nanoseconds | Disable idle expiration |

The limits keep byte and nanosecond conversions within a signed Java `long`. The Java builder rejects a zero memory limit with `IllegalArgumentException` and reports unit conversion overflow with `ArithmeticException`. Either failure preserves the previous setting. The Kotlin DSL passes its final settings to the same builder. Invalid Spring Boot settings prevent startup of the managed runtime. The idle memory limit is checked even when pooling is disabled. Configuring a budget does not allocate that amount of memory.

## Automatic and unlimited settings

| Java and Kotlin settings | Type | Default | Accepted values |
| --- | --- | --- | --- |
| `workspaceMemoryBudget`, `maxCachedMemory` | `MemoryBudgetSetting` | Automatic | Positive size, automatic, unlimited |
| `sensitiveMemoryBudget` | `MemoryBudget` | 1 MiB | Positive size, unlimited |
| `temporaryMemoryBudget`, `pepperMemoryBudget`, `derivedKeyMemoryBudget` | `MemoryBudget` | Unlimited | Positive size, unlimited |
| `memoryLockAllowance` | `MemoryLockAllowance` | Automatic | Positive size, automatic |
| Argon2 costs and verification limits | `MemorySize` | Profile dependent | Finite sizes subject to each setting's range |

Each type exposes `parse(String)`. The standalone words `automatic` and `unlimited` ignore case and surrounding whitespace. They cannot participate in arithmetic. In Kotlin, use `toMemoryBudgetSetting()`, `toMemoryBudget()` and `toMemoryLockAllowance()` on strings. The sealed types restrict which special values each method accepts. `MemorySize.MAX` remains a finite size.

```java
try (var runtime = Argon2Runtime.builder()
        .sustainedLoad()
        .workspaceMemoryBudget(MemorySize.ofMiB(512))
        .maxCachedMemory(MemorySize.UNLIMITED)
        .maxCachedWorkspaces(3)
        .memoryLockAllowance(MemorySize.AUTOMATIC)
        .build()) {
    // At most three idle entries within the 512 MiB total, including allocation padding.
    var usage = runtime.statistics().chargedMemory();
    var idle = runtime.workspaceCacheStats().chargedMemory();
}
```

`workspaceMemoryBudget` covers active, pending, explicitly reserved and cached workspace charges even when locking is off. `maxCachedMemory` only controls retained idle bytes. An unlimited cache still respects the workspace ceiling, entry limit and expiration. An unlimited workspace budget removes the aggregate byte ceiling. The queue, operation count, verification policies and native allocation checks remain in effect. Keep a finite workspace budget when you need a hard cap on aggregate workspace usage. Usage counters always report actual bytes.

The runtime getters `workspaceMemoryBudget()` and `maxCachedMemory()` return resolved `MemoryBudget` values. In sustained mode an automatic cache follows the workspace ceiling, even when unlimited. Use `budget.isUnlimited()` to test for an unlimited ceiling. Inspect `workspaceMemoryBudgetSetting()` and `maxCachedMemorySetting()` for the original settings. `toBuilder()` retains automatic sizing across changes to the preset or lock policy. Kotlin DSL reads resolve the current preset. `maxCachedMemory(AUTOMATIC)` preserves the entry count. `maxCachedWorkspaces(AUTOMATIC)` preserves the byte ceiling.

**Migrating from development builds.** Replace `MemoryBudgetSetting.Automatic.INSTANCE` with `Automatic.AUTOMATIC`. Replace the separate `automatic...()` reset methods with the corresponding setters [above](#resetting-individual-runtime-settings). Replace `automaticCacheLimits()` with `maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC)`. Replace `memoryBudget` with `workspaceMemoryBudget` and `sensitiveMemoryLockAllowance` with `memoryLockAllowance`. The latter now caps the combined request. Replace `automaticMemoryBudget()` and `automaticSensitiveMemoryLockAllowance()` by passing `MemorySize.AUTOMATIC` to the new setters. In Boot replace `argonlane.runtime.memory-budget` and `argonlane.runtime.sensitive-memory-lock-allowance` with `argonlane.runtime.workspace-memory-budget` and `argonlane.runtime.memory-lock-allowance`. Old keys fail strict binding.

## Sizing a workspace budget

`parameters.memory()` is the requested cost. `parameters.workspaceSize()` counts the blocks used after lane rounding. `runtime.workspaceCharge(parameters)` includes alignment and any page rounding for an internal allocation. Before creating a runtime, use `Argon2Runtime.workspaceCharge(parameters, lock)`. In Kotlin, use `engine.workspaceCharge`. Multiply this charge by the number of simultaneous allocations and allow separately for additional idle reservations.

```java
var lock = MemoryLock.BEST_EFFORT;
var charge = Argon2Runtime.workspaceCharge(parameters, lock);
var builder = Argon2Runtime.builder().workspaceMemoryLock(lock)
    .maxConcurrentOperations(4).workspaceMemoryBudget(charge.multipliedBy(4))
    .workspacePooling(true).maxCachedMemory(charge.multipliedBy(2));
```

Use `parameters.workspaceSize().toBytes()` and `runtime.workspaceCharge(parameters).toBytes()` for byte-level accounting. The JFR operation event records the usable size in `workspaceBytes` and the incremental admission charge in `chargedBytes`. Keyring operations report the same charge used for admission, including allocation overhead. An operation using a workspace already reserved by that runtime adds zero bytes.

| Lock policy | Charge for runtime-owned storage | Example for an 8 KiB workspace |
| --- | --- | ---: |
| `OFF` | Logical bytes plus 63 bytes for alignment | 8,255 bytes |
| `BEST_EFFORT` or `REQUIRED` | Round up to 64 KiB, then add 65,535 bytes for alignment | 131,071 bytes |

ArgonLane aligns the usable segment within that allocation. The charge stays the same if a best-effort lock fails. With locking off, one internal 64 MiB allocation needs 64 MiB plus 63 bytes. Four need exactly 268,435,708 bytes. The PHC memory cost remains 64 MiB. The workspace charge excludes JVM and allocator bookkeeping and the separate temporary byte count. For eligible [short array and heap segment derivations](low-level.md), the same allocation can include 128 staging bytes immediately after the workspace. Those bytes are wiped separately. Locked temporary buffers retain their own accounting and allocation path.

`workspace.size()` and `blocks.size()` report the logical size, including for borrowed segments. This equals `blockCount() * Argon2Blocks.BLOCK_BYTES` and excludes alignment padding. `workspace.allocationSize()` and `blocks.allocationSize()` report the owned allocation size or zero for wrapped segments. Call `toBytes()` on either result to obtain its byte count. The runtime charges a reservation once, until close. Reusing it adds zero bytes. For caller-provided storage without a reservation, only the logical block bytes used by the operation count during execution. The caller budgets the backing allocation.

Admission covers concurrent operations, queued requests and working memory. `runtime.allocateBlocks(parameters)` reserves storage for low-level fills. `runtime.allocateWorkspace(parameters)` reserves its memory immediately until closed and must be used with that runtime. The runtime charges both types of reservation before allocating and locking pages. Other operations can use the remaining budget while allocation is in progress. A failed allocation or required lock releases the charge and wakes waiting callers. Closing a runtime rejects new work and waits for pending allocations and active computations. Callers still own successful reservations and must close them separately.

A queued operation must regain the admission monitor before its deadline. An interrupt observed while waiting, including after notification but before admission, preserves the interrupt flag and reports one `INTERRUPTED` rejection. When this happens during a migration write, authentication remains successful and the replacement is deferred. If capacity becomes available too late, the runtime reports `AdmissionTimeoutException` and records one `TIMEOUT` rejection. A zero timeout still permits immediate admission. The timeout cannot interrupt an in-flight native function. Wait for native workers before releasing inputs or closing the pool. The budget covers Argon2 work memory. Leave headroom for other process allocations.

`runtime.statistics().workspaceSize()` reports logical storage across active operations and reservations, including cached blocks and allocations in progress. A pending reservation consumes no execution slot. `chargedMemory()` reports the budget currently in use. `workspaceOverhead()` is the difference. Operation and rejection reports provide the logical request and its incremental charge. A rejected request consumes no budget.

Call `runtime.runtimeInfo()` on an existing runtime to get a `RuntimeInfo` snapshot. It reports the JVM's operating system and architecture, the RustCrypto version, the bridge ABI version and the total configured worker count. Reading it does not probe page locking. Use [native diagnostics](diagnostics.md#native-diagnostics-and-runtime-inspection) to check availability before creating a runtime.

`statistics()` returns immutable request, rejection, error, elapsed-time and workspace counters. `Argon2Listener` receives `onCompleted(OperationReport)`, `onRejected(RejectionReport)` and `onAdmissionFailure(AdmissionFailureReport)`. Reports omit identifiers, passwords, salts, outputs, PHC strings and peppers.

Rejected workspace and block reservations increment the rejection count and notify observers, including when a request exceeds the total budget. A closed workspace reports `isLocked() == false`.

`FailureReason.appliesTo(stage)` checks the phase associated with a reason. The sealed exception hierarchy rejects contradictory phase and reason pairs. Single-reason subtypes have no-argument constructors. `Argon2Exception` exposes `stage()` and `reason()`. Define stages `LOAD`, `VALIDATE`, `ADMIT`, `ALLOCATE`, `EXECUTE`, `CLEANUP`. Distinguish unavailable native access, missing target, binary integrity mismatch, ABI mismatch, allocation failure, memory lock failure, budget rejection, timeout, interrupted wait, native panic and key-provider failure. Invalid caller values produce `IllegalArgumentException` with an input reason. A closed or already leased workspace produces `IllegalStateException`. Map each upstream Rust error separately, including distinct too-short and too-long codes. Preserve safe causes only.

## Page locking and process limits

Page locking is optional. The [memory locking guide](memory-locking.md) explains how to select [sensitive buffers](memory-locking.md#sensitive-pages) and [workspace pages](memory-locking.md#workspace-pages), budget for them and interpret operating system limits. When you enable workspace locking, [calculate the charge](#sizing-a-workspace-budget) with the final runtime settings.

## Runtime settings and listeners

Inspect `workerThreads()`, `maxConcurrentOperations()`, `maxQueuedOperations()`, `admissionTimeout()`, `workspaceMemoryBudget()`, `workspaceMemoryLock()`, `temporaryMemoryLock()`, `pepperMemoryLock()`, `derivedKeyMemoryLock()`, `sensitiveMemoryBudget()`, `temporaryMemoryBudget()`, `pepperMemoryBudget()`, `derivedKeyMemoryBudget()`, `listener()` and `isClosed()` on a runtime. `Argon2Listener.combine(first, second)` preserves observer order and still calls subsequent observers after a runtime exception. Use `runtime.addListener(observer)` for temporary observation. Close the returned registration to detach. In-flight callbacks may finish. `runtime.toBuilder()` copies the configured listener and limits into an independent runtime, excluding temporary registrations and live state.

When invoked directly, a combined listener rethrows a single failure unchanged. For multiple failures it throws a new `RuntimeException` for that dispatch, with the first failure as its cause and subsequent failures suppressed in registration order. Reusing a listener exception across calls or threads does not accumulate suppressed failures on that exception. The runtime preserves completed results and attaches observer failures to the original refusal or operational admission failure.

When Spring Boot creates the runtime without listener beans, it leaves the runtime's default listener in place. A single listener is used directly. Multiple listeners run in Spring order with independent failure handling. Metrics attach separately and detach when their context closes. With neither listeners nor metrics attached the runtime skips constructing operation reports.

The sealed `AdmissionReport` interface lets one helper handle `OperationReport`, `RejectionReport` and `AdmissionFailureReport`. The listener still receives each outcome through its own callback. Use `workspaceSize()` for the logical request and `chargedMemory()` for the additional budget requested, which can include padding or be zero for an existing reservation.

```java
import com.smushytaco.argonlane.report.AdmissionReport;
import java.time.Duration;

// Use this helper from any of the three listener callbacks.
static Duration outsideQueue(AdmissionReport report) {
    return report.admissionOverhead();
}
```

`waitedInQueue()` indicates a positive measured wait. `admissionOverhead()` subtracts queue time from admission time. For example, 7 ms of admission with a 5 ms wait leaves 2 ms outside the queue. Kotlin callers can use `report.waitedInQueue` and `report.admissionOverhead` on the interface or any concrete report. Recompile clients built against the earlier per-record Kotlin getters.

For each admitted operation, read these durations on `OperationReport`. Micrometer exports the timers when metrics are enabled.

| Java accessor | Micrometer | Interval |
|---|---|---|
| `admissionTime()` | `argonlane.admission` | Entry through obtaining capacity and workers, including queueing |
| `queueTime()` | `argonlane.queue` | Enqueue through selection, zero for immediate admission. The timer only samples positive waits |
| `totalTime()` | `argonlane.total` | Admission through release, tagged with `success=true` or `success=false` |
| `executionTime()` | `argonlane.duration` | Admitted work, including key access, derivation and native erasure. This also feeds `Statistics.totalExecutionTime()` |
| `releaseTime()` | `argonlane.release` | Scratch cleanup, worker and budget return, signalling and cache recycling |

For latency percentiles, configure a histogram on `argonlane.total`. Each sample represents one admitted operation, including those that failed after admission. The `success` tag records whether the operation completed through cleanup. A successful derivation can still yield a password mismatch. Timers register on first use and can be registered again after removal. Adding percentiles from the individual phases cannot recover this distribution. Rejections and failures during admission have separate metrics.

`totalTime()` adds admission, execution and release. Queueing is already included in admission. Listener dispatch and work outside the runtime, such as parsing the input record, are excluded. The success flag and completion counters include private workspace release and recycling. A disposal error after a successful derivation makes the operation fail. If the operation already failed, the primary exception retains cleanup errors as suppressed exceptions. Validation and admission refusals leave caller output unchanged. A disposal failure after private scratch derivation clears the written range, including a caller-provided slice. Only consume output after a normal return.

If disposing cached storage fails while making room for a computation or explicit reservation, the request never enters execution. The runtime increments `Statistics.admissionFailures()` and calls `onAdmissionFailure` with the original stage and reason, reservation flag, requested bytes and admission timings. The exception propagates to the caller. Neither `failedOperations()` nor `rejectedOperations()` counts that attempt. The new counter follows `rejectedOperations` in the `Statistics` constructor. A disposal failure after admission counts as one failed operation instead.

The listener looks up counters and timers at recording time. Removing or replacing a meter takes effect on the next event. Only immutable label sets are shared across registries.

Micrometer uses `argonlane.admission.failures` with `stage`, `reason` and `reservation` tags. The `argonlane.admission.failed.duration` timer covers every such failure. The `argonlane.admission.failed.queue` timer covers only those with positive time queued. Time spent reclaiming storage after selection is outside the queue interval.

Rejected calls have a separate `RejectionReport`. Its constructor takes `reason`, `workspaceSize`, `chargedMemory`, `admissionTime` and `queueTime`, in that order. Both memory components are immutable `MemorySize` values. The former single duration is now split into total admission time and the portion actually spent queued. Queue-full and other immediate refusals have zero queue time. Timeouts and interruptions can include a wait. Micrometer records all refusals in `argonlane.rejected.admission` and positive rejected waits in `argonlane.rejected.queue`. The existing `argonlane.queue` timer covers admitted requests only. The `argonlane.queued` gauge reports the current number of waiting operations. Kotlin exposes `report.totalTime` and `runtime.queuedOperations`.

Listener callbacks can invoke another runtime. If A calls B and B calls A, both runtimes deliver the first callback. The nested operation on A still updates statistics and JFR, but skips listener dispatch while A is already delivering a callback in that scope. This applies to completions and rejections. Independent callers can invoke the same listener concurrently.
